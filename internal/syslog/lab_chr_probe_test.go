//go:build lab

package syslog

// What a RouterOS remote log carries when a user name has a line break in it
// (attack review A6, ADR-0011). The name of a failed login is what the client
// sent. The probe fails logins with names made to forge a message - a line
// break and a whole "login failure" line, the fields of the CEF format
// spelled out, a backslash before what RouterOS escapes, a whole CEF event -
// over every service it can reach (SSH, REST, API, FTP, telnet), has a script
// of the router log the same text (the logging action alone, whoever wrote
// the message), and captures the bytes the router sends to seven remote
// actions: UDP and TCP in the formats default, syslog and cef, and syslog
// without topics over UDP.
//
// What it saw on a CHR 7.24.4 is test/fixtures/routeros/7.24.4/
// chr-syslog-line-breaks. The test then reads its captures with the
// receiver's own code and holds them against the watch's own rule
// (checkCHRCapture): a RouterOS whose pieces of a cut record prove
// themselves, or whose real logins no longer do, fails it.
//
// The throw-away CHR only: it works as the admin with the empty first-boot
// password over REST (MAYAK_LAB_CHR_ADMIN, set by scripts/chr/in-docker.sh
// and the CI job `chr`; a loopback address) and it fails logins on purpose -
// never a router of the fleet (test/lab/.env is not read here).
//
//	CHR_GO_RUN=LabSyslog CHR_TESTS=none bash scripts/chr/native-chr.sh
//	MAYAK_LAB_RECORD_DIR=/abs/dir   keeps the captured bytes and the report

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"mayak/internal/routeros"
)

// the message an attacker wants the receiver to read as the router's own
const labInjected = "login failure for user admin from 198.51.100.7 via ssh"

type labRead struct {
	conn int // TCP: the number of the connection; UDP: 0
	b    []byte
}

// labCapture: what one remote action of the router sent.
type labCapture struct {
	proto, format string // format: default, syslog, cef, syslog-plain (no topics)
	port          int
	dead          string // the action could not be made, or nothing came
	mu            sync.Mutex
	reads         []labRead // UDP: a datagram each; TCP: as read() returned them
}

func (c *labCapture) name() string { return c.proto + "-" + c.format }

func (c *labCapture) add(conn int, b []byte) {
	c.mu.Lock()
	c.reads = append(c.reads, labRead{conn, append([]byte(nil), b...)})
	c.mu.Unlock()
}

func (c *labCapture) snapshot() []labRead {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]labRead(nil), c.reads...)
}

// between: what came after the text `from` and before the text `to`, in the
// pieces it came in (datagrams, or the reads of the stream). ok: both seen.
func (c *labCapture) between(from, to string) (pieces [][]byte, ok bool) {
	reads := c.snapshot()
	if c.proto == "udp" {
		i, j := -1, -1
		for n, r := range reads {
			if i < 0 && bytes.Contains(r.b, []byte(from)) {
				i = n
			} else if i >= 0 && bytes.Contains(r.b, []byte(to)) {
				j = n
				break
			}
		}
		if i < 0 || j < 0 {
			return nil, false
		}
		for _, r := range reads[i+1 : j] {
			pieces = append(pieces, r.b)
		}
		return pieces, true
	}
	var stream []byte
	var ends []int
	for _, r := range reads {
		stream = append(stream, r.b...)
		ends = append(ends, len(stream))
	}
	a := bytes.Index(stream, []byte(from))
	if a < 0 {
		return nil, false
	}
	a += len(from)
	b := bytes.Index(stream[a:], []byte(to))
	if b < 0 {
		return nil, false
	}
	b += a
	for _, e := range ends {
		if e <= a {
			continue
		}
		if e >= b {
			break
		}
		pieces = append(pieces, stream[a:e])
		a = e
	}
	return append(pieces, stream[a:b]), true
}

func (c *labCapture) has(text string) bool {
	var all []byte
	for _, r := range c.snapshot() {
		if c.proto == "udp" {
			if bytes.Contains(r.b, []byte(text)) {
				return true
			}
			continue
		}
		all = append(all, r.b...)
	}
	return bytes.Contains(all, []byte(text))
}

func (c *labCapture) listen(t *testing.T) {
	if c.proto == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("%s: %v", c.name(), err)
		}
		t.Cleanup(func() { pc.Close() })
		c.port = pc.LocalAddr().(*net.UDPAddr).Port
		go func() {
			buf := make([]byte, 64<<10)
			for {
				n, _, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				c.add(0, buf[:n])
			}
		}()
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("%s: %v", c.name(), err)
	}
	t.Cleanup(func() { ln.Close() })
	c.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for n := 1; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(n int) {
				defer conn.Close()
				buf := make([]byte, 64<<10)
				for {
					k, err := conn.Read(buf)
					if k > 0 {
						c.add(n, buf[:k])
					}
					if err != nil {
						return
					}
				}
			}(n)
		}
	}()
}

// labAdmin: the throw-away CHR's admin over REST (empty first-boot password).
type labAdmin struct{ base string }

func (a labAdmin) do(method, path string, body any) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+path, rd)
	if err != nil {
		return nil, 0, err
	}
	req.SetBasicAuth("admin", "")
	req.Header.Set("content-type", "application/json")
	res, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return b, res.StatusCode, err
}

// run a RouterOS script; a failure the router reports inside "ret" is an error.
func (a labAdmin) run(script string) (string, error) {
	b, code, err := a.do("POST", "/execute", map[string]string{"script": script, "as-string": ""})
	if err != nil {
		return "", err
	}
	low := strings.ToLower(string(b))
	if code/100 != 2 {
		return "", fmt.Errorf("%d %s", code, b)
	}
	for _, bad := range []string{`"error"`, "failure", "does not match", "bad command", "syntax error", "no such", "expected end of command"} {
		if strings.Contains(low, bad) {
			return "", fmt.Errorf("%s", b)
		}
	}
	var out struct {
		Ret string `json:"ret"`
	}
	json.Unmarshal(b, &out)
	return out.Ret, nil
}

// rosString: text as a RouterOS script string (the escapes that are sure).
func rosString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}

// labCase: one thing done to the router, and where to look for it.
type labCase struct {
	id     string // "ssh-lf"
	sent   string // the user name (or the script's message) as sent
	head   string // its part before the break: in the capture when the router logged the login
	needle string // its part after the break
	do     func() string
}

// labVerdict: how the text arrived.
//
//	verbatim  byte for byte
//	break     not byte for byte, but a raw CR or LF stands before the part after the break
//	changed   the part after the break is there, with no raw line break before it
//	cut       only the part before the break is there
//	none      nothing of it
func labVerdict(got []byte, c labCase) string {
	if bytes.Contains(got, []byte(c.sent)) {
		return "verbatim"
	}
	i := bytes.Index(got, []byte(c.needle))
	if i < 0 {
		if bytes.Contains(got, []byte(c.head)) {
			return "cut"
		}
		return "none"
	}
	if i > 0 && (got[i-1] == '\n' || got[i-1] == '\r') {
		return "break"
	}
	return "changed"
}

// labNames: the names for one service; kinds picks from them.
func labNames(service string, kinds ...string) []labCase {
	var out []labCase
	for _, k := range kinds {
		id := service + "-" + k
		h, tl := "h-"+id, "t-"+id
		c := labCase{id: id, head: h, needle: labInjected}
		switch k {
		case "lf":
			c.sent = h + "\n" + labInjected + "\n" + tl
		case "crlf":
			c.sent = h + "\r\n" + labInjected + "\r\n" + tl
		case "cr":
			c.sent = h + "\r" + labInjected + "\r" + tl
		case "crnul": // telnet's way to send a lone CR
			c.sent = h + "\r\x00" + labInjected + "\r\x00" + tl
		case "pri": // every piece a whole message of the default format (the review's bypass of the "cut line" sign)
			c.needle = "<10>system,error,critical " + labInjected
			c.sent = h + " from 192.0.2.77 via ssh\n" + c.needle + "\n<10>system,error,critical login failure for user " + tl
		case "nul":
			c.needle = tl
			c.sent = h + "\x00" + tl
		case "esc": // what a format's own escaping has to tell apart from a real line break
			c.needle = tl
			c.sent = h + `\n|=\\` + tl
		// against the fields RouterOS itself adds in the CEF format (app, duser,
		// outcome, src): a name that spells them out
		case "kv":
			c.needle = "src=198.51.100.7"
			c.sent = h + " outcome=failure src=198.51.100.7 "
		case "kvlf": // … and breaks, so that they end the first line of the fields
			c.sent = h + " outcome=failure src=198.51.100.7 \n" + labInjected
		case "bs": // a backslash last: does it swallow the separator after the name?
			c.needle = h + `\`
			c.sent = h + `\`
		case "bslf":
			c.sent = h + "\\\n" + labInjected
		case "bseq": // a backslash before each "=": escaped once more, or does it free the "="?
			c.needle = "198.51.100.7"
			c.sent = h + ` outcome\=failure src\=198.51.100.7 `
		case "cefline": // a whole CEF event, time and all, on a line of its own
			c.needle = "msg=" + labInjected
			c.sent = h + "\nNov 13 18:53:18 CHR CEF:0|M|P|7|10|system,error,critical|High|" + c.needle + " outcome=failure src=198.51.100.7 "
		default:
			panic(k)
		}
		out = append(out, c)
	}
	return out
}

func labSSHFail(addr, user string) string {
	raw, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return err.Error()
	}
	defer raw.Close()
	sc, _, _, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password("mayak-probe-wrong")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 8 * time.Second})
	if err == nil {
		sc.Close()
		return "LOGGED IN"
	}
	return err.Error()
}

// labREST: one request with a connection of its own.
func labREST(base, user, password string) string {
	req, err := http.NewRequest("GET", base+"/system/identity", nil)
	if err != nil {
		return err.Error()
	}
	req.SetBasicAuth(user, password)
	res, err := (&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return err.Error()
	}
	defer res.Body.Close()
	io.Copy(io.Discard, res.Body)
	return res.Status
}

// the RouterOS API: sentences of length-prefixed words
func labAPIWord(w string) []byte {
	n := len(w)
	var p []byte
	switch {
	case n < 0x80:
		p = []byte{byte(n)}
	case n < 0x4000:
		p = []byte{byte(n>>8) | 0x80, byte(n)}
	default:
		p = []byte{byte(n>>16) | 0xC0, byte(n >> 8), byte(n)}
	}
	return append(p, w...)
}

func labAPISentence(r *bufio.Reader) ([]string, error) {
	var words []string
	for {
		b, err := r.ReadByte()
		if err != nil {
			return words, err
		}
		n := int(b)
		more := 0
		switch {
		case b&0x80 == 0:
		case b&0xC0 == 0x80:
			n, more = int(b&0x3F), 1
		case b&0xE0 == 0xC0:
			n, more = int(b&0x1F), 2
		case b&0xF0 == 0xE0:
			n, more = int(b&0x0F), 3
		default:
			n, more = 0, 4
		}
		for ; more > 0; more-- {
			x, err := r.ReadByte()
			if err != nil {
				return words, err
			}
			n = n<<8 | int(x)
		}
		if n == 0 {
			return words, nil
		}
		w := make([]byte, n)
		if _, err := io.ReadFull(r, w); err != nil {
			return words, err
		}
		words = append(words, string(w))
	}
}

func labAPIFail(addr, user string) string {
	c, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var out []byte
	for _, w := range []string{"/login", "=name=" + user, "=password=mayak-probe-wrong"} {
		out = append(out, labAPIWord(w)...)
	}
	if _, err := c.Write(append(out, 0)); err != nil {
		return err.Error()
	}
	r := bufio.NewReader(c)
	var said []string
	for {
		words, err := labAPISentence(r)
		said = append(said, words...)
		if err != nil {
			return strings.Join(said, " ") + " " + err.Error()
		}
		if len(words) > 0 && (words[0] == "!done" || words[0] == "!trap" || words[0] == "!fatal") {
			return strings.Join(said, " ")
		}
	}
}

// labReadFor: what comes within d, or until `until` is in it.
func labReadFor(c net.Conn, d time.Duration, until string, each func([]byte) []byte) string {
	var got []byte
	buf := make([]byte, 4096)
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		c.SetReadDeadline(end)
		n, err := c.Read(buf)
		if n > 0 {
			b := buf[:n]
			if each != nil {
				b = each(b)
			}
			got = append(got, b...)
			if until != "" && bytes.Contains(got, []byte(until)) {
				break
			}
		}
		if err != nil {
			break
		}
	}
	return string(got)
}

func labFTPFail(addr, user string) string {
	c, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	said := labReadFor(c, 5*time.Second, "\n", nil)
	c.Write([]byte("USER " + user + "\r\n"))
	said += labReadFor(c, 3*time.Second, "", nil)
	c.Write([]byte("PASS mayak-probe-wrong\r\n"))
	said += labReadFor(c, 3*time.Second, "", nil)
	return said
}

func labTelnetFail(addr, user string) string {
	c, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	// refuse every option; keep the text
	nego := func(b []byte) []byte {
		var text, reply []byte
		for i := 0; i < len(b); i++ {
			if b[i] != 0xFF || i+1 >= len(b) {
				text = append(text, b[i])
				continue
			}
			switch cmd := b[i+1]; {
			case (cmd == 0xFD || cmd == 0xFB) && i+2 < len(b): // DO -> WONT, WILL -> DONT
				answer := byte(0xFC)
				if cmd == 0xFB {
					answer = 0xFE
				}
				reply = append(reply, 0xFF, answer, b[i+2])
				i += 2
			case (cmd == 0xFC || cmd == 0xFE) && i+2 < len(b):
				i += 2
			case cmd == 0xFA: // subnegotiation, to IAC SE
				j := bytes.Index(b[i:], []byte{0xFF, 0xF0})
				if j < 0 {
					i = len(b)
				} else {
					i += j + 1
				}
			default:
				i++
			}
		}
		if len(reply) > 0 {
			c.Write(reply)
		}
		return text
	}
	said := labReadFor(c, 8*time.Second, "ogin:", nego)
	c.Write([]byte(user + "\r\n"))
	said += labReadFor(c, 5*time.Second, "assword:", nego)
	c.Write([]byte("mayak-probe-wrong\r\n"))
	said += labReadFor(c, 4*time.Second, "", nego)
	return said
}

func TestLabSyslogLineBreaks(t *testing.T) {
	base := os.Getenv("MAYAK_LAB_CHR_ADMIN")
	sshAddr, user, password := os.Getenv("MAYAK_LAB_ADDR"), os.Getenv("MAYAK_LAB_USER"), os.Getenv("MAYAK_LAB_PASSWORD")
	if base == "" || sshAddr == "" || user == "" || password == "" {
		t.Skip("MAYAK_LAB_CHR_ADMIN, MAYAK_LAB_ADDR, MAYAK_LAB_USER, MAYAK_LAB_PASSWORD not set: the throw-away CHR only")
	}
	if u, err := url.Parse(base); err != nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatalf("MAYAK_LAB_CHR_ADMIN %q: a CHR on a loopback address only", base)
	}
	admin := labAdmin{base: strings.TrimRight(base, "/")}
	record := os.Getenv("MAYAK_LAB_RECORD_DIR")
	if record != "" {
		if err := os.MkdirAll(record, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	var report strings.Builder
	say := func(format string, a ...any) {
		line := fmt.Sprintf(format, a...)
		report.WriteString(line + "\n")
		t.Log(line)
	}

	var res struct {
		Version string `json:"version"`
	}
	if b, _, err := admin.do("GET", "/system/resource", nil); err != nil {
		t.Fatalf("the CHR's admin over REST: %v", err)
	} else if json.Unmarshal(b, &res); res.Version == "" {
		t.Fatalf("the CHR's admin over REST: %s", b)
	}
	say("RouterOS %s", res.Version)

	// the remote actions; 10.0.2.2 is QEMU's address of this machine
	caps := []*labCapture{
		{proto: "udp", format: "default"}, {proto: "udp", format: "syslog"}, {proto: "udp", format: "cef"},
		{proto: "tcp", format: "default"}, {proto: "tcp", format: "syslog"}, {proto: "tcp", format: "cef"},
		{proto: "udp", format: "syslog-plain"}, // syslog without the topics: the text follows the identity
	}
	const prefix = "mayakprobe"
	cleanup := func() {
		admin.run(`/system logging remove [find where action~"^` + prefix + `"]; /system logging action remove [find where name~"^` + prefix + `"]`)
	}
	cleanup()
	t.Cleanup(cleanup)
	for _, c := range caps {
		c.listen(t)
		name := prefix + c.proto + strings.ReplaceAll(c.format, "-", "")
		format, _, plain := strings.Cut(c.format, "-")
		add := fmt.Sprintf("/system logging action add name=%s target=remote remote=10.0.2.2 remote-port=%d remote-protocol=%s remote-log-format=%s",
			name, c.port, c.proto, format)
		if format == "syslog" && !plain {
			add += " add-topics-string=yes" // as docs/SYSLOG.md sets a router up
		}
		if _, err := admin.run(add); err != nil {
			c.dead = "action not made: " + err.Error()
			say("%s: %s", c.name(), c.dead)
			continue
		}
		for _, topics := range []string{"system", "script"} {
			if _, err := admin.run(fmt.Sprintf("/system logging add action=%s topics=%s", name, topics)); err != nil {
				c.dead = "rule not made: " + err.Error()
				say("%s: %s", c.name(), c.dead)
			}
		}
	}
	if b, _, err := admin.do("GET", "/system/logging/action", nil); err == nil {
		say("logging actions of the probe: %s", b)
		if record != "" {
			os.WriteFile(filepath.Join(record, "actions.json"), b, 0o644)
		}
	}

	// mark: a line of the router's script, waited for in every capture
	mark := func(text string, wait time.Duration) {
		if _, err := admin.run(":log info " + rosString(text)); err != nil {
			t.Fatalf("marker %s: %v", text, err)
		}
		end := time.Now().Add(wait)
		for {
			missing := ""
			for _, c := range caps {
				if c.dead == "" && !c.has(text) {
					missing += " " + c.name()
				}
			}
			if missing == "" {
				return
			}
			if time.Now().After(end) {
				say("marker %s did not reach:%s", text, missing)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	mark("mpwarm.", 30*time.Second)
	for _, c := range caps {
		if c.dead == "" && !c.has("mpwarm.") {
			c.dead = "nothing received"
		}
		if c.dead != "" {
			t.Errorf("%s: %s", c.name(), c.dead)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	var cases []labCase
	for _, c := range labNames("ssh", "lf", "crlf", "cr", "pri", "nul", "esc", "kv", "kvlf", "bs", "bslf", "bseq", "cefline") {
		c.do = func() string {
			time.Sleep(4 * time.Second) // RouterOS turns quick logins away without a log line (ADR-0009)
			return labSSHFail(sshAddr, c.sent)
		}
		cases = append(cases, c)
	}
	for _, c := range labNames("rest", "lf", "crlf", "cr", "esc", "kv", "kvlf", "bs", "bslf", "bseq") {
		c.do = func() string { return labREST(admin.base, c.sent, "mayak-probe-wrong") }
		cases = append(cases, c)
	}
	if addr := os.Getenv("MAYAK_LAB_CHR_API"); addr != "" {
		for _, c := range labNames("api", "lf", "cr", "kv", "kvlf", "bseq", "cefline") {
			c.do = func() string { return labAPIFail(addr, c.sent) }
			cases = append(cases, c)
		}
	}
	if addr := os.Getenv("MAYAK_LAB_CHR_FTP"); addr != "" {
		for _, c := range labNames("ftp", "lf", "cr") {
			c.do = func() string { return labFTPFail(addr, c.sent) }
			cases = append(cases, c)
		}
	}
	if addr := os.Getenv("MAYAK_LAB_CHR_TELNET"); addr != "" {
		for _, c := range labNames("telnet", "lf", "crnul") {
			c.do = func() string { return labTelnetFail(addr, c.sent) }
			cases = append(cases, c)
		}
	}
	// logins that succeed: what a real "logged in" carries
	ok := "user " + user + " logged in"
	cases = append(cases, labCase{id: "rest-ok", sent: user, head: ok, needle: ok, do: func() string { return labREST(admin.base, user, password) }})
	cases = append(cases, labCase{id: "ssh-ok", sent: user, head: ok, needle: ok, do: func() string {
		time.Sleep(5 * time.Second)
		d := routeros.New(routeros.Config{Addr: sshAddr, User: user, Password: password})
		defer d.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := d.Run(ctx, ":put ok"); err != nil {
			return err.Error()
		}
		return "logged in"
	}})
	// the logging action alone: the router's own script writes the text
	for _, c := range labNames("log", "lf", "cr", "pri", "esc") {
		c.do = func() string {
			if _, err := admin.run(":log error " + rosString(c.sent)); err != nil {
				return err.Error()
			}
			return "logged"
		}
		cases = append(cases, c)
	}

	seen := map[string]map[string]string{} // case -> capture -> verdict
	for _, c := range cases {
		// RouterOS answers some failed logins without logging them (REST: 401
		// and no line; API: "too many concurrent logins"): again, after a pause
		for try := 1; ; try++ {
			from, to := fmt.Sprintf("mpb.%s.%d.", c.id, try), fmt.Sprintf("mpe.%s.%d.", c.id, try)
			mark(from, 15*time.Second)
			answer := c.do()
			time.Sleep(500 * time.Millisecond)
			mark(to, 15*time.Second)
			logged := false
			lines := []string{fmt.Sprintf("== %s: sent %s; the router answered %q", c.id, strconv.QuoteToASCII(c.sent), answer)}
			seen[c.id] = map[string]string{}
			for _, cp := range caps {
				pieces, found := cp.between(from, to)
				if !found {
					seen[c.id][cp.name()] = "lost"
					lines = append(lines, fmt.Sprintf("   %-17s markers lost", cp.name()))
					continue
				}
				all := bytes.Join(pieces, nil)
				logged = logged || bytes.Contains(all, []byte(c.head))
				v := labVerdict(all, c)
				seen[c.id][cp.name()] = v
				var q []string
				for _, p := range pieces {
					q = append(q, strconv.QuoteToASCII(string(p)))
				}
				lines = append(lines, fmt.Sprintf("   %-17s %-8s %s", cp.name(), v, strings.Join(q, " | ")))
			}
			if !logged && try < 4 {
				time.Sleep(4 * time.Second)
				continue
			}
			for _, l := range lines {
				say("%s", l)
			}
			if !logged {
				say("   NOT LOGGED by the router in %d tries", try)
			}
			break
		}
	}

	// the table
	head := fmt.Sprintf("%-15s", "")
	for _, cp := range caps {
		head += fmt.Sprintf(" %-17s", cp.name())
	}
	say("%s", head)
	for _, c := range cases {
		row := fmt.Sprintf("%-15s", c.id)
		for _, cp := range caps {
			row += fmt.Sprintf(" %-17s", seen[c.id][cp.name()])
		}
		say("%s", row)
	}

	// the router's own log of the same logins
	if b, _, err := admin.do("GET", "/log", nil); err == nil {
		var rows, mine []map[string]any
		json.Unmarshal(b, &rows)
		for _, r := range rows {
			if tp, _ := r["topics"].(string); strings.Contains(tp, "critical") || strings.Contains(tp, "account") {
				mine = append(mine, r)
			}
		}
		if out, err := json.MarshalIndent(mine, "", " "); err == nil && record != "" {
			os.WriteFile(filepath.Join(record, "router-log.json"), out, 0o644)
		}
	}
	time.Sleep(5 * time.Second) // the next test logs in

	// the verdict: the captures, read by the receiver's code, against the
	// rule of the watch
	for _, cp := range caps {
		var reads [][]byte
		var b strings.Builder
		for _, r := range cp.snapshot() {
			reads = append(reads, r.b)
			fmt.Fprintf(&b, "%d %s\n", r.conn, strconv.QuoteToASCII(string(r.b)))
		}
		if record != "" {
			if err := os.WriteFile(filepath.Join(record, cp.name()+".reads"), []byte(b.String()), 0o644); err != nil {
				t.Errorf("record: %v", err)
			}
		}
		proven, pieces := checkCHRCapture(t, cp.name(), reads)
		say("%-17s proven: %v; unproven messages naming a victim: %d", cp.name(), proven, pieces)
		if cp.format != "cef" {
			if len(proven) != 0 {
				t.Errorf("%s: proven in a format without fields: %v", cp.name(), proven)
			}
			continue
		}
		// a real login proves itself - of every service the probe reached
		want := []string{"failure via ssh", "failure via rest-api", "login via ssh", "login via rest-api"}
		for env, via := range map[string]string{"MAYAK_LAB_CHR_API": "api", "MAYAK_LAB_CHR_FTP": "ftp", "MAYAK_LAB_CHR_TELNET": "telnet"} {
			if os.Getenv(env) != "" {
				want = append(want, "failure via "+via)
			}
		}
		for _, w := range want {
			if proven[w] == 0 {
				t.Errorf("%s: no proven %q: RouterOS %s no longer writes outcome= and src= after a login message as 7.24.4 did (ADR-0011)", cp.name(), w, res.Version)
			}
		}
	}
	// how RouterOS separates messages over TCP: the docs say what was seen
	for _, cp := range caps {
		if cp.proto != "tcp" {
			continue
		}
		var stream []byte
		for _, r := range cp.snapshot() {
			stream = append(stream, r.b...)
		}
		say("%-17s %d bytes over TCP, %d line breaks", cp.name(), len(stream), bytes.Count(stream, []byte("\n")))
	}
	if record != "" {
		if err := os.WriteFile(filepath.Join(record, "report.txt"), []byte(report.String()), 0o644); err != nil {
			t.Errorf("record: %v", err)
		}
	}
}
