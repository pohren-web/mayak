package scan

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
)

func strs(list []netip.Addr) string {
	var out []string
	for _, a := range list {
		out = append(out, a.String())
	}
	return strings.Join(out, " ")
}

func TestExpand(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"10.0.0.1", "10.0.0.1"},
		{"10.0.0.0/30", "10.0.0.1 10.0.0.2"},
		{"10.0.0.0/31", "10.0.0.0 10.0.0.1"},
		{"10.0.0.7/32", "10.0.0.7"},
		{"10.0.0.5-7, 10.0.0.6", "10.0.0.5 10.0.0.6 10.0.0.7"},
		{"10.0.0.254-10.0.1.1", "10.0.0.254 10.0.0.255 10.0.1.0 10.0.1.1"},
		{"2001:db8::1-2001:db8::3\n192.0.2.9", "2001:db8::1 2001:db8::2 2001:db8::3 192.0.2.9"},
		{"[2001:db8::5]", "2001:db8::5"},
	} {
		got, err := Expand(c.in)
		if err != nil || strs(got) != c.want {
			t.Errorf("Expand(%q) = %q, %v; want %q", c.in, strs(got), err, c.want)
		}
	}
	if got, err := Expand("10.0.0.0/20"); err != nil || len(got) != 4094 {
		t.Errorf("/20: %d addresses, %v", len(got), err)
	}
	for _, bad := range []string{"", "  ,", "10.0.0.0/19", "10.0.0.0/8", "10.0.0.9-3", "10.0.0.1-300", "10.0.0.1-2001:db8::1",
		"router.lan", "224.0.0.1", "169.254.1.1", "fe80::1", "fe80::1%eth0", "0.0.0.0", "255.255.255.255",
		"10.0.0.0-10.0.20.0", "2001:db8::/64", "10.0.0.0/20 10.1.0.0/29"} {
		if got, err := Expand(bad); err == nil {
			t.Errorf("Expand(%q) = %d addresses, want an error", bad, len(got))
		}
	}
}

type fakeStore struct {
	demo map[string]bool
	seen map[string]fleet.Seen
}

func (f fakeStore) Recognise(_ context.Context, addrs []string, _ map[string][]string) (map[string]fleet.Seen, error) {
	return f.seen, nil
}
func (f fakeStore) DNSHosts(context.Context) ([]string, error)         { return nil, nil }
func (f fakeStore) DemoHosts(context.Context) (map[string]bool, error) { return f.demo, nil }

// recorder answers RouterOS everywhere and notes every address it is asked about.
type recorder struct {
	mu    sync.Mutex
	asked map[string]bool
}

func (r *recorder) Probe(_ context.Context, a netip.Addr, p Ports) []Service {
	r.mu.Lock()
	r.asked[a.String()] = true
	r.mu.Unlock()
	return []Service{{Kind: "ssh", Port: p.SSH, RouterOS: true, Detail: "SSH-2.0-ROSSSH"}}
}

func wait(t *testing.T, r *Runner) Status {
	t.Helper()
	for i := 0; i < 500; i++ {
		if st := r.Status(context.Background()); st.State != "running" {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the scan did not finish")
	return Status{}
}

func TestRunnerNeverAsksAboutDemoAddressesInLiveMode(t *testing.T) {
	rec := &recorder{asked: map[string]bool{}}
	st := fakeStore{demo: map[string]bool{"10.9.0.2": true},
		seen: map[string]fleet.Seen{"10.9.0.3": {Device: &fleet.Known{ID: 7, Name: "core"}}}}
	r := &Runner{Prober: rec, Store: st, Live: true, Concurrency: 4}
	addrs, _ := Expand("10.9.0.1-3 192.0.2.1 198.51.100.7 203.0.113.9 2001:db8::1")
	if _, err := r.Start(context.Background(), addrs, "x", DefaultPorts, "admin"); err != nil {
		t.Fatal(err)
	}
	got := wait(t, r)
	for _, a := range []string{"10.9.0.2", "192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::1"} {
		if rec.asked[a] {
			t.Errorf("%s was contacted", a)
		}
	}
	if !rec.asked["10.9.0.1"] || !rec.asked["10.9.0.3"] {
		t.Errorf("asked %v", rec.asked)
	}
	if got.State != "done" || got.Done != 7 || got.Total != 7 || len(got.Results) != 7 {
		t.Fatalf("status %+v", got)
	}
	by := map[string]Result{}
	for _, res := range got.Results {
		by[res.Address] = res
	}
	if !strings.Contains(by["10.9.0.2"].Skipped, "demo") || !strings.Contains(by["192.0.2.1"].Skipped, "documentation") {
		t.Errorf("skipped: %+v %+v", by["10.9.0.2"], by["192.0.2.1"])
	}
	if d := by["10.9.0.3"].Device; d == nil || d.Name != "core" || !by["10.9.0.3"].RouterOS {
		t.Errorf("10.9.0.3: %+v", by["10.9.0.3"])
	}
	if got.Results[0].Address != "10.9.0.1" {
		t.Errorf("order: %s first", got.Results[0].Address)
	}

	// the mock provider asks about every address: it contacts nothing
	rec2 := &recorder{asked: map[string]bool{}}
	m := &Runner{Prober: rec2, Store: st, Live: false}
	m.Start(context.Background(), addrs, "x", DefaultPorts, "admin")
	wait(t, m)
	if len(rec2.asked) != 7 {
		t.Errorf("mock: %v", rec2.asked)
	}
}

func TestRunnerOneAtATimeAndCancel(t *testing.T) {
	r := &Runner{Prober: Mock{Delay: 50 * time.Millisecond}, Store: fakeStore{}, Concurrency: 1}
	addrs, _ := Expand("10.0.0.0/24")
	if _, err := r.Start(context.Background(), addrs, "x", DefaultPorts, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(context.Background(), addrs, "x", DefaultPorts, "a"); !ErrBusy(err) {
		t.Fatalf("second scan: %v", err)
	}
	if !r.Cancel() {
		t.Fatal("cancel refused")
	}
	st := wait(t, r)
	if st.State != "cancelled" || st.Done >= st.Total || st.Finished == "" {
		t.Fatalf("after cancel: %+v", st)
	}
	if r.Cancel() {
		t.Error("cancel of a finished scan")
	}
	if _, err := r.Start(context.Background(), addrs[:3], "y", DefaultPorts, "a"); err != nil {
		t.Fatalf("a new scan after the stop: %v", err)
	}
	if st := wait(t, r); st.Ranges != "y" || st.Total != 3 {
		t.Errorf("new scan: %+v", st)
	}
}

func TestMockIsFixed(t *testing.T) {
	m := Mock{}
	a := netip.MustParseAddr("192.0.2.1")
	got := m.Probe(context.Background(), a, DefaultPorts)
	if len(got) == 0 || !got[0].RouterOS || got[0].Kind != "ssh" {
		t.Fatalf("192.0.2.1: %+v", got)
	}
	if again := m.Probe(context.Background(), a, DefaultPorts); len(again) != len(got) {
		t.Error("not fixed")
	}
	if got := m.Probe(context.Background(), a, Ports{HTTP: 80}); len(got) > 0 && got[0].Kind != "http" {
		t.Errorf("only the ports asked: %+v", got)
	}
}

// The live knock against local listeners: a RouterOS-like SSH greeting, a
// WebFig-like page, a plain web server, a closed port.
func TestLiveKnock(t *testing.T) {
	ssh, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ssh.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ssh.Accept()
		if err != nil {
			return
		}
		c.Write([]byte("SSH-2.0-ROSSSH\r\n"))
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		line, _ := bufio.NewReader(c).ReadString('\n')
		got <- line
		c.Close()
	}()
	webfig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><head><title>RouterOS router configuration page</title></head></html>"))
	}))
	defer webfig.Close()
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.Header.Get("Authorization") != "" {
			t.Errorf("asked %s with %v", r.URL.Path, r.Header)
		}
		w.Header().Set("Server", "nginx")
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer other.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()

	port := func(u string) int {
		return int(netip.MustParseAddrPort(strings.TrimPrefix(strings.TrimPrefix(u, "http://"), "https://")).Port())
	}
	lo := netip.MustParseAddr("127.0.0.1")
	l := Live{Timeout: time.Second}
	res := l.Probe(context.Background(), lo, Ports{SSH: ssh.Addr().(*net.TCPAddr).Port, HTTP: port(webfig.URL), HTTPS: port(other.URL)})
	if len(res) != 3 {
		t.Fatalf("services: %+v", res)
	}
	if !res[0].RouterOS || res[0].Detail != "SSH-2.0-ROSSSH" {
		t.Errorf("ssh: %+v", res[0])
	}
	if res[1].Kind != "https" || res[1].RouterOS || res[1].Detail != "nginx" {
		t.Errorf("https: %+v", res[1])
	}
	if res[2].Kind != "http" || !res[2].RouterOS || res[2].Detail != "RouterOS router configuration page" {
		t.Errorf("http: %+v", res[2])
	}
	if line := <-got; line != "" {
		t.Errorf("the knock sent %q to the SSH server", line)
	}
	if res := l.Probe(context.Background(), lo, Ports{SSH: closedPort, HTTP: closedPort}); len(res) != 0 {
		t.Errorf("closed port: %+v", res)
	}
}
