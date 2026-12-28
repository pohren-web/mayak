package logrules

// The log digest (SPEC M17.5): what the stored syslog of the last day says
// about each device, in a few lines - repeated login failures, a port going
// up and down (a tunnel that does not stay up), address conflicts, a script
// that keeps failing; and apart, configuration changed by an account that is
// not expected to change routers, and logins from an address the device has
// not been logged in from before. Read from the messages RouterOS writes
// (seen on a CHR 7.24.4); a message in another form is simply not counted.

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

var (
	loginFailRE = regexp.MustCompile(`login failure for user (.+) from (\S+) via (\S+)`)
	loginOkRE   = regexp.MustCompile(`^user (\S+) logged in from (\S+) via (\S+)`)
	linkRE      = regexp.MustCompile(`^(\S+) link (down|up)\b`)
	changedRE   = regexp.MustCompile(`^(.+?) (added|changed|removed|moved) by (\S+):([^@\s:]+)@(\S+?)(?:/action:\d+)?(?:\s|$)`)
	methodRE    = regexp.MustCompile(`^[a-z]+`) // "winbox-3.41/tcp-msg(winbox)" -> winbox
	conflictRE  = regexp.MustCompile(`(?i)\bconflict`)
	scriptRE    = regexp.MustCompile(`(?i)script error|error in script|failure: .*script`)
)

// DigestLine: a stored line as the digest sees it.
type DigestLine struct {
	TS       int64
	Severity int
	Topics   string
	Message  string
}

// DigestItem: one finding about a device.
type DigestItem struct {
	Kind  string `json:"kind"` // login-failures, flapping, tunnel, conflict, script, slow-uplink, changed-by, new-source
	Key   string `json:"key"`  // what it is about: an interface, an account, an address
	Title string `json:"title"`
	Count int    `json:"count"`
	// Args: the parts the title is made of besides Count and Key, for the page
	// to say it in its own language (public/js/views/digest.js).
	Args  map[string]string `json:"args,omitempty"`
	Lines []ShownLine       `json:"lines"` // the newest few
}

// ShownLine: a line behind an item.
type ShownLine struct {
	Ts      string `json:"ts"` // UTC
	Message string `json:"message"`
}

// DigestInput: one device's lines of the day and what the digest compares
// them with.
type DigestInput struct {
	Lines     []DigestLine      // the last day, oldest first
	Known     map[string]bool   // addresses logged in from before the day
	Expected  []string          // accounts expected to change routers (any case)
	Comments  map[string]string // interface -> comment
	Tunnels   map[string]bool   // interfaces that are tunnels
	MinRepeat int               // how many make "repeated" (default 3)
}

func show(l DigestLine) ShownLine {
	return ShownLine{Ts: time.UnixMilli(l.TS).UTC().Format(time.DateTime), Message: l.Message}
}

type bucket struct {
	count int
	lines []DigestLine
	extra map[string]int
}

func (b *bucket) add(l DigestLine) {
	b.count++
	b.lines = append(b.lines, l)
	if len(b.lines) > 10 {
		b.lines = b.lines[len(b.lines)-10:]
	}
}

func (b *bucket) shown() []ShownLine {
	out := make([]ShownLine, 0, len(b.lines))
	for i := len(b.lines) - 1; i >= 0; i-- { // newest first
		out = append(out, show(b.lines[i]))
	}
	return out
}

func top(m map[string]int, n int) string {
	type kv struct {
		k string
		v int
	}
	var list []kv
	for k, v := range m {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v || list[i].v == list[j].v && list[i].k < list[j].k })
	var parts []string
	for i, x := range list {
		if i == n {
			parts = append(parts, fmt.Sprintf("%d more", len(list)-n))
			break
		}
		parts = append(parts, fmt.Sprintf("%s ×%d", x.k, x.v))
	}
	return strings.Join(parts, ", ")
}

// Digest: the findings about one device (problems first, then changes).
func Digest(in DigestInput) (problems, changes []DigestItem) {
	minRep := in.MinRepeat
	if minRep < 1 {
		minRep = 3
	}
	fails := &bucket{extra: map[string]int{}}
	links := map[string]*bucket{}
	conflicts, scripts := &bucket{}, &bucket{}
	byAccount := map[string]*bucket{}
	newSrc := map[string]*bucket{}
	for _, l := range in.Lines {
		m := l.Message
		switch {
		case loginFailRE.MatchString(m):
			fails.add(l)
			fails.extra[loginFailRE.FindStringSubmatch(m)[2]]++
		case linkRE.MatchString(m):
			x := linkRE.FindStringSubmatch(m)
			if x[2] == "down" {
				if links[x[1]] == nil {
					links[x[1]] = &bucket{}
				}
				links[x[1]].add(l)
			}
		case changedRE.MatchString(m):
			x := changedRE.FindStringSubmatch(m)
			acct := x[4]
			if slices.ContainsFunc(in.Expected, func(e string) bool { return strings.EqualFold(e, acct) }) {
				continue
			}
			if byAccount[acct] == nil {
				byAccount[acct] = &bucket{extra: map[string]int{}}
			}
			byAccount[acct].add(l)
			method := methodRE.FindString(x[3])
			if method == "" {
				method = x[3]
			}
			byAccount[acct].extra[method]++
		case loginOkRE.MatchString(m):
			x := loginOkRE.FindStringSubmatch(m)
			if in.Known[x[2]] {
				continue
			}
			if newSrc[x[2]] == nil {
				newSrc[x[2]] = &bucket{extra: map[string]int{}}
			}
			newSrc[x[2]].add(l)
			newSrc[x[2]].extra[x[1]]++
		case conflictRE.MatchString(m):
			conflicts.add(l)
		case scriptRE.MatchString(m) || strings.Contains(l.Topics, "script") && l.Severity <= 3:
			scripts.add(l)
		}
	}
	if fails.count >= minRep {
		problems = append(problems, DigestItem{Kind: "login-failures", Title: fmt.Sprintf("%d failed logins (from %s)", fails.count, top(fails.extra, 3)),
			Count: fails.count, Lines: fails.shown(), Args: map[string]string{"list": top(fails.extra, 3)}})
	}
	names := make([]string, 0, len(links))
	for n := range links {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b := links[n]
		if b.count < minRep {
			continue
		}
		label := n
		if c := in.Comments[n]; c != "" {
			label = fmt.Sprintf("%s (%s)", n, c)
		}
		it := DigestItem{Kind: "flapping", Key: n, Title: fmt.Sprintf("%s went down %d times", label, b.count), Count: b.count, Lines: b.shown(), Args: map[string]string{"port": label}}
		if in.Tunnels[n] {
			it.Kind, it.Title = "tunnel", fmt.Sprintf("tunnel %s did not stay up: down %d times", label, b.count)
		}
		problems = append(problems, it)
	}
	if conflicts.count > 0 {
		problems = append(problems, DigestItem{Kind: "conflict", Title: fmt.Sprintf("%d address conflict message(s)", conflicts.count), Count: conflicts.count, Lines: conflicts.shown()})
	}
	if scripts.count >= 2 {
		problems = append(problems, DigestItem{Kind: "script", Title: fmt.Sprintf("a script keeps failing: %d errors", scripts.count), Count: scripts.count, Lines: scripts.shown()})
	}
	accts := make([]string, 0, len(byAccount))
	for a := range byAccount {
		accts = append(accts, a)
	}
	sort.Strings(accts)
	for _, a := range accts {
		b := byAccount[a]
		changes = append(changes, DigestItem{Kind: "changed-by", Key: a, Title: fmt.Sprintf("%d configuration change(s) by %s (via %s), not an account expected to change routers", b.count, a, top(b.extra, 3)),
			Count: b.count, Lines: b.shown(), Args: map[string]string{"list": top(b.extra, 3)}})
	}
	srcs := make([]string, 0, len(newSrc))
	for s := range newSrc {
		srcs = append(srcs, s)
	}
	sort.Strings(srcs)
	for _, s := range srcs {
		b := newSrc[s]
		changes = append(changes, DigestItem{Kind: "new-source", Key: s, Title: fmt.Sprintf("logged in from %s, not seen on this router before (%s)", s, top(b.extra, 3)),
			Count: b.count, Lines: b.shown(), Args: map[string]string{"list": top(b.extra, 3)}})
	}
	return problems, changes
}

// Changer: an account that changed a router's configuration, as the router's
// log says.
type Changer struct {
	Account string `json:"account"`
	Address string `json:"address"`
	Via     string `json:"via"` // winbox, ssh, api, ...
	Changes int    `json:"changes"`
}

// ChangeMark: what every line about a change has in it (for LIKE).
const ChangeMark = "% by %:%@%"

// Changers: who changed the configuration in these messages, the most
// changes first.
func Changers(messages []string) []Changer {
	n := map[Changer]int{}
	for _, m := range messages {
		x := changedRE.FindStringSubmatch(m)
		if x == nil {
			continue
		}
		via := methodRE.FindString(x[3])
		if via == "" {
			via = x[3]
		}
		n[Changer{Account: x[4], Address: x[5], Via: via}]++
	}
	out := make([]Changer, 0, len(n))
	for c, k := range n {
		c.Changes = k
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Changes != b.Changes {
			return a.Changes > b.Changes
		}
		return a.Account+" "+a.Address+" "+a.Via < b.Account+" "+b.Address+" "+b.Via
	})
	return out
}

// LoginSource: the address of a "logged in from" line ("" if it is not one).
func LoginSource(msg string) string {
	if x := loginOkRE.FindStringSubmatch(msg); x != nil {
		return x[2]
	}
	return ""
}
