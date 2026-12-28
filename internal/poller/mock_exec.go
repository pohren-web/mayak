package poller

// Commands on the simulator (a multi-line command stops at its first error,
// as on a router with routeros.AsScript): enough RouterOS behaviour to exercise every
// write path without a router — errors in the RouterOS form, the read-only
// account refused, IP services that stay switched, an uplink that can be cut
// (the device stops answering for a while), the update check.

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

var mockState = struct {
	sync.Mutex
	services map[int64]map[string]bool // device -> service -> disabled (changed by commands)
	cutUntil map[int64]time.Time       // device -> no answer until
	bootedAt map[int64]time.Time       // device -> last simulated reboot
	upgraded map[int64]string          // device -> RouterOS installed by a simulated upgrade
	channel  map[int64]string          // device -> update channel set by a command
	bgpDown  map[int64]bool            // device (tag sim-bgp) -> its session disabled by a command
	bgpSince map[int64]time.Time       // device -> when its session was last established
}{services: map[int64]map[string]bool{}, cutUntil: map[int64]time.Time{}, bootedAt: map[int64]time.Time{}, upgraded: map[int64]string{},
	channel: map[int64]string{}, bgpDown: map[int64]bool{}, bgpSince: map[int64]time.Time{}}

// mockBGP: the BGP session of a simulated router tagged sim-bgp (SPEC M4.9):
// "to-isp-1", established unless "/routing bgp connection disable to-isp"
// took it down; "enable" brings it back, started anew. Others have none.
func mockBGP(t fleet.Target) []fleet.BGPSnap {
	if !hasTag(t, "sim-bgp") {
		return []fleet.BGPSnap{}
	}
	mockState.Lock()
	defer mockState.Unlock()
	since, ok := mockState.bgpSince[t.ID]
	if !ok {
		since = time.Now().Add(-26 * time.Hour)
		mockState.bgpSince[t.ID] = since
	}
	prefixes := 12
	s := fleet.BGPSnap{Name: "to-isp-1", Instance: "main", RemoteAddress: "192.0.2.254", RemoteAS: "65001", LocalAS: "65000",
		LastStarted: since.UTC().Format("2006-01-02 15:04:05.000"), Prefixes: &prefixes}
	if !mockState.bgpDown[t.ID] {
		s.Established, s.Uptime = true, routeros.FormatDuration(time.Since(since))
	}
	return []fleet.BGPSnap{s}
}

var mockChannelSet = regexp.MustCompile(`^/system package update set channel=(stable|long-term|testing|development)$`)

// mockUpdateChannel: the channel a simulated router installs from.
func mockUpdateChannel(id int64, build string) string {
	mockState.Lock()
	defer mockState.Unlock()
	if ch, ok := mockState.channel[id]; ok {
		return ch
	}
	return build
}

// mockLatest: the latest version of each channel as the simulated routers
// see it (their own update check).
var mockLatest = map[string]string{"stable": "7.24.4", "long-term": "7.23.5"}

// mockVersion: the RouterOS a simulated router runs — its own, or the one a
// simulated upgrade installed.
func mockVersion(id int64, seed uint32) (version, channel string) {
	ver := mockVersions[pickIdx(len(mockVersions), int64(seed>>3))]
	mockState.Lock()
	defer mockState.Unlock()
	if v, ok := mockState.upgraded[id]; ok {
		return v, ver.ch
	}
	return ver.v, ver.ch
}

func hasTag(t fleet.Target, tag string) bool {
	for _, x := range t.Tags {
		if x == tag {
			return true
		}
	}
	return false
}

var (
	mockServiceCmd = regexp.MustCompile(`^/ip service (disable|enable) ([a-z-]+)$|^/ip service set (?:\[find where name="([a-z-]+)" and !dynamic\]|([a-z-]+)) disabled=(yes|no|true|false)$`)
	mockPut        = regexp.MustCompile(`^:put "?([^"]*)"?$`)
	mockError      = regexp.MustCompile(`^:error "?([^"]*)"?$`)
	mockDelay      = regexp.MustCompile(`^:delay (\d+)(ms|s)?$`)
)

// MockCut: the device answers nothing until then (tests, demo).
func mockCut(id int64) bool {
	mockState.Lock()
	defer mockState.Unlock()
	return time.Now().Before(mockState.cutUntil[id])
}

func (m Mock) Exec(ctx context.Context, t fleet.Target, as Cred, script string) (string, error) {
	seed := fnv1a32(fmt.Sprintf("%d:%s", t.ID, t.Host))
	if t.Method == "snmp" {
		return "", &NotSentError{Reason: "SNMP-only device: no commands"}
	}
	m.mockUndoDue(ctx, t)
	if seed%17 == 0 || mockCut(t.ID) {
		return "", &NotSentError{Reason: "timeout"}
	}
	if as.Username == "" && t.Username == "" {
		return "", &NotSentError{Reason: "no account stored for this device: give one for this run"}
	}
	readOnly := as.Username == "" && t.WriteUsername == "" && seed%11 == 0 // an account for changes can write
	select {
	case <-ctx.Done():
		return "", &NotSentError{Reason: "timeout"}
	case <-time.After(20 * time.Millisecond):
	}
	if out, err, ok := m.mockUndo(ctx, t, readOnly, script); ok {
		return out, err
	}
	if out, err, ok := mockLease(t, seed, readOnly, script); ok {
		return out, err
	}
	if out, err, ok := mockWGAdd(t, readOnly, script); ok {
		return out, err
	}
	if out, err, ok := mockWGEdit(t, readOnly, script); ok {
		return out, err
	}
	return m.run(ctx, t, readOnly, script)
}

// run: the lines of a script, as a router runs them.
func (m Mock) run(ctx context.Context, t fleet.Target, readOnly bool, script string) (string, error) {
	seed := fnv1a32(fmt.Sprintf("%d:%s", t.ID, t.Host))
	var out strings.Builder
	for n, raw := range strings.Split(strings.ReplaceAll(script, "\r", ""), "\n") {
		line := strings.TrimSpace(raw)
		pos := fmt.Sprintf("line %d", n+1)
		write := strings.HasPrefix(line, "/") && !strings.Contains(line, " print") && !strings.HasSuffix(line, " get") ||
			strings.Contains(line, "firewall address-list add ") // the block script's :if (SPEC M9.4)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case mockDelay.MatchString(line):
			m := mockDelay.FindStringSubmatch(line)
			n, _ := strconv.Atoi(m[1])
			d := time.Duration(n) * time.Second
			if m[2] == "ms" {
				d = time.Duration(n) * time.Millisecond
			}
			select {
			case <-ctx.Done():
				return out.String(), ErrLost
			case <-time.After(d):
			}
		case mockError.MatchString(line):
			return out.String(), &CommandError{Line: fmt.Sprintf("%s (:error; %s)", mockError.FindStringSubmatch(line)[1], pos)}
		case line == ":put [/system device-mode get allowed-versions]":
			if hasTag(t, "sim-strict") { // a simulated router whose device-mode allows nothing we have
				out.WriteString("7.99+\r\n")
			} else {
				out.WriteString("7.13+,6.49.8+\r\n")
			}
		case line == ":put [/system package update get channel]":
			_, ch := mockVersion(t.ID, seed)
			out.WriteString(mockUpdateChannel(t.ID, ch) + "\r\n")
		case mockChannelSet.MatchString(line) && !readOnly:
			mockState.Lock()
			mockState.channel[t.ID] = mockChannelSet.FindStringSubmatch(line)[1]
			mockState.Unlock()
		case line == ":put [/system resource get version]":
			v, ch := mockVersion(t.ID, seed)
			fmt.Fprintf(&out, "%s (%s)\r\n", v, ch)
		case line == ":put [/system identity get name]":
			out.WriteString(t.Name + "\r\n")
		case line == ":put [/ip service print as-value]":
			var recs []string
			for i, sv := range mockServiceList(t.ID, seed) {
				recs = append(recs, fmt.Sprintf(".id=*%X;available-from=%s;disabled=%t;dynamic=false;name=%s;port=%d", i+1, sv.Allowed, sv.Disabled, sv.Name, sv.Port))
			}
			out.WriteString(strings.Join(recs, ";") + "\r\n")
		case mockPut.MatchString(line):
			out.WriteString(mockPut.FindStringSubmatch(line)[1] + "\r\n")
		case !strings.HasPrefix(line, "/") && !strings.HasPrefix(line, ":"):
			word, _, _ := strings.Cut(line, " ")
			return out.String(), &CommandError{Line: fmt.Sprintf("bad command name %s (%s column 1)", word, pos)}
		case write && readOnly:
			return out.String(), &CommandError{Line: fmt.Sprintf("not enough permissions (9) (%s; %s)", mockPath(line), pos)}
		case mockServiceCmd.MatchString(line):
			m := mockServiceCmd.FindStringSubmatch(line)
			name, off := m[2], m[1] == "disable"
			if m[5] != "" {
				name, off = m[3]+m[4], m[5] == "yes" || m[5] == "true"
			}
			mockState.Lock()
			if mockState.services[t.ID] == nil {
				mockState.services[t.ID] = map[string]bool{}
			}
			mockState.services[t.ID][name] = off
			mockState.Unlock()
		case strings.Contains(line, "disable ether1") || strings.Contains(line, "ether1 disabled=yes"):
			// the uplink: the router takes the command, then answers nothing for a while
			mockState.Lock()
			mockState.cutUntil[t.ID] = time.Now().Add(2 * time.Minute)
			mockState.Unlock()
			return out.String(), nil
		case line == "/routing bgp connection disable to-isp" || line == "/routing bgp connection enable to-isp":
			mockState.Lock()
			down := strings.HasSuffix(line, "disable to-isp")
			if !down && mockState.bgpDown[t.ID] {
				mockState.bgpSince[t.ID] = time.Now()
			}
			mockState.bgpDown[t.ID] = down
			mockState.Unlock()
		case line == "/system identity print":
			out.WriteString("  name: " + t.Name + "\r\n")
		case strings.Contains(line, " print"):
			out.WriteString("(the simulator has no data for " + mockPath(line) + ")\r\n")
		case line == "/system reboot":
			mockState.Lock()
			mockState.bootedAt[t.ID] = time.Now()
			mockState.Unlock()
			return out.String(), nil
		case line == "/system package update check-for-updates":
			v, build := mockVersion(t.ID, seed)
			ch := mockUpdateChannel(t.ID, build)
			latest := mockLatest[ch]
			status := "System is already up to date"
			if latest != v {
				status = "New version is available"
			}
			fmt.Fprintf(&out, "            channel: %s\r\n  installed-version: %s\r\n     latest-version: %s\r\n             status: %s\r\n",
				ch, v, latest, status)
		case line == "/system package update install" || line == `:execute "/system package update install"`: // over REST: a job of its own
			v, build := mockVersion(t.ID, seed)
			latest := mockLatest[mockUpdateChannel(t.ID, build)]
			if routeros.CompareVersions(latest, v) <= 0 { // RouterOS never installs an older build this way
				fmt.Fprintf(&out, "  installed-version: %s\r\n     latest-version: %s\r\n             status: System is already up to date\r\n", v, latest)
				continue
			}
			mockState.Lock()
			if hasTag(t, "sim-stuck") { // a simulated router that never comes back from its upgrade
				mockState.cutUntil[t.ID] = time.Now().Add(time.Hour)
			} else {
				mockState.upgraded[t.ID] = latest
				mockState.bootedAt[t.ID] = time.Now()
			}
			mockState.Unlock()
			return out.String(), ErrLost // downloading, then the reboot drops the connection
		}
	}
	return out.String(), nil
}

// mockServices applies what commands changed to the simulated services.
func mockServices(id int64, list []fleet.ServiceSnap) []fleet.ServiceSnap {
	mockState.Lock()
	defer mockState.Unlock()
	for i := range list {
		if off, ok := mockState.services[id][list[i].Name]; ok {
			list[i].Disabled = off
		}
	}
	return list
}

// mockBooted: time since the last simulated reboot, if one happened.
func mockBooted(id int64) (time.Duration, bool) {
	mockState.Lock()
	defer mockState.Unlock()
	at, ok := mockState.bootedAt[id]
	return time.Since(at), ok
}

// mockPath: "/system identity set name=x" -> "/system/identity/set", the
// form RouterOS names a command in its errors.
func mockPath(line string) string {
	var words []string
	for _, w := range strings.Fields(strings.TrimPrefix(line, "/")) {
		if strings.ContainsAny(w, "=[") {
			break
		}
		words = append(words, w)
	}
	return "/" + strings.Join(words, "/")
}
