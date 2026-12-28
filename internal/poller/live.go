package poller

// Live provider: real RouterOS devices over a persistent SSH session per
// device (ADR-0002, REVIEW BUG-5) with the host key pinned on first use
// (SEC-5), parsed by internal/routeros (BUG-6/BUG-12); or over the REST API
// with the certificate pinned the same way.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
	"mayak/internal/secret"

	"golang.org/x/crypto/ssh"
)

type Live struct {
	Store *fleet.Store
	Box   *secret.Box
	// AddressLists: the lists whose entries are counted every few minutes
	// (SPEC M17.6); nil or empty: none
	AddressLists func(fleet.Target) []string
	// SNMPFirst: this device's routine polls go over SNMP when it has a
	// community (SPEC M3.6); nil: never
	SNMPFirst func(fleet.Target) bool

	snmpWait time.Duration // for one SNMP answer, asked twice; 0 = 4 s (tests do not wait that long)

	mu      sync.Mutex
	clients map[slot]*liveSession
	rest    map[slot]*restSession
	extra   sync.Map // device id -> *extras (rates, services, neighbours, VLAN roles)
}

// slot: a device at its first or its second address (SPEC M17.8): a session
// each, so a check of the other address does not close the one in use.
type slot struct {
	id     int64
	second bool
}

func slotOf(t fleet.Target) slot { return slot{t.ID, t.OnSecond} }

type liveSession struct {
	key    string // connection parameters the session was opened with
	pinned string // the host key stored for the router then; "" = not known yet
	c      *routeros.Client
}

type restSession struct {
	key   string
	c     *routeros.REST
	fresh time.Time // last time the kept-alive connections were dropped
}

// The pinned certificate is checked at each TLS handshake, and RouterOS keeps
// an open connection going with the old certificate after it gets a new one:
// a fresh handshake at least this often, so a changed certificate stops the
// polls within a minute.
const restHandshakeEvery = time.Minute

func (l *Live) Forget(id int64) {
	l.extra.Delete(id)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range []slot{{id, false}, {id, true}} {
		if s, ok := l.clients[k]; ok {
			s.c.Close()
			delete(l.clients, k)
		}
		if s, ok := l.rest[k]; ok {
			s.c.Close()
			delete(l.rest, k)
		}
	}
}

// Close ends every open session (server shutdown).
func (l *Live) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, s := range l.clients {
		s.c.Close()
		delete(l.clients, id)
	}
	for id, s := range l.rest {
		s.c.Close()
		delete(l.rest, id)
	}
}

func (l *Live) Probe(ctx context.Context, t fleet.Target) fleet.Snapshot {
	if IsDemo(t) {
		return fleet.Snapshot{Status: "unknown", Error: "demo device: never contacted in live mode"}
	}
	if t.Method == "snmp" {
		return withVia(l.probeSNMP(ctx, t), "snmp")
	}
	if unpinnedSecond(t) {
		return fleet.Snapshot{Status: "offline", Error: errUnpinnedSecond.Error()}
	}
	as, err := l.proofOf(t)
	if err != nil {
		// never log in with an empty password instead (REVIEW SEC-11)
		return fleet.Snapshot{Status: "credentials-unreadable", Error: err.Error() + " (was the encryption key changed?)"}
	}
	first := l.snmpFirstOf(t)
	if first {
		if snap, ok := l.probeSNMPFirst(ctx, t); ok {
			return snap
		}
	}
	var snap fleet.Snapshot
	switch t.Method {
	case "rest":
		snap = withVia(l.probeREST(ctx, t, as), "rest")
	default:
		snap = withVia(l.probeSSH(ctx, t, as), "ssh")
	}
	if x := l.extrasOf(t.ID); first && snap.Status == "online" {
		x.keepFull(snap.Interfaces)
	} else {
		x.keepFull(nil)
	}
	return snap
}

// withVia: how an online poll read the device (SPEC M3.6).
func withVia(snap fleet.Snapshot, via string) fleet.Snapshot {
	if snap.Status == "online" {
		snap.Via = &via
	}
	return snap
}

// proof: what proves who Mayak is to a router: a password, or an SSH key
// (then no password is sent; queue 118).
type proof struct {
	password string
	key      ssh.Signer
}

func (s proof) none() bool { return s.password == "" && s.key == nil }

// proofOf t's account. A key is for SSH only: REST has passwords.
func (l *Live) proofOf(t fleet.Target) (proof, error) {
	if t.KeyEnc != "" && t.Method == "ssh" {
		private, err := l.Box.Decrypt(t.KeyEnc)
		if err != nil {
			return proof{}, errors.New("the stored SSH key cannot be decrypted")
		}
		key, err := routeros.ParseKey(private)
		return proof{key: key}, err
	}
	password, err := l.Box.Decrypt(t.PasswordEnc)
	if err != nil {
		return proof{}, errors.New("the stored password cannot be decrypted")
	}
	return proof{password: password}, nil
}

func (l *Live) session(t fleet.Target, as proof) *routeros.Client {
	key := strings.Join([]string{t.Host, strconv.Itoa(t.SSHPort), t.Username, t.PasswordEnc, t.KeyEnc}, "\x00")
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.clients == nil {
		l.clients = map[slot]*liveSession{}
	}
	if s, ok := l.clients[slotOf(t)]; ok {
		if s.key == key && s.pinned == "" && t.SSHHostKey != "" && t.SSHHostKey == s.c.Pin() {
			// the key this very session met first and had stored: another login
			// would prove nothing, and RouterOS counts them (ADR-0009)
			s.pinned = t.SSHHostKey
		}
		if s.key == key && s.pinned == t.SSHHostKey {
			return s.c
		}
		s.c.Close() // address, account or pinned key changed: new session
	}
	id := t.ID
	c := routeros.New(routeros.Config{
		Addr: net.JoinHostPort(strings.Trim(t.Host, "[]"), strconv.Itoa(t.SSHPort)), User: t.Username, Password: as.password, Key: as.key,
		PinnedKey: t.SSHHostKey, KeepAlive: 30 * time.Second, DialTimeout: 8 * time.Second,
		OnFirstUse: func(fp string) { l.Store.PinHostKey(context.Background(), id, fp) },
	})
	l.clients[slotOf(t)] = &liveSession{key: key, pinned: t.SSHHostKey, c: c}
	return c
}

func classify(err error) fleet.Snapshot {
	msg := err.Error()
	var changed *routeros.IdentityChangedError
	switch {
	case errors.As(err, &changed):
		seen := &fleet.Identity{SSHHostKey: changed.Presented}
		if errors.Is(err, routeros.ErrCertChanged) {
			seen = &fleet.Identity{TLSFingerprint: changed.Presented}
		}
		return fleet.Snapshot{Status: "key-changed", Presented: seen,
			Error: changed.Error() + " — accept it only if the router was replaced or reinstalled"}
	case errors.Is(err, routeros.ErrAuthFailed), strings.Contains(msg, "unable to authenticate"):
		return fleet.Snapshot{Status: "auth-failed", Error: "authentication failed"}
	case errors.Is(err, context.DeadlineExceeded):
		return fleet.Snapshot{Status: "offline", Error: "timeout"}
	default:
		return fleet.Snapshot{Status: "offline", Error: msg}
	}
}

// probeSSH: one session, one exec channel per command. The resource read is
// required; the rest is best effort.
func (l *Live) probeSSH(ctx context.Context, t fleet.Target, as proof) fleet.Snapshot {
	c := l.session(t, as)
	run := func(cmd string) (string, error) { return c.Run(ctx, cmd) }

	res, err := readResource(run)
	if err != nil {
		var bad *badOutput
		if errors.As(err, &bad) {
			return fleet.Snapshot{Status: "not-accessible", Error: bad.Error()}
		}
		return classify(err)
	}
	snap := snapshotFromResource(res)

	// the rest is best effort; a read this router refused is not asked again
	// with every poll — each refusal is a script error in the router's own log
	// (SPEC M16.5)
	x := l.extrasOf(t.ID)
	run = refusing(x, res.Version, run)
	chr := strings.HasPrefix(res.BoardName, "CHR") // no RouterBOARD, a system-id for the software-id

	out, err := "", errNotAsked
	if !chr {
		out, err = run("/system routerboard print without-paging")
	}
	if err == nil {
		rb := routeros.ParseKV(out)
		if v := rb["serial-number"]; v != "" {
			snap.Serial = &v
		}
		if snap.Board == nil && rb["model"] != "" {
			m := rb["model"]
			snap.Board = &m
		}
		snap.FirmwareCurrent, snap.FirmwareUpgrade = firmware(rb)
	}
	if out, err := run("/system health print without-paging"); err == nil {
		sensors := routeros.Sensors(routeros.ParseTable(out))
		snap.Health = healthSnaps(sensors)
		if v, ok := sensors.Temperature(); ok {
			snap.Temperature = &v
		}
		if v, ok := sensors.Voltage(); ok {
			snap.Voltage = &v
		}
	}
	tunnels := len(t.Tunnels) > 0 // watched ones in every poll, else with the slow cycle
	if out, err := run(":put [/interface print as-value]"); err == nil {
		snap.Interfaces = []fleet.IfaceSnap{}
		for _, i := range routeros.InterfacesFromAsValue(out) {
			snap.Interfaces = append(snap.Interfaces, fleet.IfaceSnap{Name: i.Name, Type: i.Type, MAC: i.MAC, Comment: i.Comment, Running: i.Running, Disabled: i.Disabled})
		}
		// device page (SPEC M4.1, M4.3): traffic every poll; the rest every few minutes
		if out, err := run(":put [/interface print stats as-value]"); err == nil {
			x.rates(snap.Interfaces, routeros.Counters(routeros.ParseAsValue(out)), time.Now())
		}
		if now := time.Now(); x.slowDue(now) {
			var vlans []routeros.Record
			var neighbors []routeros.Neighbor
			if out, err := run(":put [/system identity get name]"); err == nil { // SPEC M3.4
				if v := routeros.Identity(out); v != "" {
					snap.Identity = &v
				}
			}
			if out, err := run(":put [/ip service print as-value]"); err == nil {
				snap.Services = serviceSnaps(routeros.ServicesFromRecords(routeros.ParseAsValue(out)))
			}
			if out, err := run(":put [/system package update get channel]"); err == nil {
				if ch := strings.TrimSpace(out); ch != "" {
					snap.UpdateChannel = &ch
				}
			}
			// device-mode flagged (SPEC M9.3; RouterOS 7.17+; an older one errs: not read)
			if out, err := run(":put [/system device-mode get flagged]"); err == nil {
				if v := strings.TrimSpace(out); v == "true" || v == "false" {
					f := v == "true"
					snap.DevFlagged = &f
				}
			}
			// "detail": a plain print leaves out the protocol, the port at the
			// other end, the platform and the address (CHR 7.24.4)
			if recs, err := printSSH(run, "/ip neighbor print detail as-value"); err == nil {
				neighbors = routeros.NeighborsFromRecords(recs)
				fillFromARP(neighbors, func(mac string) ([]routeros.Record, error) {
					out, err := run(routeros.ARPCommand(mac))
					return routeros.ParseAsValue(out), err
				})
				snap.Neighbors = neighborSnaps(neighbors)
			}
			if out, err := run(":put [/interface list member print as-value]"); err == nil { // uplinks by list (M17.2)
				m := routeros.ParseAsValue(out)
				if m == nil {
					m = []routeros.Record{}
				}
				x.members(m)
			}
			if out, err := run(":put [/interface bridge vlan print as-value]"); err == nil {
				vlans = routeros.ParseAsValue(out)
				if vlans == nil {
					vlans = []routeros.Record{}
				}
			}
			snap.AddressLists = l.countListsSSH(t, run)
			snap.SFP = sfpSSH(run)                                          // SFP optics (SPEC M3.5)
			if out, err := run(routeros.EthernetRatesCommand); err == nil { // port speeds (queue 38)
				x.speedsRead(routeros.ParseRates(out))
			}
			// LTE radio (SPEC M4.8): only a router with an LTE interface is asked
			if hasLTE(snap.Interfaces) {
				snap.LTE = lteSSH(run)
			} else if snap.Interfaces != nil {
				snap.LTE = []fleet.LTESnap{}
			}
			snap.WiFi = wifiSSH(snap.Interfaces, run) // Wi-Fi (SPEC M4.5): only a router with Wi-Fi interfaces is asked
			snap.Routing = routingSSH(run)            // route counts, IPv6 and OSPF neighbours (SPEC M4.11, M4.9)
			// when the certificates end (SPEC M16.7): names and dates, never a key.
			// A plain as-value leaves "invalid-after" out (CHR 7.24.4): asked by name
			if out, err := run(":put [/certificate print as-value proplist=name,common-name,invalid-after]"); err == nil {
				snap.Certs = certSnaps(routeros.CertsFromRecords(routeros.ParseAsValue(out)))
			}
			stateSSH(run, &snap) // clock, accounts, DHCP pools (queue 63-65)
			tunnels = true
			x.slow(now, vlans, neighbors, true)
		}
		x.apply(snap.Interfaces)
	}
	if tunnels { // queue 66
		snap.Tunnels = tunnelsSSH(snap.Interfaces, run)
	}
	// BGP sessions every poll: a session going down is an event (SPEC M4.9, M10)
	if out, err := run(":put [/routing bgp session print as-value]"); err == nil {
		snap.BGP = bgpSnaps(routeros.BGPSessionsFromRecords(routeros.ParseAsValue(out)))
	}
	// every address the router may send syslog from (SPEC M8.2)
	if out, err := run(":put [/ip address print as-value]"); err == nil {
		recs := routeros.ParseAsValue(out)
		snap.Addresses = routeros.AddressesFromRecords(recs)
		if out6, err := run(":put [/ipv6 address print as-value]"); err == nil { // the ipv6 package may be off
			recs6 := routeros.ParseAsValue(out6)
			snap.Addresses = append(snap.Addresses, routeros.AddressesFromRecords(recs6)...)
			recs = append(recs, recs6...)
		}
		withAddresses(snap.Interfaces, routeros.AddressesByInterface(recs)) // uplinks (SPEC M17.2)
	}
	if out, err := run(":put [/system device-mode get mode]"); err == nil && validToken(strings.TrimSpace(out)) {
		m := strings.TrimSpace(out)
		snap.DevMode = &m
	}
	id := "software-id"
	if chr {
		id = "system-id"
	}
	if out, err := run(":put [/system license get " + id + "]"); err == nil && validToken(strings.TrimSpace(out)) {
		v := strings.TrimSpace(out)
		snap.SoftwareID = &v
	}
	// read-only badge: the account's group has no "write" policy (SPEC M2.5)
	if safeName(t.Username) {
		cmd := fmt.Sprintf(`:put [/user group get [/user get [find where name="%s"] group] policy]`, t.Username)
		if out, err := run(cmd); err == nil && strings.Contains(out, "read") {
			ro := !hasPolicy(out, "write")
			snap.ReadOnly = &ro
		}
	}
	return snap
}

// errNotAsked: a best-effort read the router refused before (extras.refused).
var errNotAsked = errors.New("not asked: the router refused this read before")

// refusing wraps run so that a read this router refused is not asked again
// while it runs the same version (refusedFor). RouterOS refuses over SSH
// either with a non-zero exit status or - for an unknown command - with exit
// status 0 and the error as text: a cAP ac, which has no /system health,
// answers "bad command name health (line 1 column 9)". Both leave a script
// error in the router's log, so both count (SPEC M16.5).
func refusing(x *extras, version string, ask func(string) (string, error)) func(string) (string, error) {
	return func(cmd string) (string, error) {
		if x.refused(cmd, version, time.Now()) {
			return "", errNotAsked
		}
		out, err := ask(cmd)
		if err == nil {
			if line, failed := routeros.CommandFailed(out); failed {
				x.refuse(cmd, version, time.Now())
				return "", fmt.Errorf("%s: refused: %s", cmd, line)
			}
		}
		if routeros.IsCommandError(err) {
			x.refuse(cmd, version, time.Now())
		}
		return out, err
	}
}

// badOutput: the device answered, but not in a form we understand.
type badOutput struct{ err error }

func (b *badOutput) Error() string { return "unexpected /system resource output: " + b.err.Error() }

// readResource prefers :serialize to=json (exact byte counts) and falls back
// to `print as-value` when the command is refused (older RouterOS) or its
// output does not decode. Connection errors are returned as they are.
func readResource(run func(string) (string, error)) (routeros.Resource, error) {
	out, err := run(":put [:serialize to=json [/system resource print as-value]]")
	if err != nil && !routeros.IsCommandError(err) {
		return routeros.Resource{}, err
	}
	if err == nil {
		if res, perr := routeros.ResourceFromJSON(out); perr == nil {
			return res, nil
		}
	}
	out, err = run(":put [/system resource print as-value]")
	if err != nil && !routeros.IsCommandError(err) {
		return routeros.Resource{}, err
	}
	if err != nil {
		return routeros.Resource{}, &badOutput{err}
	}
	res, perr := routeros.ResourceFromAsValue(out)
	if perr != nil {
		return routeros.Resource{}, &badOutput{perr}
	}
	return res, nil
}

func snapshotFromResource(res routeros.Resource) fleet.Snapshot {
	snap := fleet.Snapshot{Status: "online"}
	str := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	snap.RouterOS, snap.Channel, snap.Board, snap.Arch = str(res.Version), str(res.Channel), str(res.BoardName), str(res.Arch)
	cpu := float64(res.CPULoad)
	snap.CPU = &cpu
	if pct, ok := res.MemoryUsedPct(); ok {
		m := float64(pct)
		snap.Memory = &m
	}
	up := routeros.FormatDuration(res.Uptime)
	snap.Uptime = &up
	snap.Storage = storageSnap(res) // queue 63
	return snap
}

// firmware: the RouterBOARD firmware now and the one the installed RouterOS
// brings (/system routerboard current-firmware, upgrade-firmware).
func firmware(rb map[string]string) (current, upgrade *string) {
	if v := rb["current-firmware"]; v != "" {
		current = &v
	}
	if v := rb["upgrade-firmware"]; v != "" {
		upgrade = &v
	}
	return current, upgrade
}

func hasPolicy(list, p string) bool {
	for _, x := range strings.FieldsFunc(strings.TrimSpace(list), func(r rune) bool { return r == ',' || r == ';' }) {
		if x == p {
			return true
		}
	}
	return false
}

// restReadOnly: the user's group, then its policy (two queries by name).
func restReadOnly(get func(string, any) error, user string) (readOnly, ok bool) {
	if user == "" {
		return false, false
	}
	var users []map[string]string
	if get("/user?name="+url.QueryEscape(user)+"&.proplist=name,group", &users) != nil || len(users) != 1 || users[0]["group"] == "" {
		return false, false
	}
	var groups []map[string]string
	if get("/user/group?name="+url.QueryEscape(users[0]["group"])+"&.proplist=name,policy", &groups) != nil || len(groups) != 1 {
		return false, false
	}
	policy := groups[0]["policy"]
	if !hasPolicy(policy, "read") {
		return false, false
	}
	return !hasPolicy(policy, "write"), true
}

// safeName: usable inside a RouterOS string literal without escaping.
func safeName(s string) bool {
	return s != "" && !strings.ContainsAny(s, "\"\\$[]{};\r\n")
}

// validToken: a one-word answer, not an error message.
func validToken(s string) bool { return s != "" && !strings.ContainsAny(s, " \t:") }

// ---- REST --------------------------------------------------------------------

// restClient: one client per device, reused between polls (keep-alive), with
// the certificate pinned on first use (SEC-5).
func (l *Live) restClient(t fleet.Target, as proof) *routeros.REST {
	scheme := "https"
	if t.APIPort == 80 {
		scheme = "http"
	}
	base := fmt.Sprintf("%s://%s/rest", scheme, net.JoinHostPort(strings.Trim(t.Host, "[]"), strconv.Itoa(t.APIPort)))
	key := strings.Join([]string{base, t.Username, t.PasswordEnc, t.TLSCert}, "\x00")
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rest == nil {
		l.rest = map[slot]*restSession{}
	}
	if s, ok := l.rest[slotOf(t)]; ok {
		if s.key == key {
			if time.Since(s.fresh) >= restHandshakeEvery {
				s.c.Close() // idle connections only: the next request shakes hands again
				s.fresh = time.Now()
			}
			return s.c
		}
		s.c.Close()
	}
	id := t.ID
	c := routeros.NewREST(routeros.RESTConfig{BaseURL: base, User: t.Username, Password: as.password, PinnedCert: t.TLSCert,
		OnFirstUse: func(fp string) { l.Store.PinCertificate(context.Background(), id, fp) }})
	l.rest[slotOf(t)] = &restSession{key: key, c: c, fresh: time.Now()}
	return c
}

func (l *Live) probeREST(ctx context.Context, t fleet.Target, as proof) fleet.Snapshot {
	c := l.restClient(t, as)
	get := func(path string, dst any) error { return c.Get(ctx, path, dst) }
	var raw map[string]string
	if err := get("/system/resource", &raw); err != nil {
		return classify(err)
	}
	res, err := routeros.ResourceFromRecord(raw)
	if err != nil {
		return fleet.Snapshot{Status: "offline", Error: "unexpected /system/resource answer: " + err.Error()}
	}
	snap := snapshotFromResource(res)
	var rb map[string]string
	if get("/system/routerboard", &rb) == nil && rb["serial-number"] != "" {
		v := rb["serial-number"]
		snap.Serial = &v
		snap.FirmwareCurrent, snap.FirmwareUpgrade = firmware(rb)
	}
	// the second half of the identity (SPEC M2.6): a CHR has a system-id instead
	var lic map[string]string
	if get("/system/license", &lic) == nil {
		id := lic["software-id"]
		if id == "" {
			id = lic["system-id"]
		}
		if validToken(id) {
			snap.SoftwareID = &id
		}
	}
	// read-only badge over REST too (SPEC M2.5): the account's group has no "write" policy
	if ro, ok := restReadOnly(get, t.Username); ok {
		snap.ReadOnly = &ro
	}
	var health []map[string]string
	if get("/system/health", &health) == nil {
		sensors := routeros.Sensors{}
		for _, h := range health {
			sensors = append(sensors, routeros.Record{"name": h["name"], "value": h["value"], "type": h["type"]})
		}
		snap.Health = healthSnaps(sensors)
		if v, ok := sensors.Temperature(); ok {
			snap.Temperature = &v
		}
		if v, ok := sensors.Voltage(); ok {
			snap.Voltage = &v
		}
	}
	var addrs []routeros.Record
	addrsRead := false
	if get("/ip/address", &addrs) == nil {
		addrsRead = true
		snap.Addresses = routeros.AddressesFromRecords(addrs)
		var addrs6 []routeros.Record
		if get("/ipv6/address", &addrs6) == nil {
			snap.Addresses = append(snap.Addresses, routeros.AddressesFromRecords(addrs6)...)
			addrs = append(addrs, addrs6...)
		}
	}
	tunnels := len(t.Tunnels) > 0 // watched ones in every poll, else with the slow cycle
	var ifaces []map[string]string
	if get("/interface", &ifaces) == nil {
		snap.Interfaces = []fleet.IfaceSnap{}
		recs := make([]routeros.Record, 0, len(ifaces))
		for _, i := range ifaces {
			snap.Interfaces = append(snap.Interfaces, fleet.IfaceSnap{Name: i["name"], Type: i["type"], MAC: i["mac-address"],
				Comment: i["comment"], Running: i["running"] == "true", Disabled: i["disabled"] == "true"})
			recs = append(recs, routeros.Record(i))
		}
		if addrsRead {
			withAddresses(snap.Interfaces, routeros.AddressesByInterface(addrs)) // uplinks (SPEC M17.2)
		}
		x := l.extrasOf(t.ID)
		x.rates(snap.Interfaces, routeros.Counters(recs), time.Now()) // /rest/interface carries rx-byte/tx-byte
		if now := time.Now(); x.slowDue(now) {
			var svc, nb, vl []routeros.Record
			var ident map[string]string
			if get("/system/identity", &ident) == nil { // SPEC M3.4
				if v := routeros.Identity(ident["name"]); v != "" {
					snap.Identity = &v
				}
			}
			if get("/ip/service", &svc) == nil {
				snap.Services = serviceSnaps(routeros.ServicesFromRecords(svc))
			}
			var upd map[string]string
			if get("/system/package/update", &upd) == nil && upd["channel"] != "" {
				ch := upd["channel"]
				snap.UpdateChannel = &ch
			}
			var dm map[string]string
			if get("/system/device-mode", &dm) == nil {
				if m := dm["mode"]; validToken(m) {
					snap.DevMode = &m
				}
				if v := dm["flagged"]; v == "true" || v == "false" {
					f := v == "true"
					snap.DevFlagged = &f
				}
			}
			var neighbors []routeros.Neighbor
			if get("/ip/neighbor", &nb) == nil {
				neighbors = routeros.NeighborsFromRecords(nb)
				fillFromARP(neighbors, func(mac string) ([]routeros.Record, error) {
					var recs []routeros.Record
					err := get(routeros.ARPPath(mac), &recs)
					return recs, err
				})
				snap.Neighbors = neighborSnaps(neighbors)
			}
			var members []routeros.Record
			if get("/interface/list/member", &members) == nil { // uplinks by list (M17.2)
				if members == nil {
					members = []routeros.Record{}
				}
				x.members(members)
			}
			var vlans []routeros.Record
			if get("/interface/bridge/vlan", &vl) == nil {
				vlans = vl
				if vlans == nil {
					vlans = []routeros.Record{}
				}
			}
			snap.AddressLists = l.countListsREST(t, get)
			snap.SFP = sfpREST(ctx, c)      // SFP optics (SPEC M3.5)
			x.speedsRead(ratesREST(ctx, c)) // port speeds (queue 38)
			// LTE radio (SPEC M4.8)
			if hasLTE(snap.Interfaces) {
				snap.LTE = lteREST(ctx, c)
			} else if snap.Interfaces != nil {
				snap.LTE = []fleet.LTESnap{}
			}
			snap.WiFi = wifiREST(ctx, snap.Interfaces, c) // Wi-Fi (SPEC M4.5)
			snap.Routing = routingREST(get)               // SPEC M4.11, M4.9
			var certs []routeros.Record
			if get("/certificate", &certs) == nil {
				snap.Certs = certSnaps(routeros.CertsFromRecords(certs))
			}
			stateREST(get, &snap) // clock, accounts, DHCP pools (queue 63-65)
			tunnels = true
			x.slow(now, vlans, neighbors, true)
		}
		x.apply(snap.Interfaces)
	}
	if tunnels { // queue 66
		snap.Tunnels = tunnelsREST(snap.Interfaces, get)
	}
	var bgp []routeros.Record
	if get("/routing/bgp/session", &bgp) == nil {
		snap.BGP = bgpSnaps(routeros.BGPSessionsFromRecords(bgp))
	}
	return snap
}

// healthSnaps: the sensors worth keeping (SPEC M3.4); never nil once read.
func healthSnaps(s routeros.Sensors) []fleet.HealthSensor {
	out := []fleet.HealthSensor{}
	for _, v := range s.List() {
		out = append(out, fleet.HealthSensor{Name: v.Name, Value: v.Value, Type: v.Type})
	}
	return out
}

func certSnaps(list []routeros.Cert) []fleet.CertSnap {
	out := make([]fleet.CertSnap, 0, len(list))
	for _, c := range list {
		out = append(out, fleet.CertSnap{Name: c.Name, CommonName: c.CommonName, Expires: c.InvalidAfter})
	}
	return out
}

func bgpSnaps(list []routeros.BGPSession) []fleet.BGPSnap {
	out := make([]fleet.BGPSnap, 0, len(list))
	for _, s := range list {
		b := fleet.BGPSnap{Name: s.Name, Instance: s.Instance, RemoteAddress: s.RemoteAddress, RemoteAS: s.RemoteAS, LocalAS: s.LocalAS,
			Established: s.Established, LastStarted: s.LastStarted, Prefixes: s.Prefixes}
		if s.Established {
			b.Uptime = routeros.FormatDuration(s.Uptime)
		}
		out = append(out, b)
	}
	return out
}

// ---- configuration export (backups, SPEC M7) ----------------------------------

// Export runs /export over a separate SSH connection (a long export must not
// hold up the device's polls), checking the same pinned host key. Only reads:
// a read-only account suffices, and without the "sensitive" policy RouterOS
// leaves secrets out.
func (l *Live) Export(ctx context.Context, t fleet.Target) (string, error) {
	if IsDemo(t) {
		return "", errors.New("demo device: never contacted in live mode")
	}
	if unpinnedSecond(t) {
		return "", errUnpinnedSecond
	}
	as, err := l.proofOf(t)
	if err != nil || t.Username == "" || as.none() {
		return "", errors.New("no SSH user and password stored for this device")
	}
	id := t.ID
	c := routeros.New(routeros.Config{
		Addr: net.JoinHostPort(strings.Trim(t.Host, "[]"), strconv.Itoa(t.SSHPort)), User: t.Username, Password: as.password, Key: as.key,
		PinnedKey: t.SSHHostKey, DialTimeout: 8 * time.Second, RetryRefused: true, // the backup an upgrade starts with, at night too
		OnFirstUse: func(fp string) { l.Store.PinHostKey(context.Background(), id, fp) },
	})
	defer c.Close()
	out, err := c.Run(ctx, "/export")
	if err != nil {
		return out, classifyExport(err)
	}
	return out, nil
}

func classifyExport(err error) error {
	snap := classify(err)
	// a router that is off is no slow export (queue 203)
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		if op.Timeout() {
			return errors.New("the router does not answer")
		}
		return errors.New("the router did not answer: " + snap.Error)
	}
	if snap.Status == "offline" && snap.Error == "timeout" {
		return errors.New("the export did not finish in time")
	}
	return errors.New(snap.Error)
}

// PingOut: the router pings target out of iface (SPEC M16.3) — over its SSH
// session or REST, with the account of the poll (a read; RouterOS asks for
// the "test" policy). Never a demo device.
func (l *Live) PingOut(ctx context.Context, t fleet.Target, iface string, target netip.Addr, count int, every time.Duration) (routeros.PingResult, error) {
	var none routeros.PingResult
	if IsDemo(t) {
		return none, errors.New("demo device: never contacted in live mode")
	}
	if t.Method == "snmp" {
		return none, errors.New("not pinged over SNMP")
	}
	if unpinnedSecond(t) {
		return none, errUnpinnedSecond
	}
	as, err := l.proofOf(t)
	if err != nil {
		return none, err
	}
	r := none
	if t.Method == "rest" {
		r, err = l.restClient(t, as).Ping(ctx, target, iface, count, every)
	} else {
		var out string
		if out, err = l.session(t, as).Run(ctx, routeros.PingCommand(target, iface, count, every)); err == nil {
			r, err = routeros.ParsePing(out, count)
		} else if out != "" {
			err = errors.New(strings.TrimSpace(out))
		}
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "permission") {
		err = errors.New("the router refused the ping: the account needs the \"test\" policy")
	}
	return r, err
}
