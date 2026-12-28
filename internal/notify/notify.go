// Package notify delivers events to webhooks (SPEC M10): JSON, ntfy, Discord
// or a custom request, signed with HMAC-SHA256 when a secret is set, one
// attempt with a 10 s timeout. Device events reach a webhook only for the
// sites and tags it names; events about no device reach every webhook that
// takes them. An offline router can be held back: told only if it stays
// down for the webhook's hold time — then its return is not told either.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mayak/internal/backup"
	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/logrules"
	"mayak/internal/poller"
	"mayak/internal/scan"
	"mayak/internal/vpnwatch"
)

// Events a webhook can take, in the order the UI lists them.
var Events = []struct {
	Name  string `json:"name"`
	Title string `json:"title"`
}{
	{"device.offline", "A router stops answering"},
	{"device.not-accessible", "A router answers but cannot be read (account, key, other device)"},
	{"device.still-offline", "A router is still down: a reminder every few hours (set below) while it stays so"},
	{"device.online", "A router answers again"},
	{"device.rebooted", "A router restarted (its uptime went back)"},
	{"device.upgraded", "A router runs another RouterOS version"},
	{"device.resumed", "A paused router is polled again (its pause ran out or was ended)"},
	{"backup.complete", "A configuration backup was taken"},
	{"backup.failed", "A configuration backup failed or is incomplete"},
	{"backup.changed", "The configuration changed since the backup before (numbers of lines only, no text)"},
	{"config.notable", "A change that matters for a router's protection: a new account, a service or VPN switched on, a firewall rule that drops removed (kinds only, no rules)"},
	{"upgrade.complete", "An upgrade run ended (counts only, no router names)"},
	{"routeros.new-version", "MikroTik released a new RouterOS in a channel"},
	{"security.patch", "MikroTik released security fixes in a branch your routers run"},
	{"cve.new", "A new CVE affects the RouterOS version of some of your routers"},
	{"ids.detected", "An address failed to log in to your routers too often (syslog)"},
	{"auth.failed", "One address failed to sign in to Mayak itself too often (Settings → Sign-in)"},
	{"ids.paused", "Auto blocking went back to audit mode (too many blocks within an hour)"},
	{"ids.resumed", "Auto blocking is on again by itself, some time after that stop"},
	{"metric.exceeded", "CPU, RAM or temperature stayed above its threshold, an address list or a DHCP pool reached its limit, the flash memory is nearly full, the clock is off or an uplink works badly"},
	{"metric.recovered", "It is back at or under the threshold"},
	{"device.flagged", "RouterOS flagged a router (device-mode): its configuration looked suspicious"},
	{"certificate.expiring", "A certificate on a router ends within the days set (Settings), or has ended"},
	{"lte.limit", "A router's LTE data this month reached the warning share of its limit, or the limit (set on the device page)"},
	{"bgp.down", "A BGP session went down"},
	{"bgp.up", "A BGP session is established (again)"},
	{"bgp.reset", "A BGP session was reset between two polls"},
	{"uplink.down", "An uplink (provider link) stopped running"},
	{"uplink.up", "An uplink runs again"},
	{"uplink.address", "An uplink got another address"},
	{"port.speed", "An uplink runs at another speed (e.g. 1G to 100M: a cable or the provider's port)"},
	{"uplink.silent", "An uplink runs but the provider does not answer: no target answered the router's ping out of it (Settings: uplink probe)"},
	{"uplink.answers", "An uplink's provider answers again"},
	{"port.down", "A watched port stopped running, was switched off or is gone (ports are chosen on the device page)"},
	{"port.up", "A watched port runs again"},
	{"tunnel.down", "A watched tunnel (WireGuard or IPsec, chosen on the device page) stopped working"},
	{"tunnel.up", "A watched tunnel works again"},
	{"address.second", "A router is polled at its second address: the first stopped answering"},
	{"address.first", "A router is polled at its first address again"},
	{"address.second-down", "A router's second address does not answer (or not as the same router)"},
	{"address.second-up", "A router's second address answers again"},
	{"log.rule", "A log rule fired: N matching lines within M minutes from one router"},
	{"log.silent", "A router stopped sending its log (after the hours set in Settings → Logs)"},
	{"log.heard", "A router sends its log again after such a silence"},
	{"vpn.failed", "A router refused many VPN logins within 15 minutes, as its log says (Settings → Alerts)"},
	{"scan.found", "The scan once a day found a MikroTik that is not in Mayak (Scan Network); each address is told once"},
	{"mayak.copy-failed", "The nightly copy of Mayak's own database failed (Settings → Backups)"},
	{"summary.daily", "The morning summary: once a day, what is down, needs attention, failed backups, new CVEs, slow uplinks (hour: Settings → Alerts)"},
	{"heartbeat", "Mayak runs and polls — every few minutes, for a watchdog outside that raises the alarm when it stops"},
}

// Known: an event a webhook can take.
func Known(name string) bool {
	for _, e := range Events {
		if e.Name == name {
			return true
		}
	}
	return false
}

// Event: something to tell. DeviceID 0: not about one device. Summary: its
// text in the language of the webhook it goes to, set when it is told (Text).
type Event struct {
	Type     string
	At       time.Time
	DeviceID int64
	Summary  string
	Data     map[string]any
	// AsUplink, of a watched port: the same poll told it as an uplink, too
	AsUplink bool
}

type Service struct {
	Store   *fleet.Store
	Version string
	Client  *http.Client    // nil: Guarded()
	Backoff []time.Duration // waits before the retries of a webhook with retries (default 30 s, 2 min, 10 min)
	// CVEs of a RouterOS version (cves.Service), for the morning summary; nil: none
	// CopyProblem: "failed", "old" or "" - the copies of the own database, for the summary
	CopyProblem func(ctx context.Context) string
	// Differing: how many rules of the reference configuration each device
	// differs from (queue 70); nil: not told
	Differing func(ctx context.Context) (map[int64]int, error)
	// LogSilence: which routers stopped sending their log (queue 61); nil: not told
	LogSilence *fleet.LogSilence
	CVEs       func(ctx context.Context, version string) ([]string, error)
	Tick       time.Duration // how often due retries are looked for (default 5 s)
	CertTick   time.Duration // how often certificates' ends are looked at (default 10 minutes)
	LTETick    time.Duration // how often LTE use is held against the limits (default 10 minutes)
	RemindTick time.Duration // how often routers still down are looked at for reminders (default 1 minute)
	// RestoreGrace: after a start, a held event already due waits this long
	// for the first polls (default 3 minutes)
	RestoreGrace time.Duration

	queue    chan Event
	once     sync.Once
	mu       sync.Mutex
	held     map[heldKey]*time.Timer // an offline (or an uplink down) held back
	slots    chan struct{}           // deliveries at once
	retrying atomic.Bool             // a retry round is running
}

func (s *Service) init() {
	s.once.Do(func() {
		s.queue = make(chan Event, 1000)
		s.held = map[heldKey]*time.Timer{}
		s.slots = make(chan struct{}, 4)
		if s.Client == nil {
			s.Client = Guarded()
		}
		if s.Backoff == nil {
			s.Backoff = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute}
		}
		if s.Tick == 0 {
			s.Tick = 5 * time.Second
		}
		if s.RemindTick == 0 {
			s.RemindTick = time.Minute
		}
		if s.RestoreGrace == 0 {
			s.RestoreGrace = 3 * time.Minute
		}
	})
}

// Run delivers the events emitted until ctx ends.
func (s *Service) Run(ctx context.Context) {
	s.init()
	guard.Do("webhooks: held events", func() { s.restoreHeld(ctx) })
	tick := time.NewTicker(s.Tick)
	defer tick.Stop()
	remind := time.NewTicker(s.RemindTick)
	defer remind.Stop()
	for {
		select {
		case <-remind.C:
			guard.Do("webhooks: reminders", func() { s.remind(ctx) })
		case <-tick.C:
			if s.retrying.CompareAndSwap(false, true) { // never ahead of the events queue
				guard.Go("webhooks: retries", func() {
					defer s.retrying.Store(false)
					s.retryDue(ctx)
				})
			}
		case <-ctx.Done():
			s.mu.Lock()
			for k, t := range s.held {
				t.Stop()
				delete(s.held, k)
			}
			s.mu.Unlock()
			return
		case ev := <-s.queue:
			guard.Do("webhooks: event "+ev.Type, func() { s.dispatch(ctx, ev) })
		}
	}
}

// Emit queues an event; a full queue drops it (the poller must not wait).
func (s *Service) Emit(ev Event) {
	s.init()
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	select {
	case s.queue <- ev:
	default:
		slog.Warn("webhooks: the queue is full, an event is dropped", "event", ev.Type)
	}
}

// Publish takes the poller's events (a poller.Publisher next to the WebSocket hub).
func (s *Service) Publish(ev poller.Event) {
	p := ev.Payload
	id, _ := p["deviceId"].(int64)
	switch p["type"] {
	case "device-transition":
		from, _ := p["from"].(string)
		to, _ := p["to"].(string)
		var typ string
		switch {
		case to == "offline":
			typ = "device.offline"
		case to == "online" && from != "online":
			typ = "device.online"
		case notAccessible(to):
			typ = "device.not-accessible"
		default:
			return // stale (our poller, not the router), disabled, unknown
		}
		s.Emit(Event{Type: typ, DeviceID: id, Data: map[string]any{"from": from, "to": to}})
	case "device-rebooted":
		s.Emit(Event{Type: "device.rebooted", DeviceID: id, Data: map[string]any{"uptime": p["uptime"], "before": p["before"]}})
	case "device-upgraded":
		s.Emit(Event{Type: "device.upgraded", DeviceID: id, Data: map[string]any{"from": p["from"], "to": p["to"]}})
	case "device-flagged":
		s.Emit(Event{Type: "device.flagged", DeviceID: id})
	case "bgp-session": // the poller compares each read of the sessions with the last
		state, _ := p["state"].(string)
		s.Emit(Event{Type: "bgp." + state, DeviceID: id, Data: map[string]any{"session": p["session"], "remoteAddress": p["remoteAddress"],
			"remoteAs": p["remoteAs"], "uptime": p["uptime"]}})
	case "uplink": // the poller compares each read of the uplinks with the last (SPEC M17.2)
		state, _ := p["state"].(string)
		if state == "speed" { // queue 42
			s.Emit(Event{Type: "port.speed", DeviceID: id, Data: map[string]any{"interface": p["interface"], "comment": p["comment"],
				"from": p["from"], "to": p["to"], "slower": p["slower"]}})
			return
		}
		if state == "silent" || state == "answers" { // the probe (SPEC M16.3)
			s.Emit(Event{Type: "uplink." + state, DeviceID: id, Data: map[string]any{"interface": p["interface"], "comment": p["comment"], "target": p["target"]}})
			return
		}
		s.Emit(Event{Type: "uplink." + state, DeviceID: id, Data: map[string]any{"interface": p["interface"], "comment": p["comment"],
			"addresses": p["addresses"], "previousAddresses": p["before"]}})
	case "port": // the poller compares each read of the watched ports with the stored one (queue 90)
		state, _ := p["state"].(string)
		as, _ := p["asUplink"].(bool)
		s.Emit(Event{Type: "port." + state, DeviceID: id, AsUplink: as, Data: map[string]any{"interface": p["interface"], "comment": p["comment"],
			"gone": p["gone"], "disabled": p["disabled"], "uplink": p["uplink"]}})
	case "tunnel": // the poller compares each read of the watched tunnels with the last (queue 66)
		state, _ := p["state"].(string)
		s.Emit(Event{Type: "tunnel." + state, DeviceID: id, Data: map[string]any{"tunnel": p["tunnel"], "tunnelId": p["tunnelId"], "kind": p["kind"], "detail": p["detail"]}})
	case "second-address": // the poller (SPEC M17.8)
		state, _ := p["state"].(string)
		typ := map[string]string{"second": "address.second", "first": "address.first", "down": "address.second-down", "up": "address.second-up"}[state]
		if typ == "" {
			return
		}
		data := map[string]any{"address": p["address"]}
		if e, _ := p["error"].(string); e != "" {
			data["error"] = e
		}
		s.Emit(Event{Type: typ, DeviceID: id, Data: data})
	case "metric-alert": // alerts.Watcher
		typ := "metric.exceeded"
		if p["state"] == "recovered" {
			typ = "metric.recovered"
		}
		data := map[string]any{"metric": p["metric"], "value": p["value"], "threshold": p["threshold"]}
		for _, k := range []string{"samples", "reason", "interface", "comment"} {
			if v, ok := p[k]; ok {
				data[k] = v
			}
		}
		s.Emit(Event{Type: typ, DeviceID: id, Data: data})
	case "command-run": // the end of a run (ops.Runner); only upgrades are told, with counts — never router names
		if p["kind"] != "upgrade" {
			return
		}
		s.Emit(Event{Type: "upgrade.complete", Data: map[string]any{"runId": p["runId"], "by": p["by"], "status": p["status"], "ok": p["ok"], "failed": p["failed"], "held": p["held"]}})
	}
}

// LogRule: a log rule fired (logrules.Service, SPEC M17.4).
func (s *Service) LogRule(f logrules.Fire) {
	last := ""
	if len(f.Sample) > 0 {
		last = f.Sample[len(f.Sample)-1]
	}
	s.Emit(Event{Type: "log.rule", DeviceID: f.DeviceID, At: f.At, Data: map[string]any{"rule": f.Rule.Name, "ruleId": f.Rule.ID,
		"lines": f.Lines, "minutes": f.Rule.Minutes, "last": last}})
}

// NewVersion: MikroTik released a new RouterOS in a channel (updates.Service).
func (s *Service) NewVersion(channel, version, previous string) {
	s.Emit(Event{Type: "routeros.new-version", Data: map[string]any{"channel": channel, "version": version, "previous": previous}})
}

// SecurityPatch: a version with security fixes newer than routers of the
// fleet in its branch (updates.Service.Scan, SPEC M9.2). Counts only: it
// reaches every webhook that takes it, whatever its sites.
func (s *Service) SecurityPatch(version, branch string, lines, routers int) {
	if routers == 0 {
		return // nobody runs an older version of that branch
	}
	s.Emit(Event{Type: "security.patch", Data: map[string]any{"version": version, "branch": branch, "lines": lines, "routers": routers}})
}

// NewCVE: a CVE first seen in NVD's list that affects routers of the fleet
// (cves.Service, SPEC M9.1). Counts and versions only: it reaches every
// webhook that takes it, whatever its sites.
func (s *Service) NewCVE(id, severity string, score float64, routers int, versions []string) {
	s.Emit(Event{Type: "cve.new", Data: map[string]any{"id": id, "severity": severity, "score": score, "routers": routers, "versions": versions,
		"url": "https://nvd.nist.gov/vuln/detail/" + id}})
}

// Attack: an address failed to log in too often across the fleet
// (ids.Service, SPEC M9.4). The address and counts only: it reaches every
// webhook that takes it, whatever its sites.
// country: two letters from the local GeoIP table (queue 33), "" = unknown.
func (s *Service) Attack(ip, country string, failures, routers int, vias []string) {
	s.Emit(Event{Type: "ids.detected", Data: map[string]any{"ip": ip, "country": country, "failures": failures, "routers": routers, "vias": vias}})
}

// AttackFlood: how many more addresses than were told one by one reached the
// threshold within an hour, by messages that prove nothing (audit D17). The
// same event, without an address.
func (s *Service) AttackFlood(more, notListed int) {
	s.Emit(Event{Type: "ids.detected", Data: map[string]any{"ip": "", "country": "", "more": more, "notListed": notListed}})
}

// SignInAttack: one address failed to sign in to Mayak itself too often
// (queue 35). Only names of existing accounts are told: a name no account
// has may be a password typed into the wrong field, so it is only counted.
func (s *Service) SignInAttack(ip, country string, failures int, accounts []string, unknown int) {
	if accounts == nil {
		accounts = []string{}
	}
	s.Emit(Event{Type: "auth.failed", Data: map[string]any{"ip": ip, "country": country, "failures": failures, "accounts": accounts, "unknownNames": unknown}})
}

// AttackPaused: the safety stop of auto blocking (ids.Service). limit and
// back: the stop of new blocks an hour and when auto returns ("" = it does
// not); limit 0: another reason, told as it is.
func (s *Service) AttackPaused(reason string, limit int, back string) {
	data := map[string]any{"reason": reason}
	if limit > 0 {
		data["limit"], data["back"] = limit, back
	}
	s.Emit(Event{Type: "ids.paused", Data: data})
}

// AttackResumed: auto blocking came back by itself after the safety stop.
func (s *Service) AttackResumed(detail string, blocked, confirmed int) {
	s.Emit(Event{Type: "ids.resumed", Data: map[string]any{"detail": detail, "blocked": blocked, "confirmed": confirmed}})
}

// CopyFailed: the nightly copy of the own database (dbcopy.Service).
func (s *Service) CopyFailed(problem string) {
	s.Emit(Event{Type: "mayak.copy-failed", Data: map[string]any{"error": problem}})
}

// VPNAttack: a router refused many VPN logins (queue 164). The accounts tried
// are only counted: a name may be a password typed into the wrong field.
func (s *Service) VPNAttack(a vpnwatch.Attack, country string) {
	s.Emit(Event{Type: "vpn.failed", DeviceID: a.DeviceID, Data: map[string]any{"failures": a.Failures, "names": a.Names, "ip": a.Address, "country": country}})
}

// ScanFound: RouterOS the daily scan found that is no device here (scan.Daily).
func (s *Service) ScanFound(_ string, found []scan.Result) {
	list := []any{}
	for _, r := range found {
		name := ""
		if r.Neighbour != nil {
			name = r.Neighbour.Identity
		}
		list = append(list, map[string]any{"address": r.Address, "name": name})
	}
	s.Emit(Event{Type: "scan.found", Data: map[string]any{"count": len(found), "found": list}})
}

// Backup: how a configuration backup went (backup.Service).
func (s *Service) Backup(deviceID int64, trigger string, stored, complete bool, problem string, err error) {
	switch {
	case err != nil:
		s.Emit(Event{Type: "backup.failed", DeviceID: deviceID, Data: map[string]any{"trigger": trigger, "error": err.Error()}})
	case !complete:
		s.Emit(Event{Type: "backup.failed", DeviceID: deviceID, Data: map[string]any{"trigger": trigger, "error": "incomplete export: " + problem}})
	default:
		s.Emit(Event{Type: "backup.complete", DeviceID: deviceID, Data: map[string]any{"trigger": trigger, "stored": stored}})
	}
}

// BackupChanged: a backup differs from the complete one before (queue 53).
// Counts only: a configuration may carry secrets.
func (s *Service) BackupChanged(deviceID int64, trigger string, c backup.Change) {
	by := []any{} // of maps: the only form the address filter goes through (addresses.go)
	for _, x := range c.By {
		by = append(by, map[string]any{"account": x.Account, "from": x.Address, "via": x.Via, "changes": x.Changes})
	}
	s.Emit(Event{Type: "backup.changed", DeviceID: deviceID, Data: map[string]any{"trigger": trigger, "added": c.Added, "removed": c.Removed,
		"changedBy": by, "logged": c.Logged,
		"backupId": c.BackupID, "previousId": c.PreviousID, "since": c.Since.UTC().Format("2006-01-02 15:04")}})
	s.Notable(deviceID, c.Notable, map[string]any{"changedBy": by, "logged": c.Logged, "backupId": c.BackupID, "previousId": c.PreviousID})
}

// Notable: changes that matter for the protection of a router (queue 165):
// how many of which kind. Of a rule or a VPN user no name is sent; an account
// of the router is named, as the accounts that changed something are.
func (s *Service) Notable(deviceID int64, items []fleet.Notable, data map[string]any) {
	if len(items) == 0 {
		return
	}
	kinds, accounts, order := map[string]int{}, []any{}, []any{}
	for _, x := range items {
		if kinds[x.Kind]++; kinds[x.Kind] == 1 {
			order = append(order, x.Kind)
		}
		if x.Kind == fleet.NotableAccount || x.Kind == fleet.NotableRights {
			accounts = append(accounts, x.Name)
		}
	}
	changes := []any{}
	for _, k := range order {
		changes = append(changes, map[string]any{"kind": k, "count": kinds[k.(string)]})
	}
	if data == nil {
		data = map[string]any{}
	}
	data["changes"], data["accounts"] = changes, accounts
	s.Emit(Event{Type: "config.notable", DeviceID: deviceID, Data: data})
}

func notAccessible(status string) bool {
	switch status {
	case "not-accessible", "auth-failed", "key-changed", "other-device", "credentials-unreadable":
		return true
	}
	return false
}

func (s *Service) dispatch(ctx context.Context, ev Event) {
	hooks, err := s.Store.Webhooks(ctx)
	if err != nil {
		slog.Warn("webhooks: reading them", "err", err)
		return
	}
	var dev *fleet.EventDevice
	if ev.DeviceID != 0 {
		if dev, err = s.Store.EventDevice(ctx, ev.DeviceID); err != nil {
			return // deleted meanwhile
		}
	}
	for i := range hooks {
		h := &hooks[i]
		if !h.Enabled || !slices.Contains(h.Events, ev.Type) || !Matches(h, dev) || toldAsUplink(h, ev) || everySiteOnly(h, ev) {
			continue
		}
		told := ev // in this webhook's language (queue 52)
		told.Summary = Text(h.Lang, ev, dev)
		if dev != nil && s.hold(ctx, h, dev, told) {
			continue
		}
		s.deliver(ctx, h, told, dev)
	}
}

// everySiteOnly: what a scan found is no site's yet, and only admins of every
// site may scan: a webhook of some sites is not told.
func everySiteOnly(h *fleet.Webhook, ev Event) bool {
	return ev.Type == "scan.found" && h.SiteIDs != nil
}

// toldAsUplink: a watched port that is an uplink too is told once - as the
// uplink, by a webhook that takes that event. Only when that event was sent:
// an uplink that went down while Mayak was stopped, or is gone from the
// router, is told as a port alone.
func toldAsUplink(h *fleet.Webhook, ev Event) bool {
	state, ok := strings.CutPrefix(ev.Type, "port.")
	return ok && ev.AsUplink && slices.Contains(h.Events, "uplink."+state)
}

// heldKey: a webhook, a device and - for an uplink - its interface.
type heldKey struct {
	hook, device int64
	iface        string
}

// The iface of a held probe or speed event: kept apart from down/up of the
// same link.
const (
	probeKey  = "probe:"
	speedKey  = "speed:"
	tunnelKey = "tunnel:" // the id of a watched tunnel (queue 66)
	portKey   = "port:"   // the name of a watched port (queue 90)
)

// hold: an offline router waits out the webhook's hold time; its return
// within it cancels both. An uplink that goes down is held the same way
// (SPEC M17.2). What is held is kept in the database too, so a restart
// (every update is one) does not forget it: restoreHeld picks it up.
// True: not delivered now.
func (s *Service) hold(ctx context.Context, h *fleet.Webhook, dev *fleet.EventDevice, ev Event) bool {
	if h.HoldOfflineS <= 0 {
		return false
	}
	key := heldKey{hook: h.ID, device: dev.ID}
	switch ev.Type {
	case "uplink.down", "uplink.up":
		key.iface, _ = ev.Data["interface"].(string)
	case "uplink.silent", "uplink.answers": // held apart from down/up of the same link
		key.iface = probeKey + fmt.Sprint(ev.Data["interface"])
	case "port.speed": // queue 42: a lower speed waits like a link down, the speed back cancels both
		key.iface = speedKey + fmt.Sprint(ev.Data["interface"])
	case "tunnel.down", "tunnel.up":
		key.iface = tunnelKey + fmt.Sprint(ev.Data["tunnelId"])
	case "port.down", "port.up":
		key.iface = portKey + fmt.Sprint(ev.Data["interface"])
	}
	kind := ev.Type
	if ev.Type == "port.speed" {
		kind = "speed.up"
		if slower, _ := ev.Data["slower"].(bool); slower {
			kind = "speed.down"
		}
	}
	switch kind {
	case "uplink.down", "uplink.silent", "tunnel.down", "port.down", "device.offline", "device.not-accessible", "speed.down":
		// offline, then not accessible: the latest is told
		ev.Summary += heldFor(h.Lang, time.Duration(h.HoldOfflineS)*time.Second)
		due := time.Now().Add(time.Duration(h.HoldOfflineS) * time.Second)
		b, _ := json.Marshal(storedEvent{Type: ev.Type, At: ev.At.UnixMilli(), DeviceID: ev.DeviceID, Summary: ev.Summary, Data: ev.Data})
		if err := s.Store.HoldWebhookEvent(ctx, fleet.WebhookHeld{WebhookID: key.hook, DeviceID: key.device, Iface: key.iface, Event: string(b), DueAt: due}); err != nil {
			slog.Warn("webhooks: keeping a held event", "err", err)
		}
		s.schedule(ctx, key, ev, time.Until(due))
		return true
	case "uplink.up", "uplink.answers", "tunnel.up", "port.up", "device.online", "speed.up":
		s.mu.Lock()
		t, timer := s.held[key]
		if timer {
			t.Stop()
			delete(s.held, key)
		}
		s.mu.Unlock()
		kept, _ := s.Store.ReleaseWebhookHeld(ctx, key.hook, key.device, key.iface)
		return timer || kept // back within the hold time: neither is told
	}
	return false
}

// schedule tells a held event after wait, unless its return came first.
func (s *Service) schedule(ctx context.Context, key heldKey, ev Event, wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.held[key]; ok {
		t.Stop()
	}
	s.held[key] = time.AfterFunc(max(wait, 0), func() { guard.Do("webhooks: held event", func() { s.fireHeld(ctx, key, ev) }) })
}

// fireHeld: the hold time is over; told if still down and still wanted.
func (s *Service) fireHeld(ctx context.Context, key heldKey, ev Event) {
	s.mu.Lock()
	delete(s.held, key)
	s.mu.Unlock()
	if ctx.Err() != nil {
		return // stopping: kept for the next start
	}
	if kept, err := s.Store.ReleaseWebhookHeld(ctx, key.hook, key.device, key.iface); err != nil || !kept {
		return // back meanwhile
	}
	h, err := s.Store.Webhook(ctx, key.hook)
	if err != nil || !h.Enabled || !slices.Contains(h.Events, ev.Type) {
		return
	}
	now, err := s.Store.EventDevice(ctx, key.device)
	if err != nil || !Matches(h, now) {
		return
	}
	switch {
	case strings.HasPrefix(key.iface, probeKey): // still silent
		uplink := strings.TrimPrefix(key.iface, probeKey)
		if state, known := s.Store.LinkProbeState(ctx, key.device, uplink); !known || state != "silent" {
			return
		}
		if running, known := s.Store.UplinkRunning(ctx, key.device, uplink); known && !running {
			return // down meanwhile: told as that
		}
	case strings.HasPrefix(key.iface, tunnelKey): // still down, still watched
		if up, known := s.Store.TunnelUp(ctx, key.device, strings.TrimPrefix(key.iface, tunnelKey)); !known || up {
			return
		}
	case strings.HasPrefix(key.iface, portKey): // still down, still watched
		if running, known := s.Store.PortRunning(ctx, key.device, strings.TrimPrefix(key.iface, portKey)); !known || running {
			return
		}
	case strings.HasPrefix(key.iface, speedKey): // still running, at the lower speed
		speed, running, known := s.Store.UplinkSpeed(ctx, key.device, strings.TrimPrefix(key.iface, speedKey))
		to, _ := ev.Data["to"].(string)
		if !known || !running || fleet.RateMbps(speed) != fleet.RateMbps(to) {
			return
		}
	case key.iface != "":
		if running, known := s.Store.UplinkRunning(ctx, key.device, key.iface); !known || running {
			return
		}
	case now.Status == "online" || now.Status == "disabled":
		return
	}
	s.deliver(ctx, h, ev, now)
}

// restoreHeld: what was held when Mayak stopped. One due meanwhile waits
// RestoreGrace first, so that the first polls can say whether the router
// is back (its status in the database is the one before the stop).
func (s *Service) restoreHeld(ctx context.Context) {
	all, err := s.Store.WebhookHeldAll(ctx)
	if err != nil {
		slog.Warn("webhooks: reading the held events", "err", err)
		return
	}
	for _, h := range all {
		var st storedEvent
		if json.Unmarshal([]byte(h.Event), &st) != nil {
			s.Store.ReleaseWebhookHeld(ctx, h.WebhookID, h.DeviceID, h.Iface)
			continue
		}
		ev := Event{Type: st.Type, At: time.UnixMilli(st.At), DeviceID: st.DeviceID, Summary: st.Summary, Data: st.Data}
		s.schedule(ctx, heldKey{hook: h.WebhookID, device: h.DeviceID, iface: h.Iface}, ev, max(time.Until(h.DueAt), s.RestoreGrace))
	}
}

// Matches: a device event for this webhook's sites and tags; an event about
// no device always.
func Matches(h *fleet.Webhook, dev *fleet.EventDevice) bool {
	if dev == nil {
		return true
	}
	if h.SiteIDs != nil && (dev.SiteID == nil || !slices.Contains(h.SiteIDs, *dev.SiteID)) {
		return false
	}
	for _, t := range dev.Tags {
		for _, out := range h.ExcludeTags {
			if strings.EqualFold(t, out) {
				return false
			}
		}
	}
	if len(h.Tags) == 0 {
		return true
	}
	for _, t := range dev.Tags {
		for _, want := range h.Tags {
			if strings.EqualFold(t, want) {
				return true
			}
		}
	}
	return false
}

func (s *Service) deliver(ctx context.Context, h *fleet.Webhook, ev Event, dev *fleet.EventDevice) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return
	}
	guard.Go("webhook delivery", func() {
		defer func() { <-s.slots }()
		errText := ""
		if err := s.Send(ctx, h, ev, dev); err != nil {
			errText = err.Error()
			slog.Warn("webhook delivery failed", "webhook", h.Name, "event", ev.Type, "err", errText)
			if ev.Type == "heartbeat" { // the next one is minutes away: nothing to try again or keep
				s.Store.WebhookDelivered(context.Background(), h.ID, errText)
				return
			}
			var next *time.Time
			if h.Retry {
				next = s.after(1)
			}
			b, _ := json.Marshal(storedEvent{Type: ev.Type, At: ev.At.UnixMilli(), DeviceID: ev.DeviceID, Summary: ev.Summary, Data: ev.Data})
			s.Store.AddWebhookFailure(context.Background(), h.ID, string(b), ev.Type, ev.Summary, errText, next)
		}
		s.Store.WebhookDelivered(context.Background(), h.ID, errText)
	})
}

// storedEvent: an event as a failed delivery keeps it.
type storedEvent struct {
	Type     string         `json:"type"`
	At       int64          `json:"at"`
	DeviceID int64          `json:"deviceId,omitempty"`
	Summary  string         `json:"summary"`
	Data     map[string]any `json:"data,omitempty"`
}

// after: when the next attempt is due after the attempts made; nil: give up.
func (s *Service) after(attempts int) *time.Time {
	if attempts < 1 || attempts > len(s.Backoff) {
		return nil
	}
	t := time.Now().Add(s.Backoff[attempts-1])
	return &t
}

// retryDue sends the failed deliveries whose next attempt is due.
func (s *Service) retryDue(ctx context.Context) {
	due, err := s.Store.DueWebhookFailures(ctx, time.Now())
	if err != nil {
		slog.Warn("webhooks: reading the retries", "err", err)
		return
	}
	for i := range due {
		f := &due[i]
		h, err := s.Store.Webhook(ctx, f.WebhookID)
		if err != nil || !h.Enabled || !h.Retry {
			s.Store.RetriedWebhookFailure(ctx, f.ID, "not tried again: the webhook is off, gone or without retries", nil)
			continue
		}
		s.Resend(ctx, h, f, true)
	}
}

// Resend tries a failed delivery again (the retry loop, or someone on the
// Webhooks page). A success removes it; a failure waits for the next retry,
// if any is left (scheduled), or stays a dead letter.
func (s *Service) Resend(ctx context.Context, h *fleet.Webhook, f *fleet.WebhookFailure, scheduled bool) error {
	s.init()
	var st storedEvent
	if err := json.Unmarshal([]byte(f.Event), &st); err != nil {
		return err
	}
	ev := Event{Type: st.Type, At: time.UnixMilli(st.At), DeviceID: st.DeviceID, Summary: st.Summary, Data: st.Data}
	var dev *fleet.EventDevice
	if ev.DeviceID != 0 {
		dev, _ = s.Store.EventDevice(ctx, ev.DeviceID) // deleted since: sent without it
	}
	err := s.Send(ctx, h, ev, dev)
	errText := ""
	if err != nil {
		errText = err.Error()
		var next *time.Time
		if scheduled || f.NextAt != nil {
			next = s.after(f.Attempts + 1)
		}
		s.Store.RetriedWebhookFailure(ctx, f.ID, errText, next)
	} else {
		s.Store.DeleteWebhookFailure(ctx, f.ID)
	}
	s.Store.WebhookDelivered(ctx, h.ID, errText)
	return err
}

// Send delivers one event to one webhook now (also the test button).
func (s *Service) Send(ctx context.Context, h *fleet.Webhook, ev Event, dev *fleet.EventDevice) error {
	s.init()
	w, err := s.Store.Unlock(h)
	if err != nil {
		return err
	}
	req, err := Request(w, ev, dev, s.Version)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := s.Client.Do(req.WithContext(cctx))
	if err != nil {
		return deliveryError(err, w.URLHint, w.URL, req.URL.String())
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the receiver answered %s", resp.Status)
	}
	return nil
}

// deliveryError: what a failed request tells, built anew from the address
// hint and the cause, never from the error's own text. That text names the
// address the request went to, and the address is write-only (ADR-0006): it
// may carry a token, and a custom webhook fills values into it, so the
// address that was sent is not the one stored (attack review A11). The
// stored and the sent address are also cut out of the cause, in case a
// transport names them there.
func deliveryError(err error, hint string, addresses ...string) error {
	cause := err
	var ue *url.Error
	if errors.As(err, &ue) {
		cause = ue.Err
	}
	text := "the request failed"
	switch {
	case errors.Is(cause, context.DeadlineExceeded):
		text = "no answer within 10 s"
	case errors.Is(cause, context.Canceled):
		text = "cancelled"
	case cause != nil:
		text = cause.Error()
	}
	for _, a := range addresses {
		if a != "" {
			text = strings.ReplaceAll(text, a, hint)
		}
	}
	return fmt.Errorf("sending to %s: %s", hint, text)
}
