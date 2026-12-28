package notify

// Examples of every event (queue 40): what a webhook would get, built by
// the same code as the real events, about a made-up router at a
// documentation address. Shown on the Webhooks page, or sent on request
// as a test; never sent by itself.

import (
	"time"

	"mayak/internal/backup"
	"mayak/internal/fleet"
	"mayak/internal/logrules"
	"mayak/internal/poller"
	"mayak/internal/scan"
	"mayak/internal/vpnwatch"
)

// SampleDevice: the router the examples are about.
var SampleDevice = fleet.EventDevice{ID: 0, Name: "example-gw", Host: "192.0.2.1", SiteName: "Example site", Tags: []string{}, Status: "online", Uptime: "3d4h"}

// Sample: an example of event name, ready for Request; false for an event
// Mayak does not know.
func Sample(lang, name string) (Event, *fleet.EventDevice, bool) {
	if name == "test" {
		ev := Event{Type: "test", At: time.Now(), Data: map[string]any{}}
		ev.Summary = Text(lang, ev, nil)
		return ev, nil, true
	}
	if !Known(name) {
		return Event{}, nil, false
	}
	c := &Service{} // its queue takes what the producers emit
	dev := &SampleDevice
	publish := func(p map[string]any) { p["deviceId"] = int64(0); c.Publish(poller.Event{Payload: p}) }
	switch name {
	case "device.offline":
		publish(map[string]any{"type": "device-transition", "from": "online", "to": "offline"})
	case "device.online":
		publish(map[string]any{"type": "device-transition", "from": "offline", "to": "online"})
	case "device.not-accessible":
		publish(map[string]any{"type": "device-transition", "from": "online", "to": "auth-failed"})
	case "device.rebooted":
		publish(map[string]any{"type": "device-rebooted", "uptime": "2m10s", "before": "41d3h"})
	case "device.upgraded":
		publish(map[string]any{"type": "device-upgraded", "from": "7.23.4", "to": "7.24.4"})
	case "device.flagged":
		publish(map[string]any{"type": "device-flagged"})
	case "bgp.down", "bgp.up", "bgp.reset":
		publish(map[string]any{"type": "bgp-session", "state": name[4:], "session": "isp-1", "remoteAddress": "198.51.100.1", "remoteAs": 64500, "uptime": "1m20s"})
	case "uplink.down", "uplink.up", "uplink.address":
		publish(map[string]any{"type": "uplink", "state": name[7:], "interface": "ether1", "comment": "ISP 1",
			"addresses": []string{"203.0.113.10/30"}, "before": []string{"203.0.113.6/30"}})
	case "uplink.silent", "uplink.answers":
		publish(map[string]any{"type": "uplink", "state": name[7:], "interface": "ether1", "comment": "ISP 1", "target": "9.9.9.9"})
	case "port.down", "port.up":
		publish(map[string]any{"type": "port", "state": name[5:], "interface": "ether3", "comment": "warehouse switch", "gone": false, "disabled": false, "uplink": false})
	case "tunnel.down", "tunnel.up":
		publish(map[string]any{"type": "tunnel", "state": name[7:], "tunnelId": "wg-0123456789ab", "tunnel": "branch-1", "kind": "wireguard", "detail": "wg-home"})
	case "port.speed":
		publish(map[string]any{"type": "uplink", "state": "speed", "interface": "ether1", "comment": "ISP 1", "from": "1Gbps", "to": "100Mbps", "slower": true})
	case "address.second", "address.first", "address.second-down", "address.second-up":
		state := map[string]string{"address.second": "second", "address.first": "first", "address.second-down": "down", "address.second-up": "up"}[name]
		p := map[string]any{"type": "second-address", "state": state, "address": "198.51.100.20"}
		if state == "second" || state == "down" {
			p["error"] = "no answer within 10 s"
		}
		publish(p)
	case "metric.exceeded":
		publish(map[string]any{"type": "metric-alert", "state": "fired", "metric": "cpu", "value": 93.0, "threshold": 90, "samples": 3})
	case "metric.recovered":
		publish(map[string]any{"type": "metric-alert", "state": "recovered", "metric": "cpu", "value": 41.0, "threshold": 90})
	case "upgrade.complete":
		publish(map[string]any{"type": "command-run", "kind": "upgrade", "runId": 12, "by": "admin", "status": "done", "ok": 5, "failed": 0, "held": 1})
		dev = nil
	case "log.rule":
		c.LogRule(logrules.Fire{Rule: logrules.Rule{ID: 1, Name: "login failures", Minutes: 10}, At: time.Now(), Lines: 12,
			Sample: []string{"login failure for user admin from 203.0.113.7 via ssh"}})
	case "backup.complete":
		c.Backup(0, "schedule", true, true, "", nil)
	case "backup.failed":
		c.Backup(0, "schedule", false, false, "the export stopped before its end", nil)
	case "backup.changed":
		c.BackupChanged(0, "schedule", backup.Change{Added: 5, Removed: 2, BackupID: 41, PreviousID: 40, Since: time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC),
			Logged: true, By: []logrules.Changer{{Account: "admin", Address: "192.0.2.10", Via: "winbox", Changes: 4}}})
	case "config.notable":
		c.Notable(0, []fleet.Notable{{Kind: "service-on", Name: "telnet"}, {Kind: "drop-removed"}, {Kind: "account-new", Name: "contractor"}}, nil)
	case "mayak.copy-failed":
		c.CopyFailed("not enough room on the disk")
		dev = nil
	case "log.silent":
		c.Emit(Event{Type: "log.silent", Data: map[string]any{"since": "2026-12-18 09:40", "hours": 48}})
	case "log.heard":
		c.Emit(Event{Type: "log.heard", Data: map[string]any{"since": "2026-12-18 09:40"}})
	case "vpn.failed":
		c.VPNAttack(vpnwatch.Attack{Failures: 25, Names: 12, Address: "203.0.113.7"}, "UA")
	case "scan.found":
		c.ScanFound("", []scan.Result{{Address: "192.0.2.77", RouterOS: true, Neighbour: &fleet.Candidate{Identity: "example-new"}}, {Address: "192.0.2.78", RouterOS: true}})
		dev = nil
	case "summary.daily":
		c.Emit(dailyEvent(sampleDaily, time.Now()))
		dev = nil
	case "routeros.new-version":
		c.NewVersion("stable", "7.24.4", "7.24.3")
		dev = nil
	case "security.patch":
		c.SecurityPatch("7.24.4", "7.24", 2, 3)
		dev = nil
	case "cve.new":
		c.NewCVE("CVE-2026-0001", "HIGH", 7.5, 3, []string{"7.23.4", "7.24.3"})
		dev = nil
	case "ids.detected":
		c.Attack("203.0.113.7", "UA", 5, 2, []string{"ssh", "winbox"})
		dev = nil
	case "auth.failed":
		c.SignInAttack("203.0.113.7", "UA", 5, []string{"admin"}, 1)
		dev = nil
	case "ids.paused":
		c.AttackPaused("more than 20 new blocks within an hour", 20, "09:30 UTC")
		dev = nil
	case "ids.resumed":
		c.AttackResumed("auto mode is on again, 6 h after the safety stop", 3, 4)
		dev = nil
	case "heartbeat":
		c.Emit(Event{Type: "heartbeat", Data: map[string]any{"devices": 30, "polled": 30}})
		dev = nil
	case "certificate.expiring":
		c.Emit(Event{Type: "certificate.expiring", Data: map[string]any{"name": "webfig", "commonName": "example-gw", "expires": "2027-01-15 00:00", "daysLeft": 25, "expired": false}})
	case "lte.limit":
		c.Emit(Event{Type: "lte.limit", Data: map[string]any{"stage": "warning", "month": "2026-12", "usedMb": 8200, "limitMb": 10000, "percent": 82, "rxBytes": 7_000_000_000, "txBytes": 1_200_000_000}})
	case "device.still-offline":
		c.Emit(Event{Type: "device.still-offline", Data: map[string]any{"status": "offline", "since": "2026-12-20 08:15", "for": "26 h", "hours": 26}})
	case "device.resumed":
		c.Emit(Event{Type: "device.resumed", Data: map[string]any{"by": "admin"}})
	}
	select {
	case ev := <-c.queue:
		ev.At = time.Now()
		if ev.Data == nil {
			ev.Data = map[string]any{}
		}
		ev.Summary = say(lang, "[example] ", "[пример] ", "[приклад] ") + Text(lang, ev, dev)
		ev.Data["example"] = true
		return ev, dev, true
	default:
		return Event{}, nil, false
	}
}
