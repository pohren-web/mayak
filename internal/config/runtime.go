package config

// Settings that can change while the server runs (SPEC M14, REVIEW MNT-4).
// Each comes from its environment variable when that is set (the UI shows it
// read-only), else from the database (the Settings page), else its default.
// A change applies at once, without a restart.

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Setting describes one knob; Default and values are strings in the
// variable's own units.
type Setting struct {
	Key     string   `json:"key"`
	Group   string   `json:"group"`
	Label   string   `json:"label"`
	Help    string   `json:"help"`
	Env     string   `json:"env,omitempty"`
	Kind    string   `json:"kind"` // int | choice | text
	Min     int      `json:"min,omitempty"`
	Max     int      `json:"max,omitempty"`
	Unit    string   `json:"unit,omitempty"`
	Choices []string `json:"choices,omitempty"`
	Default string   `json:"default"`
	// Confirm: values that change routers by themselves need a confirmation
	// (the Settings page asks; the API wants "confirm": true)
	Confirm map[string]string `json:"confirm,omitempty"`
	// Check: a text setting's validation, returning the value canonical
	Check func(string) (string, error) `json:"-"`
}

// Settings: the knobs the Settings page shows, in display order.
var Settings = []Setting{
	{Key: "monitor.interval_ms", Group: "Monitoring", Label: "Poll interval", Env: "MONITOR_INTERVAL_MS", Kind: "int",
		Min: 1000, Max: 24 * 3600 * 1000, Unit: "ms", Default: "60000",
		Help: "How often each device is polled, unless it has its own interval. 60000 = once a minute."},
	{Key: "monitor.concurrency", Group: "Monitoring", Label: "Parallel polls", Env: "MONITOR_CONCURRENCY", Kind: "int",
		Min: 1, Max: 1000, Default: "10", Help: "How many devices are polled at the same time."},
	{Key: "metrics.retention_days", Group: "Monitoring", Label: "Keep 5-minute history", Env: "METRICS_RETENTION_DAYS", Kind: "int",
		Min: 1, Max: 3650, Unit: "days", Default: "90",
		Help: "Hourly history is kept a year and daily history five years (or longer, if this is longer)."},
	{Key: "traffic.retention_days", Group: "Monitoring", Label: "Keep 5-minute traffic history", Env: "TRAFFIC_RETENTION_DAYS", Kind: "int",
		Min: 1, Max: 3650, Unit: "days", Default: "30",
		Help: "Traffic of every running interface: each minute for 7 days, every 5 minutes this long, hourly a year and daily five years. 30 days of 5-minute rows take about 0.5 MB per interface."},
	{Key: "monitor.snmp_first", Group: "Monitoring", Label: "SNMP first", Kind: "choice", Choices: []string{"off", "on"}, Default: "off",
		Help: "on: a device managed over SSH or REST that has an SNMP community is polled over SNMP (status, CPU, RAM, sensors, interfaces, traffic) and over SSH or REST only every 5 minutes, for everything else on its page - and at once when SNMP does not answer. off: only devices tagged snmp-first. Devices without a community are always polled as before."},
	{Key: "uplinks.words", Group: "Monitoring", Label: "Uplink comment words", Kind: "text", Default: "WAN, ISP", Check: uplinkWords,
		Help: "An interface whose comment has one of these words (comma-separated, any case, e.g. \"WAN1\" or \"ISP-Kyivstar\") is an uplink: its traffic is kept for 24 hours and 7 days and its going down, up or to a new address is told. A device's uplinks can also be picked on its page."},
	{Key: "uplinks.probe_targets", Group: "Monitoring", Label: "Uplink probe targets", Kind: "text", Default: "", Check: probeTargets,
		Help: "Addresses (at most 3, comma-separated, e.g. \"1.1.1.1, 8.8.8.8\") each router pings out of each running uplink every 5 minutes, with its poll account (RouterOS needs the \"test\" policy; nothing on the router changes). No answer from any: the provider is silent on a live link (event uplink.silent). The first that answers tells how well the link carries: 10 requests, half a second apart, for loss, delay and jitter - kept on the device page and judged by the limits under Alerts; about 0.4 MB a day per uplink. Empty: off. Not for devices polled over SNMP."},
	{Key: "map.minutes", Group: "Network map", Label: "Read the switch tables every", Kind: "int", Min: 0, Max: 1440, Unit: "minutes", Default: "10",
		Help: "For the Topology page: which computer, phone or printer is in which port. Each router and switch that is online gives its bridge table, bridge ports, DHCP leases, ARP table and port error counters; nothing on it changes. A device tagged no-map is left out. 0 = never: the page then shows only the devices of Mayak and their neighbours."},
	{Key: "map.keep_days", Group: "Network map", Label: "Remember what was connected for", Kind: "int", Min: 1, Max: 365, Unit: "days", Default: "30",
		Help: "How long a computer or a phone stays on the map after it was last seen, with its name, addresses and port. These are data about people's devices: keep them no longer than you need."},
	{Key: "devices.default_ssh_port", Group: "New devices", Label: "Default SSH port", Env: "DEFAULT_SSH_PORT", Kind: "int",
		Min: 1, Max: 65535, Default: "22", Help: "Filled in when a device is added without a port."},
	{Key: "devices.default_api_port", Group: "New devices", Label: "Default REST API port", Env: "DEFAULT_API_PORT", Kind: "int",
		Min: 1, Max: 65535, Default: "443", Help: "HTTPS port of the RouterOS REST API (www-ssl)."},
	{Key: "sessions.access_minutes", Group: "Sign-in", Label: "Access token lifetime", Kind: "int",
		Min: 5, Max: 60, Unit: "minutes", Default: "15", Help: "Browsers renew it silently; API clients refresh with their refresh token."},
	{Key: "sessions.days", Group: "Sign-in", Label: "Stay signed in for", Kind: "int",
		Min: 1, Max: 90, Unit: "days", Default: "7",
		Help: "Without activity for this long, a session ends and the user signs in again. Applies to new sign-ins."},
	{Key: "activity.retention_days", Group: "Sign-in", Label: "Keep the activity log", Kind: "int",
		Min: 7, Max: 3650, Unit: "days", Default: "90",
		Help: "Older entries of the activity log (who did what, from which address and browser) are removed once an hour."},
	{Key: "auth.require_second", Group: "Sign-in", Label: "Require a second factor", Kind: "choice", Choices: []string{"off", "admins", "all"}, Default: "off",
		Help: "admins: admins and superadmins, all: everybody who signs in, kiosk screens included. Who has neither two-factor sign-in nor a passkey can only set one up after signing in, nothing else. Whoever turns it on needs one first. API keys go on working. If the phone is lost: a superadmin resets it on the Users page, or \"mayak reset-admin\" on the server."},
	{Key: "auth.alert_failures", Group: "Sign-in", Label: "Tell the webhooks after failed sign-ins", Kind: "int",
		Min: 0, Max: 100, Unit: "from one address", Default: "5",
		Help: "Webhook event auth.failed when one address fails to sign in to Mayak this many times within 15 minutes; told once per 15 minutes. Only names of existing accounts are sent, never a password. 0 = never."},
	{Key: "sessions.kiosk_days", Group: "Sign-in", Label: "Kiosk screens stay signed in for", Kind: "int",
		Min: 1, Max: 3650, Unit: "days", Default: "365",
		Help: "Sessions of kiosk accounts (Users: a viewer marked as a screen on the wall) last this long without activity, instead of the days above, and hold only from the address they signed in from: a request from another address ends the session. Applies to new sign-ins."},
	{Key: "alerts.cpu", Group: "Alerts", Label: "CPU above", Kind: "int", Min: 0, Max: 100, Unit: "%", Default: "90",
		Help: "An alert (webhook event metric.exceeded) when a router's CPU load stays above this; 0 = off. A device can have its own limit."},
	{Key: "alerts.memory", Group: "Alerts", Label: "RAM used above", Kind: "int", Min: 0, Max: 100, Unit: "%", Default: "90",
		Help: "The same for the memory in use; 0 = off."},
	{Key: "alerts.temperature", Group: "Alerts", Label: "Temperature above", Kind: "int", Min: 0, Max: 150, Unit: "°C", Default: "0",
		Help: "Off by default (0): boards differ too much; set it per device where it matters."},
	{Key: "alerts.samples", Group: "Alerts", Label: "Samples in a row", Kind: "int", Min: 1, Max: 100, Default: "3",
		Help: "How many polls in a row must be above the limit before the alert fires — and at or under it before it recovers. One spike tells nothing."},
	{Key: "alerts.address_lists", Group: "Alerts", Label: "Address lists at or above", Kind: "text", Default: "", Check: addressListLimits,
		Help: "list=number, comma-separated (e.g. mayak-blocklist=500, ddos=1000): every 5 minutes each router's dynamic entries of the list are counted (a list without dynamic entries: all of them); at or above the number it is an alert, told as metric.exceeded, until it is under again. Empty: not counted."},
	{Key: "alerts.storage_kib", Group: "Alerts", Label: "Free flash memory under", Kind: "int", Min: 0, Max: 1048576, Unit: "KiB", Default: "512",
		Help: "A router whose flash memory has less room than this needs attention (metric.exceeded): an upgrade or even a saved setting may fail. A device can have its own limit; 0 = off."},
	{Key: "alerts.bad_blocks", Group: "Alerts", Label: "Bad flash blocks above", Kind: "int", Min: 0, Max: 100, Unit: "%", Default: "5",
		Help: "The share of bad blocks a router reports for its flash memory: a few are normal from the factory, a growing number is wear. 0 = off."},
	{Key: "alerts.clock", Group: "Alerts", Label: "Router's clock off by more than", Kind: "int", Min: 0, Max: 86400, Unit: "s", Default: "60",
		Help: "Compared with the clock of the computer Mayak runs on every 5 minutes. A wrong clock breaks certificates, schedules and the times in the logs. If many routers show the same difference, look at Mayak's computer first. 0 = off."},
	{Key: "alerts.dhcp_pool", Group: "Alerts", Label: "DHCP pool in use at or above", Kind: "int", Min: 0, Max: 100, Unit: "%", Default: "90",
		Help: "Every 5 minutes the address pools of each router's DHCP servers are looked at, together with the pools they go on to when full (next-pool). At or above this share it is an alert (metric.exceeded): new devices may soon get no address. 0 = off."},
	{Key: "alerts.uplink_loss", Group: "Alerts", Label: "Uplink loses more than", Kind: "int", Min: 0, Max: 100, Unit: "%", Default: "10",
		Help: "Only with uplink probe targets set (Monitoring). The share of pings lost over the last checks together (as many as \"Samples in a row\", one every 5 minutes): above this the link works badly and it is an alert (metric.exceeded), until it is no longer above for as many checks in a row. A reply later than half a second counts as lost. A device can have its own limit; 0 = off."},
	{Key: "alerts.uplink_rtt", Group: "Alerts", Label: "Uplink delay above", Kind: "int", Min: 0, Max: 10000, Unit: "ms", Default: "150",
		Help: "The same for the mean delay of the pings (there and back). A satellite link needs its own, higher limit on the device; 0 = off."},
	{Key: "alerts.uplink_jitter", Group: "Alerts", Label: "Uplink jitter above", Kind: "int", Min: 0, Max: 10000, Unit: "ms", Default: "50",
		Help: "The same for the jitter: how much the delay differs from one ping to the next. Calls and video suffer from it first; 0 = off."},
	{Key: "vpn.alert_failures", Group: "Alerts", Label: "Refused VPN logins on a router", Kind: "int", Min: 0, Max: 1000, Unit: "within 15 minutes", Default: "10",
		Help: "Webhook event vpn.failed when a router refuses this many VPN logins (PPTP, L2TP, SSTP, OpenVPN, PPPoE), as its log says; told again only after an hour without any. Only for routers that send their log here. Nothing is blocked. 0 = never."},
	{Key: "certs.warn_days", Group: "Alerts", Label: "Certificates ending within", Kind: "int", Min: 1, Max: 365, Unit: "days", Default: "30",
		Help: "A router's certificate that ends within this many days is listed on the Security page and told once to the webhooks that take certificate.expiring — and once more when it has ended."},
	{Key: "heartbeat.seconds", Group: "Alerts", Label: "Heartbeat every", Kind: "int", Min: 10, Max: 86400, Unit: "s", Default: "300",
		Help: "A webhook that takes the \"heartbeat\" event gets a request this often while Mayak runs and its polling works — for a watchdog outside (a dead-man's switch) that raises the alarm when the requests stop: a site with every provider down cannot send its own alert. Nothing is sent when no webhook takes the event, or while no device was polled lately."},
	{Key: "summary.hour", Group: "Alerts", Label: "Morning summary at", Kind: "int", Min: 0, Max: 23, Unit: "h, server time", Default: "8",
		Help: "Once a day at this hour (the clock of the computer Mayak runs on) the webhooks that take summary.daily get one message about their routers: what is down, what needs attention, failed backups, new CVEs, slow uplinks. What is acknowledged or paused is left out. If Mayak was stopped at that hour, it is sent after the start."},
	{Key: "logs.retention_days", Group: "Logs (syslog)", Label: "Keep messages", Env: "LOGS_RETENTION_DAYS", Kind: "int",
		Min: 1, Max: 3650, Unit: "days", Default: "30", Help: "Older messages are removed every hour."},
	{Key: "logs.max_per_device", Group: "Logs (syslog)", Label: "At most per device", Env: "LOGS_MAX_PER_DEVICE", Kind: "int",
		Min: 1000, Max: 10000000, Unit: "messages", Default: "100000",
		Help: "Keeps one noisy router from pushing out everybody else's messages; unrecognised senders share one such quota. Held while messages come in: a sender that goes a tenth over it loses its oldest messages at once."},
	{Key: "logs.senders", Group: "Logs (syslog)", Label: "Store messages from", Env: "SYSLOG_SENDERS", Kind: "choice",
		Choices: []string{"devices", "any"}, Default: "devices",
		Help: "devices: only from the addresses of your devices (the address a device is managed at and every address seen on its interfaces); anything else is counted - the Logs page shows how many and from where - and not stored. any: from everybody who reaches the port; messages of unrecognised senders share one quota. Syslog has no authentication: keep the port closed to everything but the routers in the firewall as well."},
	{Key: "logs.silent_hours", Group: "Logs (syslog)", Label: "Router's log silent for", Kind: "int", Min: 0, Max: 720, Unit: "hours", Default: "48",
		Help: "A router that is online and used to send its log here but has sent nothing for this long needs attention: the dashboard, the morning summary and the Logs page say so. Raise it if a quiet router is named by mistake; 0 = never."},
	{Key: "logs.expected_accounts", Group: "Logs (syslog)", Label: "Accounts expected to change routers", Kind: "text", Default: "", Check: accountNames,
		Help: "Comma-separated router accounts (e.g. admin, mayak-rw). The log digest lists configuration changes made by any other account. Empty: every change is listed."},
	{Key: "backups.mirror", Group: "Backups", Label: "Keep a file copy", Env: "BACKUPS_MIRROR", Kind: "choice",
		Choices: []string{"off", "on"}, Default: "off",
		Help: "Every new complete export is also written to DATA_DIR/exports/<site>/<device>.rsc (one file per device, overwritten; nothing deleted) — e.g. for git."},
	{Key: "backups.self", Group: "Backups", Label: "Copy of Mayak's own database", Kind: "choice", Choices: []string{"off", "on"}, Default: "on",
		Help: "Every night a checked copy of the database (devices, history, backups, settings) goes to DATA_DIR/copies, or to the folder in DB_COPIES_DIR - better on another disk. The key file .secrets.json is not in it: keep it yourself, apart from the copies; without it the stored router passwords cannot be read. A failed or old copy shows on the dashboard and goes to the webhooks (mayak.copy-failed)."},
	{Key: "backups.self_hour", Group: "Backups", Label: "Copy the database at", Kind: "int", Min: 0, Max: 23, Unit: "h, server time", Default: "3",
		Help: "The clock of the computer Mayak runs on. If Mayak was stopped at that hour, the copy is made after the start."},
	{Key: "backups.self_keep", Group: "Backups", Label: "Keep copies of the database", Kind: "int", Min: 1, Max: 60, Default: "7",
		Help: "The newest ones; each is about as large as the database itself."},
	{Key: "integrations.prometheus", Group: "Integrations", Label: "Prometheus metrics", Kind: "choice", Choices: []string{"off", "on"}, Default: "off",
		Help: "on: GET /metrics answers in the Prometheus text format - device up, CPU, RAM, temperature, voltage, uptime, interface state, traffic and PoE, labelled device, host, site and interface - from the database, never asking a router. It always needs authentication: create an API key (a viewer is enough; a key limited to some sites sees only them) and give it to Prometheus as a bearer token."},
	{Key: "integrations.mcp", Group: "Integrations", Label: "MCP endpoint for assistants", Kind: "choice", Choices: []string{"off", "on"}, Default: "off",
		Help: "on: POST /mcp answers the Model Context Protocol, so an assistant such as Claude can read the fleet: devices, alerts, security findings, logs, metric history. Read-only: every tool is a read of this API with the caller's own API key, role and sites. Routers are asked only by the search for a device (find_in_network), reading only. Give the assistant an API key with the least role and sites it needs."},
	{Key: "updates.feed", Group: "Updates", Label: "Latest RouterOS versions from MikroTik", Env: "ROUTEROS_FEED", Kind: "choice",
		Choices: []string{"off", "on"}, Default: "on",
		Help: "Every 6 hours the server asks MikroTik's upgrade server (upgrade.mikrotik.com) for the latest version of each channel, and fetches release notes when you open them. Nothing about your routers is sent. Off: no connection to MikroTik; versions show as unknown."},
	{Key: "updates.mayak", Group: "Updates", Label: "New versions of Mayak", Env: "MAYAK_UPDATE_CHECK", Kind: "choice",
		Choices: []string{"off", "on"}, Default: "on",
		Help: "Once a day the server asks Mayak's release page (MAYAK_UPDATE_URL, GitHub by default) for the latest version and tells the administrators of all sites when a newer one is out. A plain request: nothing about this installation is sent, not even its version. Mayak never updates itself. Off: no connection."},
	{Key: "security.nvd", Group: "Security", Label: "Known vulnerabilities (CVEs) from NVD", Env: "NVD_FEED", Kind: "choice",
		Choices: []string{"off", "on"}, Default: "on",
		Help: "Once a day the server asks NVD (services.nvd.nist.gov) for the published vulnerabilities of MikroTik RouterOS and matches them to the RouterOS 7 versions your routers run. Only the product name is sent, nothing about your routers. Off: no connection to NVD; the CVEs fetched before stay shown."},
	{Key: "security.router_accounts", Group: "Security", Label: "Accounts expected on routers", Kind: "text", Default: "", Check: accountNames,
		Help: "Comma-separated names (e.g. netadmin, backup). An enabled account on a router that is not among them is listed on the Security page; the accounts Mayak itself uses are always expected. Empty: names are not checked, only an enabled \"admin\" and full rights from any address."},
	{Key: "security.geoip", Group: "Security", Label: "Countries of addresses (GeoIP)", Env: "GEOIP_FEED", Kind: "choice",
		Choices: []string{"off", "on"}, Default: "on",
		Help: "Once a month the server downloads DB-IP's free table of countries (download.db-ip.com, about 5 MB, CC BY 4.0) and keeps it in the data directory; the Security page then shows the country of each attacking address. Every lookup is made here: no address is sent anywhere. Off: no connection; the table downloaded before stays in use."},
	{Key: "ids.mode", Group: "Security", Label: "Watch for login attacks", Kind: "choice",
		Choices: []string{"off", "audit", "auto"}, Default: "audit",
		Help:    "Reads the routers' syslog (they must send it to Mayak) for failed logins and lists the addresses that fail too often across the fleet. Audit: listed and told to the webhooks (ids.detected), nothing is written to a router. Auto: also put on the address-list mayak-blocklist of the routers that opted in (Security page), with the timeout below. Private addresses, the whitelist, Mayak's own addresses and its own accounts are never counted.",
		Confirm: map[string]string{"auto": "Auto mode writes to routers by itself: every new offender goes onto the address-list mayak-blocklist of the routers that opted in (Security page), with a timeout. Mayak never adds a firewall rule; the drop rule that uses the list is yours. Switch it on?"}},
	{Key: "ids.threshold", Group: "Security", Label: "Failed logins", Kind: "int", Min: 2, Max: 100, Unit: "failures", Default: "5",
		Help: "How many failures from one address, on any routers together, list it…"},
	{Key: "ids.window", Group: "Security", Label: "Within", Kind: "int", Min: 1, Max: 1440, Unit: "minutes", Default: "10",
		Help: "…within this many minutes."},
	{Key: "ids.timeout", Group: "Security", Label: "Listed for", Kind: "int", Min: 1, Max: 720, Unit: "hours", Default: "72",
		Help: "How long an address stays listed after it was caught; more failures meanwhile are added to it."},
	{Key: "ids.max_per_hour", Group: "Security", Label: "Safety stop", Kind: "int", Min: 0, Max: 1000, Unit: "blocks an hour", Default: "0",
		Help: "Auto mode: more new blocks than this within an hour switch the watch back to audit and say so (activity log, webhook ids.paused) — a flood or a mistake must not fill the routers' lists. 0: worked out from the fleet — 2 for every router Mayak logs in to, at least 20, at most 240; the Security page shows the number and how many offenders an hour there really are."},
	{Key: "ids.resume_hours", Group: "Security", Label: "Back to auto after", Kind: "int", Min: 0, Max: 24, Unit: "hours", Default: "1",
		Help: "After the safety stop auto mode comes back by itself this much later, blocks what was confirmed meanwhile (at most half the limit) and says so (activity log, webhook ids.resumed) — so nobody switches the blocking off for good by tripping the stop. 0: it stays in audit until you switch it on. Setting the mode by hand meanwhile cancels the return."},
	{Key: "ids.denied", Group: "Security", Label: "Count refused connections", Kind: "choice", Choices: []string{"off", "on"}, Default: "off",
		Help: "Also count \"denied … connect from\" — a service's \"available from\" list refusing the address (RouterOS logs it for Winbox)."},
	{Key: "log.level", Group: "Server", Label: "Log level", Env: "LOG_LEVEL", Kind: "choice",
		Choices: []string{"debug", "info", "warn", "error"}, Default: "info", Help: "debug also logs every probe and request."},
}

// ConfirmText: the confirmation a value needs ("" = none).
func ConfirmText(key, value string) string {
	s, ok := find(key)
	if !ok {
		return ""
	}
	return s.Confirm[value]
}

// DefaultOf: the value a reset puts a setting back to.
func DefaultOf(key string) (string, bool) {
	s, ok := find(key)
	return s.Default, ok
}

// ErrFromEnv: the setting is fixed by its environment variable.
var ErrFromEnv = errors.New("set by the environment")

// LogLevel is the level of the server log (the Settings page changes it live).
var LogLevel = new(slog.LevelVar)

func find(key string) (Setting, bool) {
	i := slices.IndexFunc(Settings, func(s Setting) bool { return s.Key == key })
	if i < 0 {
		return Setting{}, false
	}
	return Settings[i], true
}

// Normalize checks a value against the setting and returns it canonical.
func Normalize(key, value string) (string, error) {
	s, ok := find(key)
	if !ok {
		return "", fmt.Errorf("unknown setting %q", key)
	}
	v := strings.TrimSpace(value)
	switch s.Kind {
	case "int":
		n, err := strconv.Atoi(v)
		if err != nil || n < s.Min || n > s.Max {
			return "", fmt.Errorf("%s: a whole number from %d to %d", key, s.Min, s.Max)
		}
		return strconv.Itoa(n), nil
	case "text":
		n, err := s.Check(v)
		if err != nil {
			return "", fmt.Errorf("%s: %v", key, err)
		}
		return n, nil
	default:
		v = strings.ToLower(v)
		if !slices.Contains(s.Choices, v) {
			return "", fmt.Errorf("%s: one of %s", key, strings.Join(s.Choices, ", "))
		}
		return v, nil
	}
}

// Runtime holds the effective values.
type Runtime struct {
	mu     sync.RWMutex
	value  map[string]string
	source map[string]string // env | db | default
}

// NewRuntime resolves every setting: environment > stored (db) > default.
// Environment values were validated at start (Load); a stored value that no
// longer validates is ignored with a warning.
func NewRuntime(stored map[string]string) *Runtime {
	r := &Runtime{value: map[string]string{}, source: map[string]string{}}
	for _, s := range Settings {
		v, src := s.Default, "default"
		if s.Env != "" && os.Getenv(s.Env) != "" {
			if n, err := Normalize(s.Key, os.Getenv(s.Env)); err == nil {
				v, src = n, "env"
			}
		} else if raw, ok := stored[s.Key]; ok {
			if n, err := Normalize(s.Key, raw); err == nil {
				v, src = n, "db"
			} else {
				slog.Warn("stored setting ignored", "key", s.Key, "err", err)
			}
		}
		r.value[s.Key], r.source[s.Key] = v, src
	}
	r.applyLogLevel()
	return r
}

func (r *Runtime) applyLogLevel() {
	lv := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}
	LogLevel.Set(lv[r.Str("log.level")])
}

// Set applies a stored value (already normalized); refused for a setting
// that comes from the environment.
func (r *Runtime) Set(key, value string) error {
	if _, ok := find(key); !ok {
		return fmt.Errorf("unknown setting %q", key)
	}
	r.mu.Lock()
	if r.source[key] == "env" {
		r.mu.Unlock()
		return ErrFromEnv
	}
	r.value[key], r.source[key] = value, "db"
	r.mu.Unlock()
	if key == "log.level" {
		r.applyLogLevel()
	}
	return nil
}

// Reset goes back to the default.
func (r *Runtime) Reset(key string) error {
	s, ok := find(key)
	if !ok {
		return fmt.Errorf("unknown setting %q", key)
	}
	r.mu.Lock()
	if r.source[key] == "env" {
		r.mu.Unlock()
		return ErrFromEnv
	}
	r.value[key], r.source[key] = s.Default, "default"
	r.mu.Unlock()
	if key == "log.level" {
		r.applyLogLevel()
	}
	return nil
}

func (r *Runtime) Str(key string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.value[key]
}

func (r *Runtime) Int(key string) int {
	n, _ := strconv.Atoi(r.Str(key))
	return n
}

func (r *Runtime) Source(key string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.source[key]
}

// Convenience getters for the consumers.
func (r *Runtime) Interval() time.Duration {
	return time.Duration(r.Int("monitor.interval_ms")) * time.Millisecond
}
func (r *Runtime) Concurrency() int   { return r.Int("monitor.concurrency") }
func (r *Runtime) RetentionDays() int { return r.Int("metrics.retention_days") }
func (r *Runtime) LogRetention() (days, maxPerDevice int) {
	return r.Int("logs.retention_days"), r.Int("logs.max_per_device")
}
func (r *Runtime) DefaultPorts() (ssh, api int) {
	return r.Int("devices.default_ssh_port"), r.Int("devices.default_api_port")
}

// KioskTTL: how long a kiosk session lasts without activity (SPEC M16.10).
func (r *Runtime) KioskTTL() time.Duration {
	return time.Duration(r.Int("sessions.kiosk_days")) * 24 * time.Hour
}

func (r *Runtime) SessionTTL() (access, refresh time.Duration) {
	return time.Duration(r.Int("sessions.access_minutes")) * time.Minute, time.Duration(r.Int("sessions.days")) * 24 * time.Hour
}

// SettingView is a setting with its effective value and where it comes from.
type SettingView struct {
	Setting
	Value  string `json:"value"`
	Source string `json:"source"` // env | db | default
}

func (r *Runtime) View() []SettingView {
	out := make([]SettingView, 0, len(Settings))
	for _, s := range Settings {
		out = append(out, SettingView{Setting: s, Value: r.Str(s.Key), Source: r.Source(s.Key)})
	}
	return out
}

var wordRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// uplinkWords checks uplinks.words: words of letters, digits, "_" or "-",
// comma-separated, at most 20; canonical "A, B" (fleet.UplinkMatcher reads it).
func uplinkWords(v string) (string, error) {
	var out []string
	for _, w := range strings.Split(v, ",") {
		if w = strings.TrimSpace(w); w == "" {
			continue
		}
		if !wordRE.MatchString(w) {
			return "", fmt.Errorf("%q: a word of letters, digits, _ or - (at most 32)", w)
		}
		out = append(out, w)
	}
	if len(out) == 0 || len(out) > 20 {
		return "", errors.New("1 to 20 words separated by commas, e.g. WAN, ISP")
	}
	return strings.Join(out, ", "), nil
}

// probeTargets checks uplinks.probe_targets: up to 3 unicast IP addresses
// (no names: the router would resolve them, and a name is no fixed target),
// canonical "a, b".
func probeTargets(v string) (string, error) {
	var out []string
	for _, w := range strings.Split(v, ",") {
		if w = strings.TrimSpace(w); w == "" {
			continue
		}
		a, err := netip.ParseAddr(w)
		if err != nil || a.Zone() != "" {
			return "", fmt.Errorf("%q is not an IP address", w)
		}
		if a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
			return "", fmt.Errorf("%s is no target out of an uplink (loopback, multicast, link-local or 0)", a)
		}
		if !slices.Contains(out, a.String()) {
			out = append(out, a.String())
		}
	}
	if len(out) > 3 {
		return "", fmt.Errorf("at most 3 addresses")
	}
	return strings.Join(out, ", "), nil
}

// LinkTargets: the addresses routers ping out of their uplinks (SPEC M16.3).
func (r *Runtime) LinkTargets() []netip.Addr {
	var out []netip.Addr
	for _, w := range strings.Split(r.Str("uplinks.probe_targets"), ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(w)); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// UplinkWords: the words of an uplink's comment (SPEC M17.2).
func (r *Runtime) UplinkWords() string { return r.Str("uplinks.words") }

// TrafficDays: days of 5-minute traffic history (SPEC M3.5).
func (r *Runtime) TrafficDays() int { return r.Int("traffic.retention_days") }

var listNameRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// addressListLimits checks alerts.address_lists: "list=number, ..." (at most
// 20; a name of letters, digits and _ . : -; a number from 1 to 10 000 000);
// "" switches the counting off. Canonical: "a=1, b=2".
func addressListLimits(v string) (string, error) {
	if strings.TrimSpace(v) == "" {
		return "", nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		name, num, ok := strings.Cut(part, "=")
		name, num = strings.TrimSpace(name), strings.TrimSpace(num)
		n, err := strconv.Atoi(num)
		if !ok || !listNameRE.MatchString(name) || err != nil || n < 1 || n > 10000000 {
			return "", fmt.Errorf("%q: list=number, e.g. mayak-blocklist=500 (a name of letters, digits and _ . : -; 1 to 10000000)", part)
		}
		if seen[name] {
			return "", fmt.Errorf("%s: named twice", name)
		}
		seen[name] = true
		out = append(out, name+"="+strconv.Itoa(n))
	}
	if len(out) > 20 {
		return "", errors.New("at most 20 lists")
	}
	return strings.Join(out, ", "), nil
}

// AddressListLimits: the address lists counted and their alert limits
// (SPEC M17.6); empty: none.
func (r *Runtime) AddressListLimits() map[string]int {
	out := map[string]int{}
	for _, part := range strings.Split(r.Str("alerts.address_lists"), ",") {
		if name, num, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			if n, err := strconv.Atoi(num); err == nil {
				out[name] = n
			}
		}
	}
	return out
}

var accountRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

// accountNames checks logs.expected_accounts: router account names,
// comma-separated, at most 50; "" for none.
func accountNames(v string) (string, error) {
	var out []string
	for _, a := range strings.Split(v, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if !accountRE.MatchString(a) {
			return "", fmt.Errorf("%q: an account name of letters, digits and _ . @ -", a)
		}
		out = append(out, a)
	}
	if len(out) > 50 {
		return "", errors.New("at most 50 accounts")
	}
	return strings.Join(out, ", "), nil
}

// ExpectedAccounts: the accounts expected to change routers (SPEC M17.5).
func (r *Runtime) ExpectedAccounts() []string { return r.names("logs.expected_accounts") }

// RouterAccounts: the accounts expected on the routers (queue 64); none:
// names are not checked.
func (r *Runtime) RouterAccounts() []string { return r.names("security.router_accounts") }

func (r *Runtime) names(key string) []string {
	var out []string
	for _, a := range strings.Split(r.Str(key), ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}
