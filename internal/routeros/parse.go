package routeros

// Parsers for RouterOS 7 console output (REVIEW BUG-6, BUG-12; ADR-0002).
// Every parser is a pure function with golden tests on output recorded from
// real devices (test/fixtures/routeros/). Output arrives with CRLF line
// endings and space padding; both are tolerated everywhere.

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Record is one item: property name -> raw value.
type Record map[string]string

func lines(text string) []string {
	return strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
}

// ParseKV parses the `print` output of a single-item menu
// (/system resource, /system routerboard): right-aligned "key: value" lines.
// A line without "key:" continues the previous value.
func ParseKV(text string) Record {
	out := Record{}
	last := ""
	for _, l := range lines(text) {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if m := kvLine.FindStringSubmatch(l); m != nil {
			last = m[1]
			out[last] = strings.TrimSpace(m[2])
		} else if last != "" {
			out[last] = strings.TrimSpace(out[last] + " " + strings.TrimSpace(l))
		}
	}
	return out
}

var kvLine = regexp.MustCompile(`^\s*([a-z0-9][a-z0-9.-]*):\s?(.*)$`)

// ParseTable parses the RouterOS 7 table form that starts with
// "Columns: NAME, VALUE, TYPE" (e.g. /system health print). Column
// boundaries come from the "#  NAME  VALUE  TYPE" header line; keys are the
// lower-cased column names.
func ParseTable(text string) []Record {
	var header string
	var cols []string
	var starts []int
	var out []Record
	for _, l := range lines(text) {
		trimmed := strings.TrimSpace(l)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "Columns:") || strings.HasPrefix(trimmed, "Flags:"):
			continue
		case header == "" && strings.HasPrefix(trimmed, "#"):
			header = l
			for _, m := range regexp.MustCompile(`\S+`).FindAllStringIndex(l, -1) {
				cols = append(cols, strings.ToLower(l[m[0]:m[1]]))
				starts = append(starts, m[0])
			}
		case header != "":
			r := Record{}
			for i, name := range cols {
				if name == "#" {
					continue
				}
				lo, hi := starts[i], len(l)
				if i+1 < len(starts) {
					hi = starts[i+1]
				}
				if lo >= len(l) {
					continue
				}
				if hi > len(l) {
					hi = len(l)
				}
				r[name] = strings.TrimSpace(l[lo:hi])
			}
			out = append(out, r)
		}
	}
	return out
}

// DetailItem is one item of `print detail`.
type DetailItem struct {
	Index   int
	Flags   map[string]bool // lower-cased flag names from the "Flags:" legend: running, disabled, slave, dynamic…
	Comment string
	Fields  Record
}

var (
	itemStart  = regexp.MustCompile(`^\s*(\d+)(\s[ A-Z]*)?(.*)$`)
	legendPair = regexp.MustCompile(`([A-Z])\s*-\s*([A-Za-z-]+)`)
	keyAt      = regexp.MustCompile(`(?:^|\s)([a-z0-9][a-z0-9.-]*)=`)
)

// ParseDetail parses `print detail` output: an optional "Flags: X - DISABLED;
// R - RUNNING" legend, then items starting with an index, flag letters in
// fixed columns, an optional ";;; comment", and key=value pairs wrapped over
// indented lines. Values may be quoted or contain spaces
// (last-link-up-time=2026-09-19 05:30:40): a value runs until the next " key=".
func ParseDetail(text string) []DetailItem {
	legend := map[byte]string{}
	var items []DetailItem
	var body []string
	flush := func() {
		if len(items) == 0 {
			return
		}
		items[len(items)-1].Fields = parsePairs(strings.Join(body, " "))
		body = nil
	}
	for _, l := range lines(text) {
		trimmed := strings.TrimSpace(l)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "Flags:") {
			for _, m := range legendPair.FindAllStringSubmatch(trimmed, -1) {
				legend[m[1][0]] = strings.ToLower(m[2])
			}
			continue
		}
		if m := itemStart.FindStringSubmatch(l); m != nil && startsItem(l) {
			flush()
			idx, _ := strconv.Atoi(m[1])
			it := DetailItem{Index: idx, Flags: map[string]bool{}}
			rest := m[2] + m[3]
			// flag letters sit between the index and the first key or ";;;"
			cut := len(rest)
			if k := keyAt.FindStringIndex(rest); k != nil {
				cut = k[0]
			}
			if c := strings.Index(rest, ";;;"); c >= 0 && c < cut {
				cut = c
			}
			for i := 0; i < cut; i++ {
				if name, ok := legend[rest[i]]; ok {
					it.Flags[name] = true
				}
			}
			rest = rest[cut:]
			if c := strings.Index(rest, ";;;"); c >= 0 && strings.TrimSpace(rest[:c]) == "" {
				it.Comment = strings.TrimSpace(rest[c+3:])
				rest = ""
			}
			items = append(items, it)
			body = []string{rest}
			continue
		}
		body = append(body, trimmed)
	}
	flush()
	return items
}

// startsItem: an item line begins with its index after at most a couple of
// spaces; continuation lines are indented further and start with a key.
func startsItem(l string) bool {
	t := strings.TrimLeft(l, " ")
	if len(l)-len(t) > 2 || t == "" || t[0] < '0' || t[0] > '9' {
		return false
	}
	i := 0
	for i < len(t) && t[i] >= '0' && t[i] <= '9' {
		i++
	}
	return i == len(t) || t[i] == ' '
}

func parsePairs(s string) Record {
	out := Record{}
	idx := keyAt.FindAllStringSubmatchIndex(s, -1)
	for i, m := range idx {
		key := s[m[2]:m[3]]
		end := len(s)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		v := strings.TrimSpace(s[m[1]:end])
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = strings.ReplaceAll(v[1:len(v)-1], `\"`, `"`)
		}
		out[key] = v
	}
	return out
}

// ParseAsValue parses `:put [... print as-value]`: "key=value" pairs joined
// with ";". A list starts a new item at every ".id=". Limitation: a value
// that itself contains ";" (possible in comments) is split — prefer
// :serialize to=json where the field may carry free text.
func ParseAsValue(text string) []Record {
	text = strings.TrimSpace(strings.ReplaceAll(Text(text), "\r\n", "\n"))
	if text == "" {
		return nil
	}
	var out []Record
	cur := Record{}
	last := ""
	for _, part := range strings.Split(text, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			// a list value continues: `tagged=ether1;ether2` (as-value joins
			// array elements with ';' too) — keep it comma-separated
			if last != "" && part != "" {
				cur[last] += "," + part
			}
			continue
		}
		last = k
		if k == ".id" && len(cur) > 0 {
			out = append(out, cur)
			cur = Record{}
		}
		cur[k] = v
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// ---- value decoders ---------------------------------------------------------

var durUnit = regexp.MustCompile(`(\d+)(us|ms|w|d|h|m|s)`)

// ParseDuration understands every duration form RouterOS emits:
//
//	"1w9h15m28s", "45m", "1s500ms", "7ms222us"   text print
//	"1w09:15:28", "3d02:01:00", "09:15:28"   print as-value
//	"1970-01-08 09:15:28"   :serialize to=json (duration since the epoch)
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if t, err := time.Parse("2006-01-02 15:04:05", s); err == nil {
		d := t.Sub(time.Unix(0, 0).UTC())
		if d < 0 || d == math.MaxInt64 { // before 1970, or more than fits: Sub stops at its limits
			return 0, fmt.Errorf("duration %q", s)
		}
		return d, nil
	}
	var total time.Duration
	rest := s
	if i := strings.LastIndexAny(s, "wd"); strings.Contains(s, ":") {
		// "[<n>w][<n>d]hh:mm:ss"
		prefix, clock := "", s
		if i >= 0 {
			prefix, clock = s[:i+1], s[i+1:]
		}
		parts := strings.Split(clock, ":")
		if len(parts) != 3 {
			return 0, fmt.Errorf("duration %q", s)
		}
		var hms [3]int
		for j, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil {
				return 0, fmt.Errorf("duration %q", s)
			}
			hms[j] = n
		}
		for j, unit := range []time.Duration{time.Hour, time.Minute, time.Second} {
			if !addUnits(&total, hms[j], unit) {
				return 0, fmt.Errorf("duration %q", s)
			}
		}
		rest = prefix
		if rest == "" {
			return total, nil
		}
	}
	matched := 0
	for _, m := range durUnit.FindAllStringSubmatch(rest, -1) {
		n, err := strconv.Atoi(m[1])
		matched += len(m[0])
		unit := map[string]time.Duration{"w": 7 * 24 * time.Hour, "d": 24 * time.Hour, "h": time.Hour, "m": time.Minute, "s": time.Second, "ms": time.Millisecond, "us": time.Microsecond}[m[2]]
		if err != nil || !addUnits(&total, n, unit) {
			return 0, fmt.Errorf("duration %q", s)
		}
	}
	if matched != len(rest) {
		return 0, fmt.Errorf("duration %q", s)
	}
	return total, nil
}

// addUnits adds n units to total; false: negative, or more than fits (292 years).
func addUnits(total *time.Duration, n int, unit time.Duration) bool {
	if n < 0 || time.Duration(n) > (math.MaxInt64-*total)/unit {
		return false
	}
	*total += time.Duration(n) * unit
	return true
}

// FormatDuration renders a duration the way RouterOS prints it: "1w9h15m28s".
func FormatDuration(d time.Duration) string {
	if d < time.Second {
		return "0s"
	}
	var b strings.Builder
	secs := int64(d / time.Second)
	for _, u := range []struct {
		n    int64
		name string
	}{{7 * 86400, "w"}, {86400, "d"}, {3600, "h"}, {60, "m"}, {1, "s"}} {
		if secs >= u.n {
			fmt.Fprintf(&b, "%d%s", secs/u.n, u.name)
			secs %= u.n
		}
	}
	return b.String()
}

var sizeRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*(B|KiB|MiB|GiB|TiB)?$`)

// ParseBytes turns "645.1MiB", "128.0MiB", "96137216" into bytes.
func ParseBytes(s string) (float64, error) {
	m := sizeRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, fmt.Errorf("size %q", s)
	}
	n, _ := strconv.ParseFloat(m[1], 64)
	mult := map[string]float64{"": 1, "B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}[m[2]]
	return n * mult, nil
}

// SplitVersion: "7.24.4 (stable)" -> "7.24.4", "stable". The build time a
// neighbour table entry adds is dropped, after the channel —
// "7.22.1 (stable) 2026-03-23 14:35:15" (RouterOS 7.24, a real fleet) — or
// with no channel at all: "7.25.3 2026-12-07 12:09:26" (7.25, the same).
func SplitVersion(s string) (version, channel string) {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, " ("); i >= 0 {
		if j := strings.IndexByte(s[i+2:], ')'); j >= 0 {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+2 : i+2+j])
		}
	}
	if m := builtAfter.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(m[1]), ""
	}
	return s, ""
}

var (
	rosVersion = regexp.MustCompile(`^[67]\.\d+(\.\d+)?((alpha|beta|rc)\d+)?$`)
	builtAfter = regexp.MustCompile(`^(\S+) \d{4}-\d{2}-\d{2}( \d{2}:\d{2}:\d{2})?$`)
)

// IsRouterOSVersion: s reads as a RouterOS version as a neighbour announces
// it — with its channel, "7.22.1 (stable) 2026-03-23 14:35:15", or with the
// build time alone, "7.25.3 2026-12-07 12:09:26". A MikroTik neighbour may
// report no platform (RouterOS 7.24 and 7.25 on a real fleet): its version
// still tells it. A bare number ("7.22.1") is not enough.
func IsRouterOSVersion(s string) bool {
	v, ch := SplitVersion(s)
	switch ch {
	case "stable", "long-term", "testing", "development":
		return rosVersion.MatchString(v)
	case "":
		return builtAfter.MatchString(strings.TrimSpace(s)) && rosVersion.MatchString(v)
	}
	return false
}

// CleanVersion: "7.22.1 (stable) 2026-03-23 14:35:15" -> "7.22.1 (stable)",
// "7.25.3 2026-12-07 12:09:26" -> "7.25.3"; anything else as it is (trimmed).
func CleanVersion(s string) string {
	v, ch := SplitVersion(s)
	if ch != "" {
		return v + " (" + ch + ")"
	}
	return v
}

// ---- typed views ------------------------------------------------------------

// Resource is /system resource, whichever output form it came from.
type Resource struct {
	Uptime            time.Duration
	Version, Channel  string
	BoardName, Arch   string
	CPULoad, CPUCount int
	FreeMemory        int64
	TotalMemory       int64
	// the flash memory, bytes; 0 = not said (queue 63)
	FreeStorage, TotalStorage int64
	BadBlocks                 *float64 // percent of the flash; nil on a router that does not say
}

// MemoryUsedPct is the used share of RAM in percent, rounded.
func (r Resource) MemoryUsedPct() (int, bool) {
	if r.TotalMemory <= 0 {
		return 0, false
	}
	return int((float64(r.TotalMemory-r.FreeMemory)/float64(r.TotalMemory))*100 + 0.5), true
}

func resourceFrom(get func(string) string, bytes func(string) (int64, error)) (Resource, error) {
	var r Resource
	var err error
	if r.Uptime, err = ParseDuration(get("uptime")); err != nil {
		return r, err
	}
	r.Version, r.Channel = SplitVersion(get("version"))
	r.BoardName, r.Arch = get("board-name"), get("architecture-name")
	if r.CPULoad, err = strconv.Atoi(strings.TrimSuffix(get("cpu-load"), "%")); err != nil {
		return r, fmt.Errorf("cpu-load %q", get("cpu-load"))
	}
	r.CPUCount, _ = strconv.Atoi(get("cpu-count"))
	if r.FreeMemory, err = bytes("free-memory"); err != nil {
		return r, err
	}
	if r.TotalMemory, err = bytes("total-memory"); err != nil {
		return r, err
	}
	free, err1 := bytes("free-hdd-space")
	total, err2 := bytes("total-hdd-space")
	if err1 == nil && err2 == nil && total > 0 {
		r.FreeStorage, r.TotalStorage = free, total
	}
	if v, err := strconv.ParseFloat(strings.TrimSuffix(get("bad-blocks"), "%"), 64); err == nil {
		r.BadBlocks = &v
	}
	return r, nil
}

// ResourceFromText decodes `/system resource print` (sizes like "645.1MiB":
// accurate to the printed precision only).
func ResourceFromText(text string) (Resource, error) { return ResourceFromRecord(ParseKV(text)) }

// ResourceFromRecord decodes string properties as printed by the console or
// returned by the REST API (sizes with or without units, text durations).
func ResourceFromRecord(rec Record) (Resource, error) {
	return resourceFrom(func(k string) string { return rec[k] }, func(k string) (int64, error) {
		f, err := ParseBytes(rec[k])
		return int64(f), err
	})
}

// ResourceFromAsValue decodes `:put [/system resource print as-value]`.
func ResourceFromAsValue(text string) (Resource, error) {
	recs := ParseAsValue(text)
	if len(recs) != 1 {
		return Resource{}, fmt.Errorf("resource as-value: %d items", len(recs))
	}
	rec := recs[0]
	return resourceFrom(func(k string) string { return rec[k] }, func(k string) (int64, error) {
		return strconv.ParseInt(rec[k], 10, 64)
	})
}

// ResourceFromJSON decodes `:put [:serialize to=json [/system resource print
// as-value]]`. :serialize guesses types: durations arrive as epoch datetimes
// and dotted numbers as floats ("minimum-version": 7.600000 — so 7.10 would
// read as 7.1). Fields are therefore decoded by a fixed schema, and
// version-like numbers are never taken from this form.
func ResourceFromJSON(text string) (Resource, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &raw); err != nil {
		return Resource{}, err
	}
	str := func(k string) string {
		var s string
		if json.Unmarshal(raw[k], &s) == nil {
			return s
		}
		return strings.TrimSpace(string(raw[k]))
	}
	// RouterOS 7.25 came back as 7.250000 (seen on a CHR after an upgrade):
	// a version that is not text is refused, so the caller reads `print
	// as-value`, where it stays text.
	var version string
	if json.Unmarshal(raw["version"], &version) != nil {
		return Resource{}, fmt.Errorf("version %s is not text", strings.TrimSpace(string(raw["version"])))
	}
	return resourceFrom(str, func(k string) (int64, error) {
		var n json.Number
		d := json.NewDecoder(strings.NewReader(string(raw[k])))
		d.UseNumber()
		if err := d.Decode(&n); err != nil {
			return 0, fmt.Errorf("%s: %v", k, err)
		}
		return n.Int64()
	})
}

// Sensors is /system health (RouterOS 7: NAME/VALUE/TYPE rows).
type Sensors []Record

// Temperature prefers the CPU sensor, then any °C sensor.
func (s Sensors) Temperature() (float64, bool) {
	return s.pick(func(r Record) bool { return r["name"] == "cpu-temperature" }, "C")
}

// Voltage is the first sensor of type V (psu1-voltage, voltage, …).
func (s Sensors) Voltage() (float64, bool) {
	return s.pick(func(r Record) bool { return r["name"] == "voltage" }, "V")
}

func (s Sensors) pick(preferred func(Record) bool, unit string) (float64, bool) {
	ordered := append(Sensors{}, s...)
	sort.SliceStable(ordered, func(i, j int) bool { return preferred(ordered[i]) && !preferred(ordered[j]) })
	for _, r := range ordered {
		if r["type"] == unit {
			if v, err := strconv.ParseFloat(r["value"], 64); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

// Sensor is one row of /system health as the router names it (SPEC M3.4):
// temperatures, voltages, currents, power, fans (RPM) and power-supply
// states ("ok", "fail"; no type).
type Sensor struct {
	Name, Value, Type string
}

var (
	sensorName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	sensorValue = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,24}$`)
	sensorType  = regexp.MustCompile(`^[A-Za-z%]{0,8}$`)
)

// maxSensors: a router with more is cut there (a CCR has about a dozen).
const maxSensors = 32

// List: every row with a plain name, value and type, in the router's order
// (at most maxSensors); anything else is left out, never stored.
func (s Sensors) List() []Sensor {
	out := []Sensor{}
	for _, r := range s {
		if len(out) == maxSensors {
			break
		}
		n, v, t := r["name"], r["value"], r["type"]
		if sensorName.MatchString(n) && sensorValue.MatchString(v) && sensorType.MatchString(t) {
			out = append(out, Sensor{Name: n, Value: v, Type: t})
		}
	}
	return out
}

// Identity: the router's /system identity name as printed by
// `:put [/system identity get name]` or REST; "" when it is no plain name.
func Identity(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}

// Interface is the part of /interface the monitor needs.
type Interface struct {
	Name, Type, MAC, Comment string
	Running, Disabled, Slave bool
}

// InterfacesFromAsValue decodes `:put [/interface print as-value]`.
func InterfacesFromAsValue(text string) []Interface {
	var out []Interface
	for _, r := range ParseAsValue(text) {
		out = append(out, Interface{Name: r["name"], Type: r["type"], MAC: r["mac-address"], Comment: r["comment"],
			Running: r["running"] == "true", Disabled: r["disabled"] == "true", Slave: r["slave"] == "true"})
	}
	return out
}

// InterfacesFromDetail decodes `/interface print detail` (flags as columns).
func InterfacesFromDetail(text string) []Interface {
	var out []Interface
	for _, it := range ParseDetail(text) {
		out = append(out, Interface{Name: it.Fields["name"], Type: it.Fields["type"], MAC: it.Fields["mac-address"], Comment: it.Comment,
			Running: it.Flags["running"], Disabled: it.Flags["disabled"], Slave: it.Flags["slave"]})
	}
	return out
}

// AddressesFromAsValue: the addresses of `:put [/ip address print as-value]`
// (or /ipv6), without the prefix length; disabled and invalid ones skipped.
// Used to recognise which device sent a syslog message (SPEC M8.2).
func AddressesFromAsValue(text string) []string {
	return AddressesFromRecords(ParseAsValue(text))
}

// AddressesFromRecords does the same for REST records (/rest/ip/address).
func AddressesFromRecords(recs []Record) []string {
	out := []string{}
	for _, r := range recs {
		if r["disabled"] == "true" || r["invalid"] == "true" {
			continue
		}
		a, _, _ := strings.Cut(r["address"], "/")
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// AddressesByInterface: the enabled, valid addresses of each interface,
// address/prefix as the router writes them (uplinks, SPEC M17.2).
func AddressesByInterface(recs []Record) map[string][]string {
	out := map[string][]string{}
	for _, r := range recs {
		if r["disabled"] == "true" || r["invalid"] == "true" {
			continue
		}
		a, i := strings.TrimSpace(r["address"]), r["interface"]
		if a != "" && i != "" {
			out[i] = append(out[i], a)
		}
	}
	return out
}

// ---- device page (SPEC M4.1, M4.3) ---------------------------------------------

// Service is one IP service (/ip service): winbox, ssh, www, api, ...
type Service struct {
	Name     string
	Port     int
	Disabled bool
	From     string // available-from / address: who may connect ("" = anyone)
}

// ServicesFromRecords keeps the configured services; RouterOS 7 also lists
// dynamic entries for the connections in use, which are skipped.
func ServicesFromRecords(recs []Record) []Service {
	out := []Service{}
	for _, r := range recs {
		if r["dynamic"] == "true" || r["name"] == "" {
			continue
		}
		port, _ := strconv.Atoi(r["port"])
		from := r["available-from"]
		if from == "" {
			from = r["address"]
		}
		out = append(out, Service{Name: r["name"], Port: port, Disabled: r["disabled"] == "true", From: from})
	}
	return out
}

// Neighbor is one entry of /ip neighbor (MNDP/CDP/LLDP).
type Neighbor struct {
	Interface, Address, MAC, Identity, Platform, Board, Version string
	FromARP                                                     bool   // the address is the router's ARP entry for the MAC
	FoundBy                                                     string // "lldp", "cdp,mndp": the protocols it was heard with ("" before RouterOS 7.7)
	Port                                                        string // the port at its end, as it says itself ("bridge/ether5")
	Caps                                                        string // what it says it is ("bridge,router", "telephone")
}

func NeighborsFromRecords(recs []Record) []Neighbor {
	out := []Neighbor{}
	for _, r := range recs {
		iface := r["interface"]
		if i := strings.IndexByte(iface, ','); i > 0 { // "ether1,bridge": the port first
			iface = iface[:i]
		}
		addr := r["address"]
		if addr == "" { // a plain as-value of 7.24 has it here only (CHR 7.24.4)
			addr = r["address4"]
		}
		out = append(out, Neighbor{Interface: iface, Address: addr, MAC: r["mac-address"], Identity: r["identity"],
			Platform: r["platform"], Board: r["board"], Version: CleanVersion(r["version"]),
			FoundBy: r["discovered-by"], Port: r["interface-name"], Caps: r["system-caps-enabled"]})
	}
	return out
}

// VLANRole of a bridge port from the bridge VLAN table: access (untagged
// only), trunk (tagged only), hybrid (both), with the VLAN ids it carries.
type VLANRole struct {
	Role string
	IDs  []int
}

// expandIDs: "10,20,100-102" -> 10 20 100 101 102 (a range is capped).
func expandIDs(s string) []int {
	var out []int
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if a, b, ok := strings.Cut(p, "-"); ok {
			lo, e1 := strconv.Atoi(a)
			hi, e2 := strconv.Atoi(b)
			if e1 == nil && e2 == nil && hi >= lo && hi-lo < 4096 {
				for v := lo; v <= hi; v++ {
					out = append(out, v)
				}
			}
		} else if v, err := strconv.Atoi(p); err == nil {
			out = append(out, v)
		}
	}
	return out
}

// VLANRoles computes the role of every port in /interface bridge vlan
// (current-tagged/current-untagged when present: they include dynamic
// members). Ports without entries get none (VLAN filtering off).
func VLANRoles(vlans []Record) map[string]VLANRole {
	tagged, untagged := map[string]map[int]bool{}, map[string]map[int]bool{}
	add := func(m map[string]map[int]bool, ports string, ids []int) {
		for _, p := range strings.Split(ports, ",") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			if m[p] == nil {
				m[p] = map[int]bool{}
			}
			for _, id := range ids {
				m[p][id] = true
			}
		}
	}
	for _, v := range vlans {
		if v["disabled"] == "true" {
			continue
		}
		ids := expandIDs(v["vlan-ids"])
		t, u := v["current-tagged"], v["current-untagged"]
		if t == "" && u == "" {
			t, u = v["tagged"], v["untagged"]
		}
		add(tagged, t, ids)
		add(untagged, u, ids)
	}
	out := map[string]VLANRole{}
	for _, port := range unionKeys(tagged, untagged) {
		role := "hybrid"
		switch {
		case len(tagged[port]) == 0:
			role = "access"
		case len(untagged[port]) == 0:
			role = "trunk"
		}
		ids := map[int]bool{}
		for id := range tagged[port] {
			ids[id] = true
		}
		for id := range untagged[port] {
			ids[id] = true
		}
		list := make([]int, 0, len(ids))
		for id := range ids {
			list = append(list, id)
		}
		sort.Ints(list)
		if len(list) > 64 {
			list = list[:64]
		}
		out[port] = VLANRole{Role: role, IDs: list}
	}
	return out
}

func unionKeys(a, b map[string]map[int]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]map[int]bool{a, b} {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Counters: rx/tx bytes per interface (/interface print stats, or REST).
func Counters(recs []Record) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for _, r := range recs {
		rx, e1 := strconv.ParseUint(r["rx-byte"], 10, 64)
		tx, e2 := strconv.ParseUint(r["tx-byte"], 10, 64)
		if r["name"] != "" && e1 == nil && e2 == nil {
			out[r["name"]] = [2]uint64{rx, tx}
		}
	}
	return out
}

// BGPSession is one entry of /routing/bgp/session (RouterOS 7), the cache of
// sessions: an established one has established=true and an uptime; one that
// went down stays a while without either, with last-stopped (seen on a CHR
// 7.24.4). A connection whose TCP never came up has no entry at all.
type BGPSession struct {
	Name, Instance, RemoteAddress, RemoteAS, LocalAS string
	Established                                      bool
	Uptime                                           time.Duration // 0 when not established
	LastStarted                                      string        // changes with every new establishment
	Prefixes                                         *int
}

func BGPSessionsFromRecords(recs []Record) []BGPSession {
	out := []BGPSession{}
	for _, r := range recs {
		if r["name"] == "" {
			continue
		}
		s := BGPSession{Name: r["name"], Instance: r["instance"], RemoteAddress: r["remote.address"], RemoteAS: r["remote.as"],
			LocalAS: r["local.as"], Established: r["established"] == "true", LastStarted: r["last-started"]}
		if s.Established {
			s.Uptime = BGPUptime(r["uptime"])
		}
		if n, err := strconv.Atoi(r["prefix-count"]); err == nil {
			s.Prefixes = &n
		}
		out = append(out, s)
	}
	return out
}

// BGPUptime reads a session uptime: "00:00:32.250" over SSH (as-value), "750ms"
// or "32s250ms" over REST. What does not parse is 0.
func BGPUptime(s string) time.Duration {
	s = strings.TrimSpace(s)
	if strings.Contains(s, ":") {
		if i := strings.LastIndexByte(s, '.'); i > strings.LastIndexByte(s, ':') {
			s = s[:i] // fractions of a second
		}
	}
	d, err := ParseDuration(s)
	if err != nil {
		return 0
	}
	return d
}
