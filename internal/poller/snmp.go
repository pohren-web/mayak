package poller

// SNMPv2c monitoring (SPEC M3.6, REVIEW BUG-7). The OIDs were checked against
// `print oid` on a real RouterOS 7.24.4 router (test/fixtures/routeros/7.24.4/
// chateau-lte6-ax/*-oid.txt): RAM is hrStorage row 65536 — so it is found by
// type, never by index — and the health sensors live in mtxrGaugeTable with
// sparse indices (17, 7101, 7201), not in scalar OIDs. The board, serial,
// firmware and version scalars come from MIKROTIK-MIB (not listed by
// `print oid`; missing ones are simply skipped).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

const (
	oidSysUpTime     = ".1.3.6.1.2.1.1.3.0"
	oidSysName       = ".1.3.6.1.2.1.1.5.0" // RouterOS answers its /system identity
	oidLicSoftwareID = ".1.3.6.1.4.1.14988.1.1.4.1.0"
	oidLicVersion    = ".1.3.6.1.4.1.14988.1.1.4.4.0"
	oidSerial        = ".1.3.6.1.4.1.14988.1.1.7.3.0"
	oidFirmware      = ".1.3.6.1.4.1.14988.1.1.7.4.0"
	oidFirmwareNext  = ".1.3.6.1.4.1.14988.1.1.7.7.0" // mtxrFirmwareUpgradeVersion (MIKROTIK-MIB)
	oidBoardName     = ".1.3.6.1.4.1.14988.1.1.7.8.0"
	oidHlTemperature = ".1.3.6.1.4.1.14988.1.1.3.10.0" // deci-°C, older boards
	oidHlVoltage     = ".1.3.6.1.4.1.14988.1.1.3.8.0"  // dV, older boards

	oidProcessorLoad = ".1.3.6.1.2.1.25.3.3.1.2"
	oidStorageType   = ".1.3.6.1.2.1.25.2.3.1.2"
	oidStorageUnits  = ".1.3.6.1.2.1.25.2.3.1.4"
	oidStorageSize   = ".1.3.6.1.2.1.25.2.3.1.5"
	oidStorageUsed   = ".1.3.6.1.2.1.25.2.3.1.6"
	oidStorageRAM    = ".1.3.6.1.2.1.25.2.1.2" // hrStorageRam
	oidGaugeName     = ".1.3.6.1.4.1.14988.1.1.3.100.1.2"
	oidGaugeValue    = ".1.3.6.1.4.1.14988.1.1.3.100.1.3"
	oidGaugeUnit     = ".1.3.6.1.4.1.14988.1.1.3.100.1.4"
	oidIfDescr       = ".1.3.6.1.2.1.2.2.1.2"
	oidIfType        = ".1.3.6.1.2.1.2.2.1.3"
	oidIfPhysAddress = ".1.3.6.1.2.1.2.2.1.6"
	oidIfAdminStatus = ".1.3.6.1.2.1.2.2.1.7"
	oidIfOperStatus  = ".1.3.6.1.2.1.2.2.1.8"
	oidIfHCIn        = ".1.3.6.1.2.1.31.1.1.1.6"  // ifHCInOctets (IF-MIB, 64 bit): RouterOS's bytes-in
	oidIfHCOut       = ".1.3.6.1.2.1.31.1.1.1.10" // ifHCOutOctets: bytes-out
	oidIfHighSpeed   = ".1.3.6.1.2.1.31.1.1.1.15" // ifHighSpeed: the rate in Mbit/s (queue 38)
	oidIPAdEntAddr   = ".1.3.6.1.2.1.4.20.1.1"    // ipAddrTable: the router's IPv4 addresses (syslog attribution)
)

// mtxrGaugeUnit (MIKROTIK-MIB)
const (
	gaugeCelsius  = 1
	gaugeRPM      = 2
	gaugeDeciVolt = 3
	gaugeDeciAmp  = 4
	gaugeDeciWatt = 5
)

// snmpData is everything one poll reads; column maps are keyed by row index.
type snmpData struct {
	scalars  map[string]any
	cpuLoads []int64
	storage  map[string]map[string]any // column OID -> index -> value
	gauges   map[string]map[string]any
	ifaces   map[string]map[string]any
	addrs    map[string]any // ipAdEntAddr
	// missed: the columns not read to their end, and why. What an answer
	// lacks is not known - it is not zero, down or gone (audit D3).
	missed map[string]error
}

// whole: every one of these columns was read to its end.
func (d snmpData) whole(oids ...string) bool {
	for _, oid := range oids {
		if d.missed[oid] != nil {
			return false
		}
	}
	return true
}

func toInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case uint:
		return int64(x), true
	case uint32:
		return int64(x), true
	case uint64:
		return int64(x), true
	}
	return 0, false
}

// toUint: a Counter64 (or a smaller counter) as it is.
func toUint(v any) (uint64, bool) {
	switch x := v.(type) {
	case uint64:
		return x, true
	case uint32:
		return uint64(x), true
	case uint:
		return uint64(x), true
	case int64:
		return uint64(x), x >= 0
	case int:
		return uint64(x), x >= 0
	}
	return 0, false
}

// snmpCounters (SPEC M3.6): the 64-bit byte counters of each interface by
// name (ifDescr is the RouterOS name), as the SSH and REST polls give them.
func snmpCounters(d snmpData) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for idx, name := range d.ifaces[oidIfDescr] {
		rx, ok1 := toUint(d.ifaces[oidIfHCIn][idx])
		tx, ok2 := toUint(d.ifaces[oidIfHCOut][idx])
		if n := toStr(name); n != "" && ok1 && ok2 {
			out[n] = [2]uint64{rx, tx}
		}
	}
	return out
}

func toStr(v any) string {
	switch x := v.(type) {
	case []byte:
		return strings.TrimRight(string(x), "\x00")
	case string:
		return x
	}
	return ""
}

var ifTypeNames = map[int64]string{6: "ether", 24: "loopback", 71: "wifi", 131: "tunnel", 135: "vlan", 136: "vlan", 209: "bridge", 161: "bond", 23: "ppp", 53: "virtual"}

// snapshotFromSNMP turns raw SNMP values into a poll result (pure; unit-tested).
func snapshotFromSNMP(d snmpData) fleet.Snapshot {
	snap := fleet.Snapshot{Status: "online"}
	str := func(oid string) *string {
		if s := strings.TrimSpace(toStr(d.scalars[oid])); s != "" {
			return &s
		}
		return nil
	}
	if ticks, ok := toInt(d.scalars[oidSysUpTime]); ok {
		up := routeros.FormatDuration(time.Duration(ticks) * 10 * time.Millisecond)
		snap.Uptime = &up
	}
	snap.RouterOS = str(oidLicVersion)
	if s := routeros.Identity(toStr(d.scalars[oidSysName])); s != "" {
		snap.Identity = &s
	}
	snap.Board = str(oidBoardName)
	snap.Serial = str(oidSerial)
	snap.SoftwareID = str(oidLicSoftwareID)
	snap.FirmwareCurrent = str(oidFirmware)
	snap.FirmwareUpgrade = str(oidFirmwareNext)

	if len(d.cpuLoads) > 0 && d.whole(oidProcessorLoad) {
		var sum int64
		for _, l := range d.cpuLoads {
			sum += l
		}
		cpu := math.Round(float64(sum) / float64(len(d.cpuLoads)))
		snap.CPU = &cpu
	}
	for idx, typ := range d.storage[oidStorageType] {
		if strings.TrimPrefix(fmt.Sprint(typ), ".") != strings.TrimPrefix(oidStorageRAM, ".") {
			continue
		}
		size, ok1 := toInt(d.storage[oidStorageSize][idx])
		used, ok2 := toInt(d.storage[oidStorageUsed][idx])
		if ok1 && ok2 && size > 0 {
			m := math.Round(float64(used) / float64(size) * 100)
			snap.Memory = &m
		}
		break
	}

	snapSensors(&snap, d)

	// the ports: without the whole list of names the stored rows stay
	if names := d.ifaces[oidIfDescr]; len(names) > 0 && d.whole(oidIfDescr) {
		snap.Interfaces = []fleet.IfaceSnap{}
		rest := d.whole(oidIfType, oidIfPhysAddress, oidIfHighSpeed)
		for _, idx := range sortedKeys(names) {
			typ, _ := toInt(d.ifaces[oidIfType][idx])
			admin, ok1 := toInt(d.ifaces[oidIfAdminStatus][idx])
			oper, ok2 := toInt(d.ifaces[oidIfOperStatus][idx])
			name := typeName(typ)
			i := fleet.IfaceSnap{Name: toStr(names[idx]), Type: name,
				MAC: macString(d.ifaces[oidIfPhysAddress][idx]), Running: oper == 1, Disabled: admin == 2,
				StateUnread: !ok1 || !ok2, RestUnread: !rest} // a tunnel gone between two columns lacks its state, too
			if mbps, ok := toInt(d.ifaces[oidIfHighSpeed][idx]); ok && i.Running && name == "ether" {
				i.Speed = snmpRate(mbps)
			}
			snap.Interfaces = append(snap.Interfaces, i)
		}
	}
	return snap
}

// snapSensors: temperature, voltage and the health rows of an SNMP answer.
func snapSensors(snap *fleet.Snapshot, d snmpData) {
	if !d.whole(oidGaugeName, oidGaugeValue, oidGaugeUnit) {
		return // half the names could make another sensor "the temperature"
	}
	// sensors, in index order: temperature prefers cpu-temperature, else the
	// first °C gauge; voltage is the first dV gauge (psu1 before psu2)
	var tempIdx, voltIdx string
	for _, idx := range sortedKeys(d.gauges[oidGaugeName]) {
		unit, _ := toInt(d.gauges[oidGaugeUnit][idx])
		if unit == gaugeCelsius && (tempIdx == "" || toStr(d.gauges[oidGaugeName][idx]) == "cpu-temperature") {
			tempIdx = idx
		}
		if unit == gaugeDeciVolt && voltIdx == "" {
			voltIdx = idx
		}
	}
	// every gauge with a known unit, as /system health names it (SPEC M3.4);
	// states (unit 6) are left out: their numbers are not documented
	if names := d.gauges[oidGaugeName]; len(names) > 0 {
		rows := routeros.Sensors{}
		for _, idx := range sortedKeys(names) {
			unit, _ := toInt(d.gauges[oidGaugeUnit][idx])
			v, ok := toInt(d.gauges[oidGaugeValue][idx])
			if !ok {
				continue
			}
			typ, val := "", ""
			switch unit {
			case gaugeCelsius:
				typ, val = "C", strconv.FormatInt(v, 10)
			case gaugeRPM:
				typ, val = "RPM", strconv.FormatInt(v, 10)
			case gaugeDeciVolt, gaugeDeciAmp, gaugeDeciWatt:
				typ, val = map[int64]string{gaugeDeciVolt: "V", gaugeDeciAmp: "A", gaugeDeciWatt: "W"}[unit], strconv.FormatFloat(float64(v)/10, 'f', -1, 64)
			default:
				continue
			}
			rows = append(rows, routeros.Record{"name": toStr(names[idx]), "value": val, "type": typ})
		}
		snap.Health = healthSnaps(rows)
	}
	if v, ok := toInt(d.gauges[oidGaugeValue][tempIdx]); ok && tempIdx != "" {
		t := float64(v)
		snap.Temperature = &t
	} else if v, ok := toInt(d.scalars[oidHlTemperature]); ok {
		t := float64(v) / 10
		snap.Temperature = &t
	}
	if v, ok := toInt(d.gauges[oidGaugeValue][voltIdx]); ok && voltIdx != "" {
		volt := float64(v) / 10
		snap.Voltage = &volt
	} else if v, ok := toInt(d.scalars[oidHlVoltage]); ok {
		volt := float64(v) / 10
		snap.Voltage = &volt
	}
}

func typeName(t int64) string {
	if n, ok := ifTypeNames[t]; ok {
		return n
	}
	return ""
}

// sortedKeys orders row indices numerically ("2" before "10").
func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return x - y
	})
	return keys
}

func macString(v any) string {
	b, ok := v.([]byte)
	if !ok || len(b) != 6 {
		return ""
	}
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

// probeSNMP reads one device over SNMPv2c. No community = no poll (there is
// no silent "public" default any more, REVIEW SEC-15).
func (l *Live) probeSNMP(ctx context.Context, t fleet.Target) fleet.Snapshot {
	d, fail := l.readSNMP(ctx, t)
	if fail != nil {
		return *fail
	}
	snap := snapshotFromSNMP(d)
	x := l.extrasOf(t.ID)
	// traffic (SPEC M3.6): rates and bytes from two polls' 64-bit counters, as
	// over SSH and REST. Counters not read this time: the next poll counts from
	// the ones before, no byte is lost.
	if snap.Interfaces != nil && d.whole(oidIfHCIn, oidIfHCOut) {
		x.rates(snap.Interfaces, snmpCounters(d), time.Now())
	}
	// the addresses attribute the router's log messages: kept when not read
	// whole, or when none came - it was reached at one
	if d.whole(oidIPAdEntAddr) {
		for _, v := range d.addrs {
			if a := toStr(v); a != "" && !strings.HasPrefix(a, "127.") {
				snap.Addresses = append(snap.Addresses, a)
			}
		}
	}
	if len(d.missed) > 0 {
		snap.Error = "the SNMP answer broke off: what was not read is shown as last read"
		x.logMissed(t, d, "what was not read stays as it was")
	}
	return snap
}

// logMissed: an SNMP answer that broke off, told in the log once an hour.
func (x *extras) logMissed(t fleet.Target, d snmpData, then string) {
	if x.tellIncomplete(time.Now()) {
		oids := slices.Sorted(maps.Keys(d.missed))
		slog.Warn("SNMP answer incomplete, "+then, "device", t.ID, "host", t.Host, "missing", oids, "err", d.missed[oids[0]])
	}
}

// agentError: the agent answered, with an error status.
type agentError struct{ status gosnmp.SNMPError }

func (e agentError) Error() string { return "the router answered " + e.status.String() }

// maxRows: a column with more is no router's; kept to the end of the poll, an
// agent that always has a next row would take the server's memory.
var maxRows = 20000

// walkColumn reads one column of a table. gosnmp's BulkWalk is not used: it
// ends quietly when the agent answers with an error status, and half a column
// then reads like a whole one.
func walkColumn(g *gosnmp.GoSNMP, root string, each func(index string, v any)) error {
	at, rows := root, 0
	for {
		res, err := g.GetBulk([]string{at}, 0, g.MaxRepetitions)
		if err != nil {
			return err
		}
		if res.Error != gosnmp.NoError {
			return agentError{res.Error}
		}
		if len(res.Variables) == 0 {
			return errors.New("an empty answer")
		}
		for _, v := range res.Variables {
			index, inside := strings.CutPrefix(v.Name, root+".")
			if !inside || v.Type == gosnmp.EndOfMibView || v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance {
				return nil // the next column, or the end of everything
			}
			if !oidAfter(v.Name, at) {
				return fmt.Errorf("the answer does not go on: %s after %s", v.Name, at)
			}
			if rows++; rows > maxRows {
				return fmt.Errorf("the table does not end: more than %d rows", maxRows)
			}
			at = v.Name
			each(index, v.Value)
		}
	}
}

// oidAfter: a comes after b in the order of a walk.
func oidAfter(a, b string) bool {
	x, y := strings.Split(strings.Trim(a, "."), "."), strings.Split(strings.Trim(b, "."), ".")
	for i := range min(len(x), len(y)) {
		m, _ := strconv.ParseUint(x[i], 10, 64)
		n, _ := strconv.ParseUint(y[i], 10, 64)
		if m != n {
			return m > n
		}
	}
	return len(x) > len(y)
}

// readSNMP: one SNMPv2c read of everything Mayak takes from a device; a
// non-nil snapshot is the failure to record instead.
func (l *Live) readSNMP(ctx context.Context, t fleet.Target) (snmpData, *fleet.Snapshot) {
	d := snmpData{scalars: map[string]any{}, storage: map[string]map[string]any{}, gauges: map[string]map[string]any{}, ifaces: map[string]map[string]any{},
		addrs: map[string]any{}, missed: map[string]error{}}
	fail := func(status, msg string) (snmpData, *fleet.Snapshot) {
		return d, &fleet.Snapshot{Status: status, Error: msg}
	}
	community, err := l.Box.Decrypt(t.CommunityEnc)
	if err != nil {
		return fail("credentials-unreadable", "the stored SNMP community cannot be decrypted")
	}
	if community == "" {
		return fail("unknown", "no SNMP community configured")
	}
	port := t.SNMPPort
	if port == 0 {
		port = 161
	}
	wait := l.snmpWait
	if wait == 0 {
		wait = 4 * time.Second
	}
	g := &gosnmp.GoSNMP{Target: strings.Trim(t.Host, "[]"), Port: uint16(port), Community: community, Version: gosnmp.Version2c,
		Timeout: wait, Retries: 1, MaxRepetitions: 25, Context: ctx}
	if err := g.Connect(); err != nil {
		return fail("offline", err.Error())
	}
	defer g.Conn.Close()

	res, err := g.Get([]string{oidSysUpTime, oidSysName, oidLicSoftwareID, oidLicVersion, oidSerial, oidFirmware, oidFirmwareNext, oidBoardName, oidHlTemperature, oidHlVoltage})
	if err != nil {
		return fail("offline", "no SNMP answer: "+err.Error())
	}
	for _, v := range res.Variables {
		if v.Type != gosnmp.NoSuchObject && v.Type != gosnmp.NoSuchInstance && v.Type != gosnmp.Null {
			d.scalars[v.Name] = v.Value
		}
	}
	if _, ok := d.scalars[oidSysUpTime]; !ok {
		return fail("not-accessible", "SNMP answered without sysUpTime")
	}
	// After two columns without an answer (each is asked twice, 8 s in all) the
	// rest is not asked: the time of the poll would run out over it.
	unanswered := 0
	walk := func(root string, into map[string]any) {
		if unanswered >= 2 {
			d.missed[root] = errors.New("not asked: the router did not answer twice")
			return
		}
		if err := walkColumn(g, root, func(index string, v any) { into[index] = v }); err != nil {
			d.missed[root] = err
			if !errors.As(err, &agentError{}) {
				unanswered++
			}
		}
	}
	column := func(table map[string]map[string]any, oid string) {
		table[oid] = map[string]any{}
		walk(oid, table[oid])
	}
	cpu := map[string]any{}
	walk(oidProcessorLoad, cpu)
	for _, v := range cpu {
		if n, ok := toInt(v); ok {
			d.cpuLoads = append(d.cpuLoads, n)
		}
	}
	for _, oid := range []string{oidStorageType, oidStorageUnits, oidStorageSize, oidStorageUsed} {
		column(d.storage, oid)
	}
	for _, oid := range []string{oidGaugeName, oidGaugeValue, oidGaugeUnit} {
		column(d.gauges, oid)
	}
	for _, oid := range []string{oidIfDescr, oidIfType, oidIfPhysAddress, oidIfAdminStatus, oidIfOperStatus, oidIfHCIn, oidIfHCOut, oidIfHighSpeed} {
		column(d.ifaces, oid)
	}
	walk(oidIPAdEntAddr, d.addrs)
	return d, nil
}

// SNMP first (SPEC M3.6): a device managed over SSH or REST that has an SNMP
// community is read over SNMP between its full polls. The full poll comes
// with the slow cycle (every slowEvery, and whenever SNMP fails), so the
// device page keeps everything only SSH or REST can read; the SNMP polls
// carry status, uptime, CPU, RAM, sensors, interface state and traffic.

// snmpFirstOf: the routine poll of this device goes over SNMP.
func (l *Live) snmpFirstOf(t fleet.Target) bool {
	return t.Method != "snmp" && t.CommunityEnc != "" && l.SNMPFirst != nil && l.SNMPFirst(t)
}

// probeSNMPFirst: the SNMP poll between full ones; false = do a full poll
// (its time has come, nothing to lay SNMP over yet, or SNMP did not answer
// as this device, or not to the end).
func (l *Live) probeSNMPFirst(ctx context.Context, t fleet.Target) (fleet.Snapshot, bool) {
	x := l.extrasOf(t.ID)
	ifaces := x.lastFull()
	if ifaces == nil || x.slowDue(time.Now()) {
		return fleet.Snapshot{}, false
	}
	// half the time at most: the full poll that takes over needs the rest
	if until, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(until)/2)
		defer cancel()
	}
	d, fail := l.readSNMP(ctx, t)
	if fail != nil {
		return fleet.Snapshot{}, false
	}
	if len(d.missed) > 0 {
		x.logMissed(t, d, "a full poll instead")
		return fleet.Snapshot{}, false
	}
	return snmpBetween(x, t, d, ifaces, time.Now())
}

// snmpBetween lays one SNMP read over the interfaces of the last full poll.
// Identity, version and the rest are left as the full poll read them (nil =
// keep); another serial number than the stored one hands over to the full
// poll, which checks the device's identity.
func snmpBetween(x *extras, t fleet.Target, d snmpData, ifaces []fleet.IfaceSnap, at time.Time) (fleet.Snapshot, bool) {
	full := snapshotFromSNMP(d)
	if full.Serial != nil && t.Serial != "" && *full.Serial != t.Serial {
		return fleet.Snapshot{}, false
	}
	via := "snmp"
	snap := fleet.Snapshot{Status: "online", Via: &via, Uptime: full.Uptime, CPU: full.CPU, Memory: full.Memory,
		Temperature: full.Temperature, Voltage: full.Voltage, Health: full.Health}
	state := map[string]fleet.IfaceSnap{}
	for _, i := range full.Interfaces {
		state[i.Name] = i
	}
	snap.Interfaces = ifaces
	for i := range snap.Interfaces {
		if s, ok := state[snap.Interfaces[i].Name]; ok && s.StateUnread {
			snap.Interfaces[i].StateUnread = true
			continue
		} else if ok {
			snap.Interfaces[i].Running, snap.Interfaces[i].Disabled = s.Running, s.Disabled
			if s.Speed != "" { // ifHighSpeed (queue 38)
				snap.Interfaces[i].Speed = s.Speed
			}
		}
		if !snap.Interfaces[i].Running {
			snap.Interfaces[i].Speed = ""
		}
	}
	x.rates(snap.Interfaces, snmpCounters(d), at)
	return snap, true
}

// snmpRate: ifHighSpeed (Mbit/s) in RouterOS's own form ("1Gbps",
// "100Mbps", "2.5Gbps"); "" for 0 or nonsense.
func snmpRate(mbps int64) string {
	switch {
	case mbps <= 0 || mbps > 1_000_000:
		return ""
	case mbps >= 1000 && mbps%100 == 0:
		return strconv.FormatFloat(float64(mbps)/1000, 'f', -1, 64) + "Gbps"
	}
	return strconv.FormatInt(mbps, 10) + "Mbps"
}
