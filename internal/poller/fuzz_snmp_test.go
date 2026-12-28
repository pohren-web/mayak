package poller

// Fuzz test of the SNMP answers (queue 132): any type in any column.

import (
	"math"
	"math/big"
	"testing"
)

var fuzzOIDs = struct{ scalars, storage, gauges, ifaces []string }{
	[]string{oidSysUpTime, oidSysName, oidLicSoftwareID, oidLicVersion, oidSerial, oidFirmware, oidFirmwareNext, oidBoardName, oidHlTemperature, oidHlVoltage},
	[]string{oidStorageType, oidStorageUnits, oidStorageSize, oidStorageUsed},
	[]string{oidGaugeName, oidGaugeValue, oidGaugeUnit},
	[]string{oidIfDescr, oidIfType, oidIfPhysAddress, oidIfAdminStatus, oidIfOperStatus, oidIfHCIn, oidIfHCOut, oidIfHighSpeed},
}

func FuzzSNMP(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, "RouterOS 7.24.4 (stable) on RB4011", uint64(math.MaxUint64))
	f.Add([]byte{9, 9, 9, 9}, "", uint64(1))
	f.Fuzz(func(t *testing.T, kinds []byte, text string, n uint64) {
		i := 0
		value := func() any {
			k := byte(0)
			if len(kinds) > 0 {
				k = kinds[i%len(kinds)]
			}
			i++
			switch k % 12 {
			case 0:
				return []byte(text)
			case 1:
				return text
			case 2:
				return int(n)
			case 3:
				return uint(n)
			case 4:
				return n
			case 5:
				return int64(n)
			case 6:
				return uint32(n)
			case 7:
				return nil
			case 8:
				return new(big.Int).SetUint64(n)
			case 9:
				return float32(n)
			case 10:
				return -1
			}
			return []byte(nil)
		}
		columns := func(oids ...string) map[string]map[string]any {
			out := map[string]map[string]any{}
			for _, oid := range oids {
				out[oid] = map[string]any{"1": value(), "2": value(), text: value()}
			}
			return out
		}
		d := snmpData{scalars: map[string]any{}, cpuLoads: []int64{int64(n), -1}, addrs: map[string]any{"10.0.0.1": value(), text: value()}, missed: map[string]error{}}
		for _, oid := range fuzzOIDs.scalars {
			d.scalars[oid] = value()
		}
		d.storage, d.gauges, d.ifaces = columns(fuzzOIDs.storage...), columns(fuzzOIDs.gauges...), columns(fuzzOIDs.ifaces...)
		snap := snapshotFromSNMP(d)
		if snap.CPU != nil && math.IsNaN(*snap.CPU) || snap.Memory != nil && math.IsNaN(*snap.Memory) {
			t.Fatalf("not a number: %+v", snap)
		}
		snmpCounters(d)
		oidAfter(text, "1.3.6")
	})
}
