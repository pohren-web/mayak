package routeros

// SFP optics (SPEC M3.5): which ethernet ports take a module, and what
// `/interface ethernet monitor <port> once` tells about it. Only reads.
//
// The text form, from MikroTik's public manual (Ethernet, "Monitor"):
//
//	        sfp-module-present: yes
//	           sfp-vendor-name: MikroTik
//	    sfp-vendor-part-number: S+31DLC10D
//	            sfp-wavelength: 1310nm
//	           sfp-temperature: 35C
//	        sfp-supply-voltage: 3.284V
//	       sfp-tx-bias-current: 33mA
//	              sfp-tx-power: -1.98dBm
//	              sfp-rx-power: -2.581dBm
//
// REST answers the same keys in a JSON object; the numbers are read with
// or without their unit.

import (
	"regexp"
	"strconv"
	"strings"
)

// sfpPortRe: the default-name of a port with a cage (RouterOS sets it:
// sfp1, sfp-sfpplus1, sfp28-1, qsfpplus1-1, qsfp28-1-1, combo1). Only these
// characters, so the name is safe inside a command.
var sfpPortRe = regexp.MustCompile(`^(sfp|qsfp|combo)[a-z0-9-]{0,30}$`)

// SFPPort is an ethernet port with a cage: its default-name (the key of
// its history) and its name now.
type SFPPort struct {
	ID          string // .id, for REST
	DefaultName string
	Name        string
}

// SFPPorts picks the ports with a cage from /interface ethernet records.
func SFPPorts(recs []Record) []SFPPort {
	var out []SFPPort
	for _, r := range recs {
		dn := r["default-name"]
		if !sfpPortRe.MatchString(dn) {
			continue
		}
		name := r["name"]
		if name == "" {
			name = dn
		}
		out = append(out, SFPPort{ID: r[".id"], DefaultName: dn, Name: name})
	}
	return out
}

// SFPMonitorCommand: the SSH command that reads one port once.
func SFPMonitorCommand(defaultName string) (string, bool) {
	if !sfpPortRe.MatchString(defaultName) {
		return "", false
	}
	return `/interface ethernet monitor [find default-name="` + defaultName + `"] once`, true
}

// SFPReading is what a module reports; nil = not reported.
type SFPReading struct {
	Present                      bool
	RxLoss                       bool // sfp-rx-los: no light
	Vendor, PartNumber, Type     string
	Wavelength                   string // "1310nm"
	RxPower, TxPower             *float64
	Temperature, Voltage, BiasMA *float64
}

// SFPFromRecord reads one monitor answer (text form through ParseKV, or the
// REST object).
func SFPFromRecord(r Record) SFPReading {
	s := SFPReading{
		Present:    r["sfp-module-present"] == "yes" || r["sfp-module-present"] == "true",
		RxLoss:     r["sfp-rx-los"] == "yes" || r["sfp-rx-los"] == "true",
		Vendor:     clip(r["sfp-vendor-name"]),
		PartNumber: clip(r["sfp-vendor-part-number"]),
		Type:       clip(r["sfp-type"]),
		Wavelength: clip(r["sfp-wavelength"]),
	}
	if !s.Present {
		return SFPReading{}
	}
	s.RxPower = unitNumber(r["sfp-rx-power"], "dBm")
	s.TxPower = unitNumber(r["sfp-tx-power"], "dBm")
	s.Temperature = unitNumber(r["sfp-temperature"], "C")
	s.Voltage = unitNumber(r["sfp-supply-voltage"], "V")
	s.BiasMA = unitNumber(r["sfp-tx-bias-current"], "mA")
	return s
}

// unitNumber: "-2.581dBm", "-2.581 dBm" or "-2.581" → -2.581; anything
// else (empty, another unit, text) → nil.
func unitNumber(v, unit string) *float64 {
	v = strings.TrimSpace(v)
	v = strings.TrimSpace(strings.TrimSuffix(v, unit))
	if v == "" {
		return nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f != f || f > 1e6 || f < -1e6 {
		return nil
	}
	return &f
}

// clip: a vendor's text as shown, printable and short.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40])
	}
	return s
}
