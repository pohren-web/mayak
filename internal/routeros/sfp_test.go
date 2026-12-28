package routeros

import "testing"

// the text form of MikroTik's public manual (Ethernet, "Monitor")
const sfpMonitorText = `                      name: sfp-sfpplus1
                    status: link-ok
          auto-negotiation: done
                      rate: 10Gbps
               full-duplex: yes
        sfp-module-present: yes
                sfp-rx-los: no
              sfp-tx-fault: no
                  sfp-type: SFP/SFP+/SFP28/SFP56
        sfp-connector-type: LC
           sfp-vendor-name: MikroTik
    sfp-vendor-part-number: S+31DLC10D
            sfp-wavelength: 1310nm
           sfp-temperature: 35C
        sfp-supply-voltage: 3.284V
       sfp-tx-bias-current: 33mA
              sfp-tx-power: -1.98dBm
              sfp-rx-power: -2.581dBm
`

func TestSFPFromText(t *testing.T) {
	s := SFPFromRecord(ParseKV(sfpMonitorText))
	if !s.Present || s.RxLoss || s.Vendor != "MikroTik" || s.PartNumber != "S+31DLC10D" || s.Wavelength != "1310nm" || s.Type != "SFP/SFP+/SFP28/SFP56" {
		t.Fatalf("module: %+v", s)
	}
	for name, c := range map[string]struct {
		got  *float64
		want float64
	}{"rx": {s.RxPower, -2.581}, "tx": {s.TxPower, -1.98}, "temp": {s.Temperature, 35}, "volt": {s.Voltage, 3.284}, "bias": {s.BiasMA, 33}} {
		if c.got == nil || *c.got != c.want {
			t.Errorf("%s = %v, want %v", name, c.got, c.want)
		}
	}
}

func TestSFPFromREST(t *testing.T) {
	// REST may give the numbers bare; booleans as "true"
	s := SFPFromRecord(Record{"sfp-module-present": "true", "sfp-rx-los": "true", "sfp-rx-power": "-40", "sfp-tx-power": "-2.1 dBm", "sfp-temperature": "warm"})
	if !s.Present || !s.RxLoss || s.RxPower == nil || *s.RxPower != -40 || s.TxPower == nil || *s.TxPower != -2.1 || s.Temperature != nil || s.Voltage != nil {
		t.Fatalf("%+v", s)
	}
}

func TestSFPEmptyCage(t *testing.T) {
	s := SFPFromRecord(ParseKV("name: sfp1\nstatus: no-link\nsfp-module-present: no\nsfp-rx-power: -3dBm\n"))
	if s.Present || s.RxPower != nil {
		t.Fatalf("an empty cage has no readings: %+v", s)
	}
}

func TestSFPPorts(t *testing.T) {
	recs := ParseAsValue(`.id=*1;default-name=ether1;name=ether1;.id=*2;default-name=sfp-sfpplus1;name=uplink to core;.id=*3;default-name=combo1;name=combo1;.id=*4;default-name=sfp1";/system reboot;name=x;.id=*5;name=vlan-ish`)
	got := SFPPorts(recs)
	if len(got) != 2 || got[0] != (SFPPort{"*2", "sfp-sfpplus1", "uplink to core"}) || got[1].DefaultName != "combo1" {
		t.Fatalf("%+v", got)
	}
	if _, ok := SFPMonitorCommand(`sfp1" do={}`); ok {
		t.Fatal("a name with a quote must never reach a command")
	}
	if c, ok := SFPMonitorCommand("sfp28-1"); !ok || c != `/interface ethernet monitor [find default-name="sfp28-1"] once` {
		t.Fatal(c)
	}
}
