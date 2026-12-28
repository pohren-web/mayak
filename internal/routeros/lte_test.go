package routeros

import "testing"

func TestLTEFromTextAndREST(t *testing.T) {
	text := `  registration-status: registered
     current-operator: 25503
    access-technology: Evolved 3G (LTE)
       current-cellid: 44436007
           phy-cellid: 304
         primary-band: B3@20Mhz earfcn: 1300 phy-cellid: 304
                 rssi: -73dBm
                 rsrp: -102dBm
                 rsrq: -13dB
                 sinr: 9dB
                 imsi: 255031234567890
                iccid: 8938003992123456789
                 imei: 356789012345678
`
	l := LTEFromRecord(ParseKV(text))
	if l.Registration != "registered" || l.Operator != "25503" || l.Technology != "Evolved 3G (LTE)" || l.CellID != "44436007" || l.PhyCellID != "304" {
		t.Fatalf("%+v", l)
	}
	if *l.RSRP != -102 || *l.RSRQ != -13 || *l.SINR != 9 || *l.RSSI != -73 || l.Band == "" {
		t.Fatalf("%+v", l)
	}
	r := LTEFromRecord(Record{"registration-status": "registered", "rsrp": "-95", "sinr": "12", "current-operator": "Kyivstar"})
	if *r.RSRP != -95 || *r.SINR != 12 || r.RSSI != nil || r.Operator != "Kyivstar" {
		t.Fatalf("%+v", r)
	}
	if !LTEFromRecord(Record{"status": "no SIM"}).Empty() || l.Empty() {
		t.Fatal("Empty")
	}
}

// Queue 203: a real FG621-EA names neither registration-status nor
// access-technology; status and data-class as in MikroTik's CLI reference.
func TestLTEModemWithStatusAndDataClass(t *testing.T) {
	l := LTEFromRecord(ParseKV(`              status: connected
     current-operator: Kyivstar
           data-class: LTE
         primary-band: B1@15MHz earfcn: 125 phy-cellid: 465
                 rsrp: -101dBm
`))
	if l.Registration != "connected" || l.Technology != "LTE" || l.Band != "B1@15MHz" || l.PhyCellID != "465" {
		t.Fatalf("%+v", l)
	}
	for in, want := range map[string][2]string{"": {}, "B3@20Mhz": {"B3@20Mhz", ""}, "B3 phy-cellid:": {"B3", ""}, "B3@20Mhz earfcn: 1300 phy-cellid: 304": {"B3@20Mhz", "304"}} {
		if b, c := lteBand(in); b != want[0] || c != want[1] {
			t.Errorf("%q: %q %q", in, b, c)
		}
	}
}

func TestLTEPortsAndCommand(t *testing.T) {
	ports := LTEPorts([]Record{
		{".id": "*1", "default-name": "lte1", "name": "provider-4g"},
		{".id": "*2", "name": "lte2"},                              // no default-name listed
		{".id": "*3", "default-name": `lte1"]; /system reboot; #`}, // never into a command
		{".id": "*4", "name": "wwan-usb"},
	})
	if len(ports) != 2 || ports[0].Name != "provider-4g" || ports[1].DefaultName != "lte2" || !ports[1].ByName {
		t.Fatalf("%+v", ports)
	}
	c, ok := LTEMonitorCommand(ports[0])
	if !ok || c != `/interface lte monitor [find default-name="lte1"] once` {
		t.Fatal(c)
	}
	c, _ = LTEMonitorCommand(ports[1])
	if c != `/interface lte monitor [find name="lte2"] once` {
		t.Fatal(c)
	}
	if _, ok := LTEMonitorCommand(LTEPort{DefaultName: `lte1"]`}); ok {
		t.Fatal("an unsafe name made a command")
	}
}
