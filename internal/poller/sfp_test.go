package poller

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mayak/internal/routeros"
)

// a router with a cage holding a module, an empty cage and copper ports
func TestSFPOverSSHAsksOnlyCages(t *testing.T) {
	var asked []string
	run := func(cmd string) (string, error) {
		asked = append(asked, cmd)
		switch {
		case cmd == ":put [/interface ethernet print as-value]":
			return ".id=*1;default-name=ether1;name=ether1;.id=*2;default-name=sfp-sfpplus1;name=to-core;.id=*3;default-name=sfp-sfpplus2;name=sfp-sfpplus2", nil
		case strings.Contains(cmd, `"sfp-sfpplus1"`):
			return "name: to-core\nsfp-module-present: yes\nsfp-vendor-name: MikroTik\nsfp-rx-power: -3.1dBm\nsfp-tx-power: -2dBm\n", nil
		case strings.Contains(cmd, `"sfp-sfpplus2"`):
			return "name: sfp-sfpplus2\nsfp-module-present: no\n", nil
		}
		return "", errors.New("unexpected " + cmd)
	}
	got := sfpSSH(run)
	if len(got) != 1 || got[0].Port != "sfp-sfpplus1" || got[0].Name != "to-core" || *got[0].RxPower != -3.1 || got[0].Vendor != "MikroTik" {
		t.Fatalf("%+v", got)
	}
	if len(asked) != 3 {
		t.Fatalf("asked %q", asked)
	}
	for _, c := range asked {
		if strings.Contains(c, "ether1") {
			t.Fatalf("a copper port was monitored: %q", c)
		}
	}
}

func TestSFPOverSSHWithoutCagesMonitorsNothing(t *testing.T) {
	n := 0
	got := sfpSSH(func(cmd string) (string, error) {
		n++
		return ".id=*1;default-name=ether1;name=ether1", nil
	})
	if got == nil || len(got) != 0 || n != 1 {
		t.Fatalf("got %v after %d commands", got, n)
	}
	if sfpSSH(func(string) (string, error) { return "", errNotAsked }) != nil {
		t.Fatal("not read must stay nil: the last reading is kept")
	}
}

func TestSFPOverREST(t *testing.T) {
	var monitorBody string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/interface/ethernet":
			w.Write([]byte(`[{".id":"*1","default-name":"ether1","name":"ether1"},{".id":"*2","default-name":"sfp1","name":"uplink"},{".id":"*3","default-name":"combo1","name":"combo1"}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/rest/interface/ethernet/monitor":
			b, _ := io.ReadAll(r.Body)
			monitorBody = string(b)
			w.Write([]byte(`[{"name":"uplink","sfp-module-present":"true","sfp-rx-power":"-7.25","sfp-temperature":"41"},{"name":"combo1","sfp-module-present":"false"}]`))
		default:
			http.Error(w, "no", http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	c := routeros.NewREST(routeros.RESTConfig{BaseURL: srv.URL + "/rest", User: "ro", Password: "x"})
	defer c.Close()
	got := sfpREST(context.Background(), c)
	if monitorBody != `{"numbers":"*2,*3","once":""}` {
		t.Fatalf("monitor body %s", monitorBody)
	}
	if len(got) != 1 || got[0].Port != "sfp1" || got[0].Name != "uplink" || *got[0].RxPower != -7.25 || *got[0].Temp != 41 {
		t.Fatalf("%+v", got)
	}
}
