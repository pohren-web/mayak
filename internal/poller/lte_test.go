package poller

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

func TestLTEOverSSH(t *testing.T) {
	var asked []string
	run := func(cmd string) (string, error) {
		asked = append(asked, cmd)
		switch {
		case cmd == ":put [/interface lte print as-value]":
			return ".id=*1;default-name=lte1;name=provider-4g", nil
		case cmd == `/interface lte monitor [find default-name="lte1"] once`:
			return "registration-status: registered\ncurrent-operator: 25503\nrsrp: -101dBm\nsinr: 7dB\nimsi: 255031234567890\n", nil
		}
		return "", errors.New("unexpected " + cmd)
	}
	got := lteSSH(run)
	if len(got) != 1 || got[0].Port != "lte1" || got[0].Name != "provider-4g" || *got[0].RSRP != -101 || *got[0].SINR != 7 || got[0].Operator != "25503" {
		t.Fatalf("%+v", got)
	}
	if len(asked) != 2 {
		t.Fatalf("asked %q", asked)
	}
	if lteSSH(func(string) (string, error) { return "", errNotAsked }) != nil {
		t.Fatal("not read must stay nil: the last reading is kept")
	}
	if !hasLTE([]fleet.IfaceSnap{{Name: "lte1", Type: "lte"}}) || hasLTE([]fleet.IfaceSnap{{Name: "ether1", Type: "ether"}}) {
		t.Fatal("hasLTE")
	}
}

func TestLTEOverREST(t *testing.T) {
	var body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/interface/lte":
			w.Write([]byte(`[{".id":"*5","default-name":"lte1","name":"lte1"}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/rest/interface/lte/monitor":
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			w.Write([]byte(`[{"name":"lte1","registration-status":"registered","rsrp":"-99","rsrq":"-10","sinr":"11","rssi":"-70","iccid":"8938003992123456789"}]`))
		default:
			http.Error(w, "no", http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	c := routeros.NewREST(routeros.RESTConfig{BaseURL: srv.URL + "/rest", User: "ro", Password: "x"})
	defer c.Close()
	got := lteREST(context.Background(), c)
	if body != `{"numbers":"*5","once":""}` {
		t.Fatalf("monitor body %s", body)
	}
	if len(got) != 1 || *got[0].RSRP != -99 || *got[0].RSSI != -70 {
		t.Fatalf("%+v", got)
	}
	if strings.Contains(strings.ToLower(strings.Join([]string{got[0].Operator, got[0].CellID, got[0].Band}, " ")), "8938") {
		t.Fatal("an identifier kept")
	}
}

func TestMockLTEOnlyWhenTagged(t *testing.T) {
	var m Mock
	plain := m.Probe(context.Background(), fleet.Target{ID: 424242, Host: "192.0.2.10", Name: "m"})
	if plain.LTE == nil || len(plain.LTE) != 0 || hasLTE(plain.Interfaces) {
		t.Fatalf("untagged: %+v", plain.LTE)
	}
	snap := m.Probe(context.Background(), fleet.Target{ID: 424242, Host: "192.0.2.10", Name: "m", Tags: []string{"sim-lte-weak"}})
	if len(snap.LTE) != 1 || *snap.LTE[0].RSRP > -110 || !hasLTE(snap.Interfaces) {
		t.Fatalf("%+v", snap.LTE)
	}
}
