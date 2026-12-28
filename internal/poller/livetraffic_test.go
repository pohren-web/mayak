package poller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

func TestLiveRates(t *testing.T) {
	prev := map[string][2]uint64{"ether1": {1000, 2000}, "ether2": {5000, 5000}}
	cur := map[string][2]uint64{"ether1": {1000 + 250000, 2000 + 125000}, "ether2": {10, 10}, "wg1": {7, 7}}
	got := map[string]LiveRate{}
	for _, r := range LiveRates(prev, cur, 2*time.Second) {
		got[r.Name] = r
	}
	if r := got["ether1"]; r.RxBps == nil || *r.RxBps != 1e6 || *r.TxBps != 5e5 {
		t.Fatalf("ether1 %+v", r)
	}
	if got["ether2"].RxBps != nil { // counter went back: a reset, not a rate
		t.Fatal("a counter that went back gave a rate")
	}
	if got["wg1"].RxBps != nil || len(got) != 3 { // new interface: no rate yet, still listed
		t.Fatalf("%+v", got)
	}
	if r := LiveRates(nil, cur, 0); len(r) != 3 || r[0].RxBps != nil {
		t.Fatal("the first read has no rates")
	}
}

func TestCountersOverSSHAndREST(t *testing.T) {
	var asked []string
	c, err := countersSSH(func(cmd string) (string, error) {
		asked = append(asked, cmd)
		return ".id=*1;name=ether1;rx-byte=100;tx-byte=200;.id=*2;name=ether2;rx-byte=5;tx-byte=6", nil
	})
	if err != nil || c["ether1"] != [2]uint64{100, 200} || len(asked) != 1 || asked[0] != ":put [/interface print stats as-value]" {
		t.Fatalf("%v %v %q", c, err, asked)
	}
	if _, err := countersSSH(func(string) (string, error) { return "", errNotAsked }); err == nil {
		t.Fatal("a refused read must be an error")
	}

	var query string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/rest/interface" {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		query = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"name":"ether1","rx-byte":"300","tx-byte":"400"}]`))
	}))
	defer srv.Close()
	rc := routeros.NewREST(routeros.RESTConfig{BaseURL: srv.URL + "/rest", User: "ro", Password: "x"})
	defer rc.Close()
	c, err = countersREST(context.Background(), rc)
	if err != nil || c["ether1"] != [2]uint64{300, 400} || query != ".proplist=name,rx-byte,tx-byte" {
		t.Fatalf("%v %v %q", c, err, query)
	}
}

func TestMockCountersGrow(t *testing.T) {
	tg := fleet.Target{ID: 424242, Host: "192.0.2.10", Name: "m"}
	var m Mock
	a, err := m.ReadCounters(context.Background(), tg)
	if err != nil || len(a) == 0 {
		t.Fatalf("%v %v", a, err) // id 424242 at 192.0.2.10 is an online simulated router
	}
	time.Sleep(50 * time.Millisecond)
	b, _ := m.ReadCounters(context.Background(), tg)
	if b["ether1"][0] <= a["ether1"][0] {
		t.Fatalf("ether1 did not grow: %v -> %v", a["ether1"], b["ether1"])
	}
	for name, v := range b {
		if v[0] < a[name][0] || v[1] < a[name][1] {
			t.Fatalf("%s went back", name)
		}
	}
}
