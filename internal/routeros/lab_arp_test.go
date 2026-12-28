//go:build lab

package routeros

// SPEC M12, M16.9 on the throw-away CHR: the ARP entry of one MAC, asked the
// way the poller asks for a neighbour that reported no address — over SSH
// and over REST, with the read-only account — and the router's log stays
// quiet (M16.5). The CHR's admin (empty password, loopback only) adds a
// static ARP entry first and removes it after.
//
//   CHR_GO_RUN=LabARP CHR_TESTS=none bash scripts/chr/native-chr.sh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLabARP(t *testing.T) {
	base := strings.TrimRight(os.Getenv("MAYAK_LAB_CHR_ADMIN"), "/")
	env := loadLabEnv(t)
	if base == "" {
		t.Skip("MAYAK_LAB_CHR_ADMIN not set: the throw-away CHR only")
	}
	if u, err := url.Parse(base); err != nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatalf("MAYAK_LAB_CHR_ADMIN %q: a CHR on a loopback address only", base)
	}
	restBase := os.Getenv("MAYAK_LAB_CHR_REST")
	if restBase == "" {
		restBase = "https://127.0.0.1:8443/rest"
	}
	admin := func(method, path string, body any) []byte {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, base+path, rd)
		req.SetBasicAuth("admin", "")
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("admin %s %s: %v", method, path, err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		if res.StatusCode >= 300 {
			t.Fatalf("admin %s %s: %d %s", method, path, res.StatusCode, out)
		}
		return out
	}
	var logBefore []map[string]string
	json.Unmarshal(admin("GET", "/log", nil), &logBefore)

	const mac, addr, absent = "02:00:5E:10:00:77", "10.0.2.77", "02:00:5E:10:00:78"
	var made map[string]string
	json.Unmarshal(admin("PUT", "/ip/arp", map[string]string{"address": addr, "mac-address": mac, "interface": "ether1", "comment": "mayak-lab-arp"}), &made)
	if made[".id"] == "" {
		t.Fatalf("no ARP entry made: %v", made)
	}
	t.Cleanup(func() { admin("DELETE", "/ip/arp/"+made[".id"], nil) })

	// over SSH with the read-only account: the command the poller sends
	c := New(Config{Addr: env.addr, User: env.user, Password: env.password})
	defer c.Close()
	ssh := func(m string) []Record {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := c.Run(ctx, ARPCommand(m))
		if err != nil {
			t.Fatalf("ssh %s: %v %q", ARPCommand(m), err, out)
		}
		t.Logf("ssh %s -> %q", ARPCommand(m), strings.TrimSpace(out))
		return ParseAsValue(out)
	}
	if got := ARPAddress(ssh(mac), mac); got != addr {
		t.Fatalf("ssh: %q, want %s", got, addr)
	}
	if recs := ssh(absent); len(recs) != 0 {
		t.Fatalf("ssh, a MAC with no entry: %v", recs)
	}

	// over REST with the same account: the path the poller asks
	r := NewREST(RESTConfig{BaseURL: restBase, User: env.user, Password: env.password})
	rest := func(m string) []Record {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var recs []Record
		if err := r.Get(ctx, ARPPath(m), &recs); err != nil {
			t.Fatalf("rest %s: %v", ARPPath(m), err)
		}
		t.Logf("rest %s -> %v", ARPPath(m), recs)
		return recs
	}
	if got := rest(mac); len(got) != 1 || ARPAddress(got, mac) != addr {
		t.Fatalf("rest: %v, want the one entry of %s", got, addr)
	}
	if recs := rest(absent); len(recs) != 0 {
		t.Fatalf("rest, a MAC with no entry: %v", recs)
	}

	// the full poller path: a neighbour without an address gets it
	list := []Neighbor{{Identity: "lab", MAC: strings.ToLower(mac)}}
	FillFromARP(list, map[string][]Record{mac: ssh(mac)})
	if list[0].Address != addr || !list[0].FromARP {
		t.Fatalf("filled %+v", list[0])
	}

	// the router's log: no error or warning since the start (M16.5)
	var logAfter []map[string]string
	json.Unmarshal(admin("GET", "/log", nil), &logAfter)
	for _, l := range logAfter[min(len(logBefore), len(logAfter)):] {
		line := fmt.Sprintf("%s %s", l["topics"], l["message"])
		t.Logf("router log: %s", line)
		if strings.Contains(l["topics"], "error") || strings.Contains(l["topics"], "warning") {
			t.Errorf("the router logged: %s", line)
		}
	}
}
