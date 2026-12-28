package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mayak/internal/fleet"
)

// Audit D16: a noisy router does not push the quiet one out of the digest,
// and the page says whose lines were cut.
func TestDigestKeepsQuietRouters(t *testing.T) {
	defer func(n int) { digestMaxLines = n }(digestMaxLines)
	digestMaxLines = 50
	s, h := testServer(t)
	add := func(name, host string) int64 {
		id, err := s.Store.CreateDevice(t.Context(), fleet.DeviceInput{Name: &name, Host: &host})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	quiet, noisy := add("quiet", "198.18.0.1"), add("noisy", "198.18.0.2")
	now := time.Now().UnixMilli()
	rows := []fleet.LogRow{{TS: now - 25*3600_000, DeviceID: &quiet, Message: "ether9 link down"}} // too old to count
	for range 3 {
		rows = append(rows, fleet.LogRow{TS: now - 3600_000, DeviceID: &quiet, Message: "ether5 link down"})
	}
	for i := range 400 {
		rows = append(rows, fleet.LogRow{TS: now - 1000 + int64(i), DeviceID: &noisy, Message: fmt.Sprintf("line %d", i)})
	}
	for range 4 {
		rows = append(rows, fleet.LogRow{TS: now, DeviceID: &noisy, Message: "ether1 link down"})
	}
	if err := s.Store.InsertLogs(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	_, in := postJSON(h, "/api/auth/login", map[string]string{"username": "root", "password": "Root-Pass-123"})
	r := httptest.NewRequest(http.MethodGet, "http://localhost/api/logs/digest", nil)
	r.Header.Set("Authorization", "Bearer "+in["accessToken"].(string))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out struct {
		Devices          []digestDevice
		Truncated        bool
		TruncatedDevices []string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
		t.Fatal(w.Code, w.Body, err)
	}
	got := map[string]int{}
	for _, d := range out.Devices {
		for _, p := range d.Problems {
			got[d.DeviceName+" "+p.Key] = p.Count
		}
	}
	if len(got) != 2 || got["quiet ether5"] != 3 || got["noisy ether1"] != 4 {
		t.Errorf("digest: %v", got)
	}
	if !out.Truncated || len(out.TruncatedDevices) != 1 || out.TruncatedDevices[0] != "noisy" {
		t.Errorf("cut: %v %v", out.Truncated, out.TruncatedDevices)
	}
}

// The digest reads a router's old log only as far as it must (load check
// 2026-12-24), and still tells a known address from a new one.
func TestDigestKnownAndNewSources(t *testing.T) {
	s, h := testServer(t)
	name, host := "gw", "198.18.0.1"
	id, err := s.Store.CreateDevice(t.Context(), fleet.DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	const day = 24 * 3600_000
	login := func(ago int64, from string) fleet.LogRow {
		return fleet.LogRow{TS: now - ago, DeviceID: &id, Message: "user anna logged in from " + from + " via winbox"}
	}
	rows := []fleet.LogRow{login(95*day, "192.0.2.4"), login(80*day, "192.0.2.1"), login(3*day, "192.0.2.2"), login(2*day, "192.0.2.9")}
	for i := range 700 { // more than are read of one router at first
		rows = append(rows, fleet.LogRow{TS: now - 2*day + int64(i), DeviceID: &id, Message: "user % logged in from nowhere"})
	}
	for _, from := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} { // long ago, lately, never, too long ago
		rows = append(rows, login(3600_000, from))
	}
	if err := s.Store.InsertLogs(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	_, in := postJSON(h, "/api/auth/login", map[string]string{"username": "root", "password": "Root-Pass-123"})
	r := httptest.NewRequest(http.MethodGet, "http://localhost/api/logs/digest", nil)
	r.Header.Set("Authorization", "Bearer "+in["accessToken"].(string))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out struct{ Devices []digestDevice }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || len(out.Devices) != 1 {
		t.Fatal(w.Code, w.Body, err)
	}
	var fresh []string
	for _, c := range out.Devices[0].Changes {
		if c.Kind == "new-source" {
			fresh = append(fresh, c.Key)
		}
	}
	if fmt.Sprint(fresh) != "[192.0.2.3 192.0.2.4]" {
		t.Errorf("new addresses: %v", fresh)
	}

	// many routers: the log is read through once; each keeps its own addresses,
	// and one whose only news was not news is gone from the digest
	rows = rows[:0]
	var ids []int64
	for i := range 60 {
		name, host := fmt.Sprintf("r%d", i), fmt.Sprintf("198.18.1.%d", i+1)
		id, err := s.Store.CreateDevice(t.Context(), fleet.DeviceInput{Name: &name, Host: &host})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		if i > 0 {
			rows = append(rows, fleet.LogRow{TS: now - 80*day, DeviceID: &id, Message: "user anna logged in from 192.0.2.77 via winbox"})
		}
		for range 501 {
			rows = append(rows, fleet.LogRow{TS: now - 2*day, DeviceID: &id, Message: "ether1 link up"})
		}
		rows = append(rows, fleet.LogRow{TS: now - 3600_000, DeviceID: &id, Message: "user anna logged in from 192.0.2.77 via winbox"})
	}
	if err := s.Store.InsertLogs(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out.Devices = nil
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Devices) != 2 {
		t.Fatal(w.Code, len(out.Devices), err)
	}
	for _, d := range out.Devices {
		if d.DeviceID != id && (d.DeviceID != ids[0] || len(d.Changes) != 1 || d.Changes[0].Key != "192.0.2.77") {
			t.Errorf("%s: %+v", d.DeviceName, d.Changes)
		}
	}
}
