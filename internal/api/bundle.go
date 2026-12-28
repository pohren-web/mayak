package api

// Device bundles (SPEC M2.7): devices carried to another Mayak with their
// credentials, sealed with a passphrase (PBKDF2 + AES-256-GCM,
// internal/secret). For a move to a new server, or a second instance beside
// the first. Superadmins only, signed in (never an API key): a bundle holds
// every password of the devices in it. Import is all or nothing; a device
// already here (same host, method and port) is left out and said so, and
// devices come in disabled unless asked otherwise.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/secret"
)

const (
	bundleFormat = "mayak-devices"
	bundleLabel  = "mayak-devices/1" // bound to the ciphertext
)

// deviceBundle: the file. Only what the passphrase does not protect is in
// clear: the format, when it was made and how many devices it holds.
type deviceBundle struct {
	Format  string         `json:"format"`
	Version int            `json:"version"`
	Made    string         `json:"made"` // UTC
	Count   int            `json:"count"`
	Sealed  *secret.Sealed `json:"sealed"`
}

type bundleContent struct {
	Devices []fleet.BundleDevice `json:"devices"`
}

func passphraseOK(p string) error {
	if n := utf8.RuneCountInString(p); n < 12 || n > 256 {
		return invalid("passphrase: 12 to 256 characters (it is all that protects the passwords in the file)")
	}
	return nil
}

func (s *Server) bundleAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !sessionOnly(w, u) {
		return false
	}
	if u.Role != "superadmin" {
		writeError(w, http.StatusForbidden, "only a superadmin exports or imports devices with their credentials")
		return false
	}
	return true
}

func (s *Server) exportDevices(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.bundleAllowed(w, u) {
		return
	}
	var body struct {
		IDs        []int64 `json:"ids"`
		Passphrase string  `json:"passphrase"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if err := passphraseOK(body.Passphrase); err != nil {
		s.fail(w, err)
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > maxBulk {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("ids: 1 to %d devices", maxBulk))
		return
	}
	seen := map[int64]bool{}
	for _, id := range body.IDs {
		if seen[id] {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("ids: %d given twice", id))
			return
		}
		seen[id] = true
	}
	devices, err := s.Store.BundleOf(r.Context(), u, body.IDs)
	if err != nil {
		s.fail(w, err)
		return
	}
	plain, err := json.Marshal(bundleContent{Devices: devices})
	if err != nil {
		s.internal(w, err)
		return
	}
	sealed, err := secret.SealWithPassphrase(body.Passphrase, bundleLabel, plain)
	clear(plain)
	if err != nil {
		s.internal(w, err)
		return
	}
	now := time.Now().UTC()
	names := make([]string, len(devices))
	for i, d := range devices {
		names[i] = d.Name
	}
	s.Store.Log(r.Context(), u, "devices-export", fmt.Sprintf("%d device(s)", len(devices)), strings.Join(names, ", "))
	w.Header().Set("Content-Disposition", `attachment; filename="mayak-devices-`+now.Format("2006-01-02")+`.json"`)
	writeJSON(w, http.StatusOK, deviceBundle{Format: bundleFormat, Version: 1, Made: now.Format(time.DateTime), Count: len(devices), Sealed: sealed})
}

type importSkip struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

func (s *Server) importDevices(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.bundleAllowed(w, u) {
		return
	}
	var body struct {
		Bundle     deviceBundle `json:"bundle"`
		Passphrase string       `json:"passphrase"`
		Enabled    bool         `json:"enabled"` // poll at once; false: added disabled
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Bundle.Format != bundleFormat || body.Bundle.Version != 1 || body.Bundle.Sealed == nil {
		writeError(w, http.StatusBadRequest, "bundle: not a Mayak device file (format mayak-devices, version 1)")
		return
	}
	plain, err := secret.OpenWithPassphrase(body.Passphrase, bundleLabel, body.Bundle.Sealed)
	if errors.Is(err, secret.ErrPassphrase) {
		writeError(w, http.StatusBadRequest, "wrong passphrase, or the file was changed")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	var content bundleContent
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	err = dec.Decode(&content)
	clear(plain)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bundle: its content does not read as devices")
		return
	}
	if len(content.Devices) == 0 || len(content.Devices) > maxBulk {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("bundle: 1 to %d devices", maxBulk))
		return
	}
	var ins []fleet.DeviceInput
	var pins []fleet.Pins
	var names []string
	skipped := []importSkip{}
	notes := []string{}
	sites := []*int64{}
	inBundle := map[string]string{}
	for _, b := range content.Devices {
		port := map[string]int{"ssh": b.SSHPort, "rest": b.APIPort, "snmp": b.SNMPPort}[b.Method]
		key := strings.ToLower(strings.TrimSpace(b.Host)) + "/" + b.Method + "/" + fmt.Sprint(port)
		if first, dup := inBundle[key]; dup {
			skipped = append(skipped, importSkip{b.Name, "the same device as " + first + " in the file"})
			continue
		}
		inBundle[key] = b.Name
		if here, err := s.Store.SameDevice(r.Context(), u, b.Host, b.Method, port); err != nil {
			s.internal(w, err)
			return
		} else if here != "" {
			skipped = append(skipped, importSkip{b.Name, here})
			continue
		}
		in := fleet.DeviceInput{Name: ptr(b.Name), Host: ptr(b.Host), Method: ptr(b.Method), SSHPort: ptr(b.SSHPort), APIPort: ptr(b.APIPort),
			SNMPPort: ptr(b.SNMPPort), Username: ptr(b.Username), Password: ptr(b.Password), WriteUsername: ptr(b.WriteUsername),
			WritePassword: ptr(b.WritePassword), SNMPCommunity: ptr(b.SNMPCommunity), Enabled: ptr(body.Enabled && b.Enabled),
			Notes: ptr(b.Notes), Role: ptr(b.Role), Host2: ptr(b.Host2)}
		if b.Tags != nil {
			in.Tags = &b.Tags
		}
		if b.Thresholds != nil {
			in.Thresholds = &b.Thresholds
		}
		if b.PollIntervalMs != nil {
			in.PollIntervalMs = fleet.Opt[int64]{Set: true, V: *b.PollIntervalMs}
		}
		in.SiteID = fleet.Opt[int64]{Set: true, Null: true}
		if b.Site != "" {
			id, err := s.Store.SiteIDByName(r.Context(), b.Site)
			if err != nil {
				s.internal(w, err)
				return
			}
			if id != nil {
				in.SiteID = fleet.Opt[int64]{Set: true, V: *id}
			} else {
				notes = append(notes, fmt.Sprintf("%s: no site %q here, added without a site", b.Name, b.Site))
			}
		}
		if b.SSHKey != "" {
			notes = append(notes, fmt.Sprintf("%s: signed in with the SSH key %q, which is not in the file: choose a key or a password for it", b.Name, b.SSHKey))
		}
		if err := s.validateDevice(r.Context(), u, &in); err != nil {
			s.fail(w, prefixed(b.Name, err))
			return
		}
		ins = append(ins, in)
		pins = append(pins, fleet.Pins{SSHHostKey: b.SSHHostKey, TLSFingerprint: b.TLSFingerprint, Serial: b.Serial, SoftwareID: b.SoftwareID})
		names = append(names, b.Name)
		sites = append(sites, in.SiteRef())
	}
	added := []map[string]any{}
	if len(ins) > 0 {
		ids, err := s.Store.ImportDevices(r.Context(), ins, pins)
		if err != nil {
			s.fail(w, err)
			return
		}
		for i, id := range ids {
			added = append(added, map[string]any{"id": id, "name": names[i]})
		}
		s.devicesChanged()
	}
	detail := strings.Join(names, ", ")
	if len(skipped) > 0 {
		var left []string
		for _, k := range skipped {
			left = append(left, k.Name)
		}
		detail += fmt.Sprintf("; %d left out: %s", len(skipped), strings.Join(left, ", "))
	}
	if !body.Enabled {
		detail += "; added disabled"
	}
	s.Store.LogAt(r.Context(), u, fleet.At(sites...), "devices-import", fmt.Sprintf("%d device(s)", len(added)), detail)
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "skipped": skipped, "notes": notes})
}

func ptr[T any](v T) *T { return &v }
