package api

// Ready for the day a router burns down (SPEC M7.14, queue 158): of every
// router, what its newest complete backup does not hold, and whether an admin
// has written that down somewhere. Asks no router.

import (
	"net/http"
	"slices"

	"mayak/internal/auth"
	"mayak/internal/backup"
	"mayak/internal/fleet"
)

type readyRow struct {
	searchDevice
	BackupID int64              `json:"backupId"` // 0: no complete backup, nothing to put it back from
	TakenAt  int64              `json:"takenAt"`
	Missing  []backup.Missing   `json:"missing"`
	State    string             `json:"state"` // no-backup | nothing | open | changed | noted
	New      []backup.Missing   `json:"new"`   // came after it was noted
	Note     *fleet.RestoreNote `json:"note"`
}

// noteItem: the entry by its place, not by its line: lines move.
func noteItem(m backup.Missing) string { return m.Section + "|" + m.Name + "|" + m.What }

func readyState(missing []backup.Missing, note *fleet.RestoreNote) (state string, added []backup.Missing) {
	added = []backup.Missing{}
	if len(missing) == 0 {
		return "nothing", added
	}
	if note == nil {
		return "open", added
	}
	for _, m := range missing {
		if !slices.Contains(note.Items, noteItem(m)) {
			added = append(added, m)
		}
	}
	if len(added) > 0 {
		return "changed", added
	}
	return "noted", added
}

func (s *Server) restoreReady(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) || !s.backupsOn(w) {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	devices, err := s.Store.BackupRows(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	notes, err := s.Store.RestoreNotes(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	rows := map[int64]readyRow{}
	err = s.Store.EachLatest(r.Context(), u, func(b fleet.LatestBackup) {
		row := readyRow{searchDevice: searchDevice{b.ID, b.Name, b.Site}, BackupID: b.BackupID, TakenAt: b.CreatedAt, Missing: backup.MissingOf(b.Text)}
		if n, ok := notes[b.ID]; ok {
			row.Note = &n
		}
		row.State, row.New = readyState(row.Missing, row.Note)
		rows[b.ID] = row
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []readyRow{}
	for _, d := range devices {
		if row, ok := rows[d.DeviceID]; ok {
			out = append(out, row)
		} else if d.Method != "snmp" { // that one has no configuration to put back
			out = append(out, readyRow{searchDevice: searchDevice{d.DeviceID, d.Name, d.Site}, State: "no-backup", Missing: []backup.Missing{}, New: []backup.Missing{}})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// noteRestore: a signed-in admin says that what this backup lacks is written
// down, or takes it back. The items come from the backup the page showed, so
// that what appeared meanwhile is not ticked off unseen.
func (s *Server) noteRestore(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) || !mayReadBackups(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok || !s.backupsOn(w) {
		return
	}
	var in struct {
		Noted *bool `json:"noted"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Noted == nil {
		writeError(w, http.StatusBadRequest, "noted is required")
		return
	}
	_, text, d, ok := s.backupVisible(w, r, u, id)
	if !ok {
		return
	}
	var items []string
	action := "restore-note-removed"
	if *in.Noted {
		action, items = "restore-noted", []string{}
		for _, m := range backup.MissingOf(text) {
			items = append(items, noteItem(m))
		}
	}
	if err := s.Store.SetRestoreNote(r.Context(), d.ID, items, u.Username); err != nil {
		s.internal(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), action, d.Name, "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
