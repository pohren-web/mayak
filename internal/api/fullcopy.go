package api

// The whole of Mayak in one file, and a copy put back (queue 93). Whoever has
// such a file and its password has every router's password; whoever puts a
// copy back decides who may sign in here. So: superadmins, signed in
// themselves (no API key), and the own password asked again.

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/config"
	"mayak/internal/dbcopy"
	"mayak/internal/fullcopy"
)

func (s *Server) wholeAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !sessionOnly(w, u) {
		return false
	}
	if u.Role != "superadmin" {
		writeError(w, http.StatusForbidden, "only a superadmin makes full copies and puts copies back")
		return false
	}
	if s.Copies == nil || s.Restore == nil || s.Restart == nil {
		writeError(w, http.StatusNotImplemented, "no copies of the database")
		return false
	}
	return true
}

// itself: who asks is the user of this session - the password and the second
// factor of the account, a code or a passkey; false: answered.
func (s *Server) itself(w http.ResponseWriter, r *http.Request, u *auth.User, password, code string, pk *passkeyAnswer) bool {
	if !s.confirmPassword(w, r, u, password) {
		return false
	}
	second, err := s.Auth.HasTOTP(r.Context(), u.ID)
	if err != nil {
		s.internal(w, err)
		return false
	}
	byKey, err := s.Auth.HasPasskey(r.Context(), u.ID)
	if err != nil {
		s.internal(w, err)
		return false
	}
	switch { // a passkey never stands in for the code: one is added with the password alone
	case second:
		if err := s.Auth.CheckSecondFactor(r.Context(), u.ID, code); err != nil {
			s.notConfirmed(w, r, u, err, "wrong or used code")
			return false
		}
	case byKey:
		if !s.confirmPasskey(w, r, u, pk) {
			return false
		}
	}
	s.confirmed(r, u)
	return true
}

func copyPasswordOK(w http.ResponseWriter, p string) bool {
	if n := utf8.RuneCountInString(p); n < 12 || n > 256 {
		writeError(w, http.StatusBadRequest, "password of the copy: 12 to 256 characters (it is all that protects the router passwords in the file)")
		return false
	}
	return true
}

// About: what a full copy says of this installation (dbcopy.Service.About).
func (s *Server) About() fullcopy.Manifest {
	return fullcopy.About(s.Cfg.EncryptionKey, s.fixed())
}

type wholeRequest struct {
	CopyPassword string `json:"copyPassword"`
	Password     string `json:"password"`
	Code         string `json:"code"`

	Passkey *passkeyAnswer `json:"passkey"`
}

// fullCopy answers with the file.
func (s *Server) fullCopy(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var body wholeRequest
	if !s.wholeAllowed(w, u) || !readJSON(w, r, &body) || !copyPasswordOK(w, body.CopyPassword) || !s.itself(w, r, u, body.Password, body.Code, body.Passkey) {
		return
	}
	dir, err := fullcopy.Temp(s.Cfg.DataDir)
	if err != nil {
		s.internal(w, err)
		return
	}
	defer os.RemoveAll(dir)
	path, err := s.Copies.Full(dir, body.CopyPassword)
	if errors.Is(err, dbcopy.ErrBusy) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.Store.Log(r.Context(), u, "full-copy", "", "failed: "+err.Error())
		writeError(w, http.StatusInternalServerError, "the copy failed: "+err.Error())
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.internal(w, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		s.internal(w, err)
		return
	}
	name := "mayak-full-" + time.Now().Format("2006-01-02-1504") + fullcopy.Ext
	s.Store.Log(r.Context(), u, "full-copy", name, "given out: the whole database with its key, sealed with a password")
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	io.Copy(w, f)
}

// nightlyFull: from now on a full copy with every nightly one.
func (s *Server) nightlyFull(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var body wholeRequest
	if !s.wholeAllowed(w, u) || !readJSON(w, r, &body) || !copyPasswordOK(w, body.CopyPassword) || !s.itself(w, r, u, body.Password, body.Code, body.Passkey) {
		return
	}
	if err := s.Copies.SetFull(r.Context(), body.CopyPassword); err != nil {
		s.internal(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "full-copy-nightly", "", "a full copy every night, with a new password")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) nightlyFullOff(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.wholeAllowed(w, u) {
		return
	}
	if err := s.Copies.SetFull(r.Context(), ""); err != nil {
		s.internal(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "full-copy-nightly", "", "no full copies any more")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// restoreStatus: how the restore went that this start of the server began with.
func (s *Server) restoreStatus(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.wholeAllowed(w, u) {
		return
	}
	var last any
	if o := s.Restore.Last; o != nil {
		what := map[string]any{"name": o.Name, "by": o.By, "error": ""}
		if o.Err != nil {
			what["error"] = o.Err.Error()
		}
		last = what
	}
	writeJSON(w, http.StatusOK, map[string]any{"started": s.Restore.Began.UnixMilli(), "last": last})
}

// restoreUpload takes a copy: the body is the file as it is.
func (s *Server) restoreUpload(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.wholeAllowed(w, u) {
		return
	}
	if r.ContentLength <= 0 {
		writeError(w, http.StatusLengthRequired, "the request must carry the file, with its length")
		return
	}
	body := &rolling{r.Body, http.NewResponseController(w)}
	if err := s.Restore.Upload(body, r.ContentLength); err != nil {
		io.Copy(io.Discard, io.LimitReader(body, r.ContentLength)) // a browser that still sends would not see the answer
		s.restoreFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bytes": r.ContentLength})
}

// rolling: a file may take longer than timedBody gives a request, as long as
// it goes on coming.
type rolling struct {
	r  io.Reader
	rc *http.ResponseController
}

func (b *rolling) Read(p []byte) (int, error) {
	b.rc.SetReadDeadline(time.Now().Add(bodyTime))
	return b.r.Read(p)
}

func (s *Server) restoreFailed(w http.ResponseWriter, err error) {
	status := http.StatusUnprocessableEntity
	if errors.Is(err, fullcopy.ErrBusy) || errors.Is(err, fullcopy.ErrArmed) || errors.Is(err, fullcopy.ErrExpired) {
		status = http.StatusConflict
	}
	writeError(w, status, err.Error())
}

type difference struct {
	Label string `json:"label"`
	There string `json:"there"`
	Here  string `json:"here"`
}

// restoreCheck looks a copy over - the one sent, or one of the folder - and
// makes it ready; nothing of the installation changes.
func (s *Server) restoreCheck(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var body struct {
		File         string `json:"file"` // a copy in the folder; "" = the file sent
		Name         string `json:"name"` // of the file sent
		CopyPassword string `json:"copyPassword"`
	}
	if !s.wholeAllowed(w, u) || !readJSON(w, r, &body) {
		return
	}
	src := fullcopy.Source{Name: body.File, Password: body.CopyPassword, By: u.Username}
	if body.File != "" {
		if src.File = s.Copies.Path(body.File); src.File == "" {
			writeError(w, http.StatusNotFound, "there is no such copy in the folder")
			return
		}
	} else if src.Name = body.Name; src.Name == "" || utf8.RuneCountInString(src.Name) > 200 {
		writeError(w, http.StatusBadRequest, "name: the name of the file, up to 200 characters")
		return
	}
	c, token, err := s.Restore.Prepare(r.Context(), src, u.ID)
	if err != nil {
		if errors.Is(err, fullcopy.ErrPassword) { // seen when somebody guesses
			s.Store.Log(r.Context(), u, "db-restore-check", src.Name, err.Error())
		}
		s.restoreFailed(w, err)
		return
	}
	made := c.State.Modified
	if c.Full {
		made = c.About.Made
	}
	differs := []difference{}
	there := map[string]string{}
	for _, f := range c.About.Start {
		there[f["env"]] = f["value"]
	}
	for _, f := range s.fixed() {
		if v, ok := there[f["env"]]; ok && f["env"] != "" && f["env"] != "DATA_DIR" && v != f["value"] {
			differs = append(differs, difference{f["label"], v, f["value"]})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": token, "name": src.Name, "full": c.Full, "made": made.UnixMilli(), "host": c.About.Host, "program": c.About.Program,
		"version": config.Version, "devices": c.State.Devices, "users": c.State.Users, "secrets": c.State.Secrets, "opened": c.State.Opened,
		"older": c.State.Schema < c.State.Program, "newKey": c.NewKey, "admins": c.After.Admins, "waiting": c.After.Waiting,
		"blocking": c.After.Blocking && s.Exec != nil, "differs": differs, "aside": c.Aside(),
	})
}

// restoreStart: the server starts again with the copy that was made ready.
func (s *Server) restoreStart(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
		Code     string `json:"code"`

		Passkey *passkeyAnswer `json:"passkey"`
	}
	if !s.wholeAllowed(w, u) || !readJSON(w, r, &body) {
		return
	}
	if err := s.Restore.Known(body.Token, u.ID); err != nil {
		s.restoreFailed(w, err)
		return
	}
	if s.Runner != nil { // a router in the middle of an upgrade is not left alone
		runs, err := s.Store.ActiveRuns(r.Context())
		if err != nil {
			s.internal(w, err)
			return
		}
		if len(runs) > 0 {
			writeError(w, http.StatusConflict, "commands or upgrades are running on routers: wait until they end, or stop them")
			return
		}
	}
	if !s.itself(w, r, u, body.Password, body.Code, body.Passkey) {
		return
	}
	c, err := s.Restore.Arm(body.Token, u.ID)
	if err != nil {
		s.restoreFailed(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "db-restore", c.Name, "the server starts again and puts this copy in place of the database")
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
	s.Restart() // this answer still goes out: the server waits for its requests
}

func (s *Server) restoreCancel(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.wholeAllowed(w, u) {
		return
	}
	if err := s.Restore.Cancel(); err != nil {
		s.restoreFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
