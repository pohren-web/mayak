package fullcopy

// Service: a restore asked for from the page. A file is sent (or a copy of
// the folder chosen), looked over, made ready and shown; only then, with the
// password of the one who asks, the server starts again and puts it in place.

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// wait: a copy sent or made ready is forgotten when nothing is done with it.
const wait = 20 * time.Minute

var (
	ErrBusy    = errors.New("another restore is being prepared now")
	ErrNoFile  = errors.New("the file was not sent, or was forgotten since: send it again")
	ErrExpired = errors.New("this restore was not prepared here, or was forgotten since: check the copy again")
)

type Service struct {
	DataDir string
	Last    *Outcome  // of the restore this start of the server began with; nil: none
	Began   time.Time // this start: the page that waits for the next one sees it change

	mu     sync.Mutex // held for as long as a file comes in or is looked over
	staged *Staged
	token  string
	by     int64 // user id
	armed  bool
	timer  *time.Timer
}

func (s *Service) take() error {
	if !s.mu.TryLock() {
		return ErrBusy
	}
	if s.armed {
		s.mu.Unlock()
		return ErrArmed
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	return nil
}

func (s *Service) leave() {
	var t *time.Timer
	t = time.AfterFunc(wait, func() { // unguarded: deletes files, nothing else
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.timer == t && !s.armed {
			s.forget()
		}
	})
	s.timer = t
	s.mu.Unlock()
}

func (s *Service) forget() error {
	s.staged, s.token = nil, ""
	err := Discard(s.DataDir)
	if err != nil {
		slog.Warn("files of a restore that was given up are still there", "err", err)
	}
	return err
}

// Upload takes the copy sent by the page, size bytes long.
func (s *Service) Upload(r io.Reader, size int64) error {
	if err := s.take(); err != nil {
		return err
	}
	defer s.leave()
	s.forget()
	dir := filepath.Join(s.DataDir, stageDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	err := room(dir, size)
	if err == nil {
		err = receive(filepath.Join(dir, stagedFile), r, size)
	}
	if err != nil {
		s.forget()
	}
	return err
}

func receive(path string, r io.Reader, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, size+1))
	if err == nil && n != size {
		err = fmt.Errorf("%d of %d bytes came: send the file again", n, size)
	}
	return errors.Join(err, f.Close())
}

// Prepare looks the copy over and makes it ready; src.File "" is the file
// sent. The token starts it.
func (s *Service) Prepare(ctx context.Context, src Source, user int64) (*Staged, string, error) {
	if err := s.take(); err != nil {
		return nil, "", err
	}
	defer s.leave()
	s.staged, s.token = nil, ""
	sent := filepath.Join(s.DataDir, stageDir, stagedFile)
	if src.File == "" {
		if src.File = sent; !exists(sent) {
			return nil, "", ErrNoFile
		}
	} else if err := remove(sent); err != nil {
		return nil, "", err
	}
	st, err := Stage(ctx, s.DataDir, src)
	if err != nil {
		return nil, "", err // a file sent stays: another password may be tried
	}
	if err := remove(sent); err != nil {
		slog.Warn("the copy sent for a restore is still there", "err", err)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, "", err
	}
	s.staged, s.token, s.by = st, hex.EncodeToString(b), user
	return st, s.token, nil
}

// Known: whether the token is that of the restore prepared by this user.
func (s *Service) Known(token string, user int64) error {
	if !s.mu.TryLock() {
		return ErrBusy
	}
	defer s.mu.Unlock()
	return s.known(token, user)
}

func (s *Service) known(token string, user int64) error {
	switch {
	case s.armed:
		return ErrArmed
	case s.staged == nil || s.by != user || subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1:
		return ErrExpired
	}
	return nil
}

// Arm: the next start of the server puts the copy in place. The caller
// starts it again.
func (s *Service) Arm(token string, user int64) (*Staged, error) {
	if !s.mu.TryLock() {
		return nil, ErrBusy
	}
	defer s.mu.Unlock()
	if err := s.known(token, user); err != nil {
		return nil, err
	}
	if err := s.staged.Arm(); err != nil {
		return nil, err
	}
	s.armed = true
	s.timer.Stop()
	return s.staged, nil
}

// Cancel forgets what was sent and made ready.
func (s *Service) Cancel() error {
	if err := s.take(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	return s.forget()
}
