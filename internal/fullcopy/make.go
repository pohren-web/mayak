package fullcopy

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"mayak/internal/config"
	"mayak/internal/secret"
	"mayak/internal/store"
)

const tempPrefix = "full-copy-"

// ErrForeignKey: the key to be sealed is not the one of the database.
var ErrForeignKey = errors.New("the key opens none of the passwords in the database: the server is given another one. If that is by ENCRYPTION_KEY, set the variable here too")

// Temp: a folder of its own in the data folder, for what must not lie about
// (the database in clear on its way into a full copy). Whoever asks for it
// removes it.
func Temp(dataDir string) (string, error) { return os.MkdirTemp(dataDir, tempPrefix+"*") }

// ClearTemp removes the folders a stop in the middle left.
func ClearTemp(dataDir string) error {
	list, err := filepath.Glob(filepath.Join(dataDir, tempPrefix+"*"))
	for _, dir := range list {
		err = errors.Join(err, os.RemoveAll(dir))
	}
	return err
}

// About: the manifest of a copy made now by this program, on this computer.
func About(key []byte, start []map[string]string) Manifest {
	host, _ := os.Hostname()
	return Manifest{Made: time.Now().UTC(), Program: config.Version, Host: host, Schema: store.Schema(), Key: hex.EncodeToString(key), Start: start}
}

// Make makes the full copy dst of the database db, which stays in use. A key
// that is not the database's is refused: such a copy could not be restored.
// temp: a folder made by Temp.
func Make(dst, temp, db string, k Key, m Manifest) (int64, error) {
	var need int64
	for _, p := range []string{db, db + "-wal"} {
		if st, err := os.Stat(p); err == nil {
			need += st.Size()
		}
	}
	if err := room(temp, 2*need); err != nil {
		return 0, err
	}
	raw := filepath.Join(temp, "plain.db")
	defer os.Remove(raw)
	info, err := store.BackupTo(db, raw)
	if err != nil {
		return 0, err
	}
	if err := fits(raw, m.Key); err != nil {
		return 0, err
	}
	m.Schema = info.Schema
	return Create(dst, k, m, raw)
}

func fits(db, key string) error {
	raw, err := hex.DecodeString(key)
	if err != nil {
		return err
	}
	box, err := secret.New(raw)
	if err != nil {
		return err
	}
	st, err := store.InspectCopy(db, box)
	if err != nil {
		return fmt.Errorf("the copy failed its check: %w", err)
	}
	if st.Secrets > 0 && st.Opened == 0 {
		return ErrForeignKey
	}
	return nil
}
