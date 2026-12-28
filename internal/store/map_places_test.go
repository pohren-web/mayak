package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// Queue 101: the boxes of the map became larger; places saved for the small
// ones are moved apart as much (migration 0086), so that no box lies on another.
func TestMapPlacesGrowWithTheBoxes(t *testing.T) {
	all, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrate(db, path, all[:85]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO topology_layout (view, node, x, y) VALUES ('site:1', 'd:1', 100, 10), ('site:1', 'd:2', 270, 62)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var dx, dy float64
	if err := db.QueryRow(`SELECT b.x - a.x, b.y - a.y FROM topology_layout a, topology_layout b WHERE a.node = 'd:1' AND b.node = 'd:2'`).Scan(&dx, &dy); err != nil {
		t.Fatal(err)
	}
	if dx < 204 || dy < 88 {
		t.Errorf("two boxes that stood side by side, one under the other: now %g and %g apart, a card is 204 x 88", dx, dy)
	}
}
