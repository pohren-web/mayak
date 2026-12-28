package fleet

import (
	"context"
	"slices"
)

// MapNote: a caption or a frame people put on the network map (queue 208).
// Its place is kept in the measure of the cards, as that of the boxes.
type MapNote struct {
	Kind string  `json:"kind"` // text | frame
	Text string  `json:"text"`
	X    float64 `json:"x"`
	Y    float64 `json:"y"`
	W    float64 `json:"w,omitempty"`
	H    float64 `json:"h,omitempty"`
}

// MapNotes of a view, as SaveMapNotes kept them.
func (s *Store) MapNotes(ctx context.Context, view string) ([]MapNote, error) {
	return mapNotes(ctx, s.DB, view)
}

func mapNotes(ctx context.Context, q querier, view string) ([]MapNote, error) {
	rows, err := q.QueryContext(ctx, "SELECT kind, text, x, y, w, h FROM map_notes WHERE view = ? ORDER BY n", view)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MapNote{}
	for rows.Next() {
		var n MapNote
		if err := rows.Scan(&n.Kind, &n.Text, &n.X, &n.Y, &n.W, &n.H); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SaveMapNotes replaces what is written on a view. base: what it was when the
// edit began; ErrConflict when it is something else by now. nil: not asked.
func (s *Store) SaveMapNotes(ctx context.Context, view string, notes []MapNote, base *[]MapNote) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if base != nil {
		now, err := mapNotes(ctx, tx, view)
		if err != nil {
			return err
		}
		if !slices.Equal(now, *base) {
			return fail(ErrConflict, "somebody else changed the captions meanwhile")
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM map_notes WHERE view = ?", view); err != nil {
		return err
	}
	for i, n := range notes {
		if _, err := tx.ExecContext(ctx, "INSERT INTO map_notes (view, n, kind, text, x, y, w, h) VALUES (?,?,?,?,?,?,?,?)", view, i, n.Kind, n.Text, n.X, n.Y, n.W, n.H); err != nil {
			return err
		}
	}
	return tx.Commit()
}
