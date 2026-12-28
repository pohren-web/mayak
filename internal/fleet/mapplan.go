package fleet

// The plan (queue 110): a picture of one's own under the map of a view, a
// floor or a yard, with the devices where they stand. The places are kept as
// those of the drawn map, under "<view>:plan".

import (
	"context"
	"database/sql"
	"errors"
)

type MapPlan struct {
	Width  int   `json:"width"`
	Height int   `json:"height"`
	At     int64 `json:"at"` // epoch ms: another one, another picture
}

// PlanView: the layout key of the plan of a view.
func PlanView(siteID *int64, none bool) string { return TopologyView(siteID, none, false) + ":plan" }

// MapPlanOf: the plan of a view, nil when there is none.
func (s *Store) MapPlanOf(ctx context.Context, view string) (*MapPlan, error) {
	var p MapPlan
	err := s.DB.QueryRowContext(ctx, "SELECT width, height, updated_at FROM map_plans WHERE view = ?", view).Scan(&p.Width, &p.Height, &p.At)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// PlaceOnPlan gives a map the places of its devices on the plan.
func (s *Store) PlaceOnPlan(ctx context.Context, t *Topology) error {
	var err error
	t.Layout, err = s.layout(ctx, t.View+":plan", t.has)
	return err
}

func (s *Store) MapPlanImage(ctx context.Context, view string) (mime string, image []byte, err error) {
	err = s.DB.QueryRowContext(ctx, "SELECT mime, image FROM map_plans WHERE view = ?", view).Scan(&mime, &image)
	if errors.Is(err, sql.ErrNoRows) {
		err = fail(ErrNotFound, "no plan")
	}
	return mime, image, err
}

// SaveMapPlan keeps the picture; the places stay, for a better picture of the
// same floor.
func (s *Store) SaveMapPlan(ctx context.Context, view, mime string, image []byte, p MapPlan) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO map_plans (view, mime, width, height, image, updated_at) VALUES (?,?,?,?,?,?)
		ON CONFLICT (view) DO UPDATE SET mime=excluded.mime, width=excluded.width, height=excluded.height, image=excluded.image, updated_at=excluded.updated_at`,
		view, mime, p.Width, p.Height, image, p.At)
	return err
}

// DeleteMapPlan forgets the picture and the places on it.
func (s *Store) DeleteMapPlan(ctx context.Context, view string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "DELETE FROM map_plans WHERE view = ?", view)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fail(ErrNotFound, "no plan")
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM topology_layout WHERE view = ?", view+":plan"); err != nil {
		return err
	}
	return tx.Commit()
}
