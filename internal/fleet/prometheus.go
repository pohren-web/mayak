package fleet

import (
	"context"

	"mayak/internal/auth"
)

// PromInterface is one interface as /metrics gives it (SPEC M11).
type PromInterface struct {
	DeviceID          int64
	Name              string
	Running, Disabled bool
	RxBps, TxBps      *float64
	PoeWatts          *float64
}

// VisibleInterfaces: the interfaces of every device u may see, as the last
// poll left them — read from the database, never from a router (SPEC M11).
func (s *Store) VisibleInterfaces(ctx context.Context, u *auth.User) ([]PromInterface, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT i.device_id, i.name, i.running, i.disabled, i.rx_bps, i.tx_bps, i.poe_watts
		FROM interfaces i JOIN devices d ON d.id = i.device_id WHERE `+where+` ORDER BY i.device_id, i.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PromInterface{}
	for rows.Next() {
		var i PromInterface
		if err := rows.Scan(&i.DeviceID, &i.Name, &i.Running, &i.Disabled, &i.RxBps, &i.TxBps, &i.PoeWatts); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}
