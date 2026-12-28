package fleet

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
)

// OpenService: an enabled IP service of a device with no "available from".
type OpenService struct {
	DeviceID int64
	Name     string
	Port     int
}

// OpenServices lists them for the devices given (SPEC M16.8), as last read
// from the routers.
func (s *Store) OpenServices(ctx context.Context, ids []int64) ([]OpenService, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	in, args := idList(ids)
	rows, err := s.DB.QueryContext(ctx, `SELECT device_id, name, COALESCE(port, 0), COALESCE(allowed, '') FROM device_services
		WHERE disabled = 0 AND device_id IN (`+in+`) ORDER BY device_id, name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpenService
	for rows.Next() {
		var o OpenService
		var allowed string
		if err := rows.Scan(&o.DeviceID, &o.Name, &o.Port, &allowed); err != nil {
			return nil, err
		}
		if AnyAddress(allowed) {
			out = append(out, o)
		}
	}
	return out, rows.Err()
}

// PollFreshness: how many devices are enabled, and how many of them were
// polled within the window — whatever the answer was (SPEC M16.4: is the
// poller doing its job).
func (s *Store) PollFreshness(ctx context.Context, window time.Duration) (devices, polled int, err error) {
	var p sql.NullInt64
	err = s.DB.QueryRowContext(ctx, `SELECT COUNT(*), SUM(last_check IS NOT NULL AND last_check >= `+nowMs+` - ?)
		FROM devices WHERE enabled = 1`, window.Milliseconds()).Scan(&devices, &p)
	return devices, int(p.Int64), err
}

// AnyAddress: a service with this "available from" answers every IPv4 address:
// nothing is set, or 0.0.0.0/0 is.
func AnyAddress(allowed string) bool {
	list := strings.FieldsFunc(allowed, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
	return len(list) == 0 || slices.Contains(list, "0.0.0.0/0")
}
