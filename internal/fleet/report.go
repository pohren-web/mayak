package fleet

// The report of a month (queue 76, SPEC M3.5, M17): how available the
// routers were (availability.go), the longest outages, the changes of
// configurations as the backups found them, and the RouterOS versions
// installed. All from what is stored; no router is asked.

import (
	"context"
	"sort"
	"time"

	"mayak/internal/auth"
)

const (
	reportOutages    = 20        // the longest ones listed
	reportOutageFrom = int64(60) // seconds: shorter ones are only counted
)

// ConfigChanged: how often a router's configuration was found changed.
type ConfigChanged struct {
	DeviceID int64   `json:"deviceId"`
	Device   string  `json:"device"`
	Site     *string `json:"site"`
	Times    int     `json:"times"`
	LastAt   int64   `json:"lastAt"` // epoch ms
}

// VersionChanged: a router seen with another RouterOS version.
type VersionChanged struct {
	DeviceID int64   `json:"deviceId"`
	Device   string  `json:"device"`
	Site     *string `json:"site"`
	At       int64   `json:"at"` // epoch ms
	From     string  `json:"from"`
	To       string  `json:"to"`
}

type MonthReport struct {
	Month        string           `json:"month"`
	From         string           `json:"from"`
	To           string           `json:"to"`
	Since        *string          `json:"since"` // the first day availability was counted
	Percent      *float64         `json:"percent"`
	Sites        []Availability   `json:"sites"`
	Routers      []Availability   `json:"routers"` // those with an outage, the worst first
	RoutersAll   int              `json:"routersAll"`
	Uplinks      []Availability   `json:"uplinks"` // the same
	UplinksAll   int              `json:"uplinksAll"`
	OutagesAll   int              `json:"outagesAll"`
	Outages      []Outage         `json:"outages"` // the longest ones
	Configs      []ConfigChanged  `json:"configs"`
	Versions     []VersionChanged `json:"versions"`
	VersionsFrom *int64           `json:"versionsFrom"` // the first change ever kept; nil: none yet
}

// MonthReport for the routers u sees.
func (s *Store) MonthReport(ctx context.Context, u *auth.User, month time.Time) (*MonthReport, error) {
	a, err := s.Availability(ctx, u, month)
	if err != nil {
		return nil, err
	}
	out := &MonthReport{Month: a.Month, From: a.From, To: a.To, Since: a.Since, Sites: a.Sites, RoutersAll: len(a.Routers), UplinksAll: len(a.Uplinks),
		OutagesAll: len(a.Outages), Routers: []Availability{}, Uplinks: []Availability{}, Outages: []Outage{}, Configs: []ConfigChanged{}, Versions: []VersionChanged{}}
	all := Availability{}
	for _, r := range a.Routers {
		all.upMs += r.upMs
		all.downMs += r.downMs
	}
	all.finish()
	out.Percent = all.Percent
	bad := func(list []Availability) []Availability {
		keep := []Availability{}
		for _, x := range list {
			if x.Outages > 0 {
				keep = append(keep, x)
			}
		}
		return keep
	}
	out.Routers, out.Uplinks = bad(a.Routers), bad(a.Uplinks)
	for _, o := range a.Outages {
		if o.Seconds >= reportOutageFrom || o.Ongoing {
			out.Outages = append(out.Outages, o)
		}
	}
	sort.SliceStable(out.Outages, func(i, j int) bool { return out.Outages[i].Seconds > out.Outages[j].Seconds })
	out.Outages = out.Outages[:min(len(out.Outages), reportOutages)]

	from := time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, time.Local)
	to := from.AddDate(0, 1, 0)
	where, args := u.DeviceFilter("d")
	// a backup is stored when the configuration differs from the one before;
	// the first one of a router is no change. MIN over what is still kept
	// would call an older one "first" once it is pruned: at most one change a
	// router is then missing, never one too many.
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, s.name, COUNT(*), MAX(b.created_at) FROM backups b
		JOIN devices d ON d.id = b.device_id LEFT JOIN sites s ON s.id = d.site_id
		WHERE b.complete = 1 AND b.created_at >= ? AND b.created_at < ? AND b.id > (SELECT MIN(f.id) FROM backups f WHERE f.device_id = b.device_id AND f.complete = 1) AND `+where+`
		GROUP BY d.id ORDER BY COUNT(*) DESC, d.name`, append([]any{from.UnixMilli(), to.UnixMilli()}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c ConfigChanged
		if err := rows.Scan(&c.DeviceID, &c.Device, &c.Site, &c.Times, &c.LastAt); err != nil {
			return nil, err
		}
		out.Configs = append(out.Configs, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.DB.QueryContext(ctx, `SELECT d.id, d.name, s.name, v.at, v.from_version, v.to_version FROM routeros_changes v
		JOIN devices d ON d.id = v.device_id LEFT JOIN sites s ON s.id = d.site_id
		WHERE v.at >= ? AND v.at < ? AND `+where+` ORDER BY v.at, v.id`, append([]any{from.UnixMilli(), to.UnixMilli()}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v VersionChanged
		if err := rows.Scan(&v.DeviceID, &v.Device, &v.Site, &v.At, &v.From, &v.To); err != nil {
			return nil, err
		}
		out.Versions = append(out.Versions, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	err = s.DB.QueryRowContext(ctx, "SELECT MIN(v.at) FROM routeros_changes v JOIN devices d ON d.id = v.device_id WHERE "+where, args...).Scan(&out.VersionsFrom)
	return out, err
}
