package fleet

// How the flash memory and the DHCP pools of a router fill up (queue 72,
// SPEC M3.5, M4.4), and about when they are full. Kept by the hour from the
// start - they change slowly, 5-minute rows would only take room - in the
// sensor tiers (sensors.go), rolled up to days and pruned with them:
// "flash.free" in bytes, "pool.<name>" in percent.

import (
	"context"
	"math"
	"regexp"
	"slices"
	"time"

	"mayak/internal/auth"
)

const (
	flashSensor = "flash.free"
	poolSensor  = "pool."
)

var poolNameRe = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,100}$`)

const hourSampleSQL = `INSERT INTO sensor_1h (device_id, sensor, ts, sum, n, min, max)
	VALUES (?, (SELECT id FROM sensor_names WHERE name = ?), ?, ?, 1, ?, ?)
	ON CONFLICT (device_id, sensor, ts) DO UPDATE SET sum = sum + excluded.sum, n = n + 1,
	min = MIN(min, excluded.min), max = MAX(max, excluded.max)`

func recordFilling(ctx context.Context, tx querier, deviceID int64, snap Snapshot) error {
	b := bucket(now(), sensor1h.step)
	add := func(name string, v float64) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO sensor_names (name) VALUES (?) ON CONFLICT (name) DO NOTHING", name); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, hourSampleSQL, deviceID, name, b, v, v, v)
		return err
	}
	if snap.Storage != nil {
		if err := add(flashSensor, float64(snap.Storage.Free)); err != nil {
			return err
		}
	}
	for _, p := range snap.Pools {
		if p.Total > 0 && poolNameRe.MatchString(p.Name) {
			if err := add(poolSensor+p.Name, float64(p.Used)*100/float64(p.Total)); err != nil {
				return err
			}
		}
	}
	return nil
}

// FillPoint: the worst value of an hour or a day.
type FillPoint struct {
	Ts    string  `json:"ts"`
	Value float64 `json:"value"`
}

// Filling: the history of one of them.
type Filling struct {
	Name     string      `json:"name"`  // of the pool; "" = the flash memory
	Total    float64     `json:"total"` // bytes; 100 for a pool
	Points   []FillPoint `json:"points"`
	RunsOut  *string     `json:"runsOut"` // YYYY-MM-DD, about; nil: not in sight, or too little is known
	StepHour int         `json:"stepHours"`
}

// FillRanges: the ranges of these charts.
var FillRanges = map[string]struct {
	span time.Duration
	tier tier
}{"30d": {30 * 24 * time.Hour, sensor1h}, "1y": {365 * 24 * time.Hour, sensor1d}}

// FillHistory of the flash memory and of the pools a device has now.
func (s *Store) FillHistory(ctx context.Context, u *auth.User, id int64, rng string) ([]Filling, error) {
	st, err := s.RouterState(ctx, u, id)
	if err != nil {
		return nil, err
	}
	out := []Filling{}
	one := func(sensor, name string, total float64, worst string, full float64) error {
		f := Filling{Name: name, Total: total, Points: []FillPoint{}, StepHour: int(FillRanges[rng].tier.step.Hours())}
		r := FillRanges[rng]
		points, err := s.fillRows(ctx, "SELECT ts, "+worst+" FROM "+r.tier.table+
			" WHERE device_id=? AND sensor=(SELECT id FROM sensor_names WHERE name=?) AND ts>=? ORDER BY ts", id, sensor, bucket(now().Add(-r.span), r.tier.step))
		if err != nil {
			return err
		}
		for _, p := range points {
			f.Points = append(f.Points, FillPoint{time.UnixMilli(int64(p[0])).UTC().Format(time.DateTime), p[1]})
		}
		const day = 86400000
		today := now().UnixMilli() / day
		days, err := s.fillRows(ctx, "SELECT ts / 86400000 AS d, "+map[string]string{"min": "MIN(min)", "max": "MAX(max)"}[worst]+
			" FROM sensor_1h WHERE device_id=? AND sensor=(SELECT id FROM sensor_names WHERE name=?) AND ts>=? AND ts<? GROUP BY d ORDER BY d", id, sensor, (today-30)*day, today*day)
		if err != nil {
			return err
		}
		if d, ok := runsOut(days, full); ok {
			t := time.UnixMilli(int64(math.Ceil(d)) * day).UTC().Format(time.DateOnly)
			f.RunsOut = &t
		}
		out = append(out, f)
		return nil
	}
	if st.Storage != nil {
		if err := one(flashSensor, "", float64(st.Storage.Total), "min", 0); err != nil {
			return nil, err
		}
	}
	for _, p := range st.Pools {
		if err := one(poolSensor+p.Name, p.Name, 100, "max", 100); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) fillRows(ctx context.Context, q string, args ...any) ([][2]float64, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]float64
	for rows.Next() {
		var p [2]float64
		if err := rows.Scan(&p[0], &p[1]); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

const (
	trendDays   = 7   // days of history before anything is said
	trendAhead  = 180 // days: further away is not worth a word
	trendJitter = 2   // times the usual distance from the line the change must be
)

// runsOut: the day (a number, as in days) the line through these days reaches
// full, when they really go there: at least a week of them, both halves on
// the way (one jump - an upgrade left a file - is no trend), a change well
// above the daily ups and downs, and the end within half a year.
func runsOut(days [][2]float64, full float64) (float64, bool) {
	n := len(days)
	if n < trendDays || days[n-1][0]-days[0][0] < trendDays-1 {
		return 0, false
	}
	at := func(k float64) float64 { // the line's height at day 0
		v := make([]float64, n)
		for i, p := range days {
			v[i] = p[1] - k*p[0]
		}
		return median(v)
	}
	k := slope(days)
	b := at(k)
	last := days[n-1][0]
	left := (full - (k*last + b)) / k // days, from the last one
	if k == 0 || left <= 0 || left > trendAhead {
		return 0, false
	}
	for _, half := range [][][2]float64{days[:(n+1)/2], days[n/2:]} {
		if slope(half)*k <= 0 {
			return 0, false
		}
	}
	off := make([]float64, n)
	for i, p := range days {
		off[i] = math.Abs(p[1] - (k*p[0] + b))
	}
	if math.Abs(k*(last-days[0][0])) < trendJitter*median(off) {
		return 0, false
	}
	return last + left, true
}

// slope: the median of the slopes between every two days (Theil-Sen): a few
// odd days do not turn it.
func slope(days [][2]float64) float64 {
	var v []float64
	for i, a := range days {
		for _, b := range days[i+1:] {
			v = append(v, (b[1]-a[1])/(b[0]-a[0]))
		}
	}
	return median(v)
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	slices.Sort(v)
	if m := len(v) / 2; len(v)%2 == 1 {
		return v[m]
	} else {
		return (v[m-1] + v[m]) / 2
	}
}
