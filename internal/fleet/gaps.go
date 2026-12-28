package fleet

// Holes in the history (SPEC M3.5): 5-minute buckets of metrics_5m without
// a row for a device, from when the device was added. A run of them as long
// as the asked minimum is a gap. When no device at all has a row in it,
// Mayak itself was not polling (stopped, the computer asleep); otherwise the
// device did not answer or was not polled. Read through the primary key,
// device by device.

import (
	"context"
	"sort"
	"time"

	"mayak/internal/auth"
)

// GapRanges: the spans the report looks back over.
var GapRanges = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

// Gap is one hole: [From, To) UTC.
type Gap struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Minutes int    `json:"minutes"`
	// of them, while other devices were polled: the device's own share
	DeviceMinutes int    `json:"deviceMinutes"`
	Cause         string `json:"cause"` // "device": DeviceMinutes reach the minimum; "mayak": the rest is Mayak's own gap
}

type DeviceGaps struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	SiteID  *int64 `json:"site_id"`
	Status  string `json:"status"`
	Missing int    `json:"missingMinutes"` // all its gaps
	Checked int    `json:"checkedMinutes"` // from when it was added, or the range start
	Gaps    []Gap  `json:"gaps"`
}

type GapsReport struct {
	Range      string       `json:"range"`
	MinMinutes int          `json:"minMinutes"`
	From       string       `json:"from"`
	To         string       `json:"to"`
	Checked    int          `json:"devicesChecked"`
	Mayak      []Gap        `json:"mayak"`   // Mayak itself not polling
	Devices    []DeviceGaps `json:"devices"` // with a gap, the most missing first
}

// gapSlack: the latest buckets are not judged (the current one fills, the
// one before may wait for a slow poll).
const gapSlack = 2

func gapTime(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.DateTime) }

// HistoryGaps: the gaps of the enabled devices the user sees over rng,
// at least minMinutes long.
func (s *Store) HistoryGaps(ctx context.Context, u *auth.User, rng string, minMinutes int) (*GapsReport, error) {
	step := tier5m.step.Milliseconds()
	to := bucket(now(), tier5m.step) - gapSlack*step
	from := bucket(now().Add(-GapRanges[rng]), tier5m.step)
	out := &GapsReport{Range: rng, MinMinutes: minMinutes, From: gapTime(from), To: gapTime(to), Mayak: []Gap{}, Devices: []DeviceGaps{}}
	if to <= from {
		return out, nil
	}
	minBuckets := int64((minMinutes + 4) / 5)

	// every enabled device: whether Mayak polled anything at a time depends
	// on all of them, not only on the ones this user sees
	visible := map[int64]bool{}
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, "SELECT d.id FROM devices d WHERE d.enabled = 1 AND "+where, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		visible[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	type dev struct {
		d     DeviceGaps
		start int64
		runs  [][2]int64 // its own missing runs; only these are kept, not its rows
	}
	var devs []*dev
	rows, err = s.DB.QueryContext(ctx, `SELECT id, name, site_id, status, created_at
		FROM devices WHERE enabled = 1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		x := &dev{}
		var created int64
		if err := rows.Scan(&x.d.ID, &x.d.Name, &x.d.SiteID, &x.d.Status, &created); err != nil {
			rows.Close()
			return nil, err
		}
		// from the first whole bucket after it was added
		x.start = max(from, (created+step-1)/step*step)
		devs = append(devs, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// runs of buckets missing from start, at least minBuckets long; ts
	// comes in key order, so a run is the space between two rows
	runs := func(start int64, next func() (int64, bool, error)) ([][2]int64, error) {
		var out [][2]int64
		at := start
		for {
			ts, ok, err := next()
			if err != nil {
				return nil, err
			}
			if !ok {
				ts = to
			}
			if (ts-at)/step >= minBuckets {
				out = append(out, [2]int64{at, ts})
			}
			if !ok {
				return out, nil
			}
			at = ts + step
		}
	}
	fleet := map[int64]bool{} // buckets with a row of any device
	for _, x := range devs {
		if x.start >= to {
			continue
		}
		r, err := s.DB.QueryContext(ctx, "SELECT ts FROM metrics_5m WHERE device_id = ? AND ts >= ? AND ts < ? ORDER BY ts", x.d.ID, x.start, to)
		if err != nil {
			return nil, err
		}
		x.runs, err = runs(x.start, func() (int64, bool, error) {
			if !r.Next() {
				return 0, false, r.Err()
			}
			var ts int64
			err := r.Scan(&ts)
			fleet[ts] = true
			return ts, err == nil, err
		})
		r.Close()
		if err != nil {
			return nil, err
		}
	}
	gap := func(r [2]int64, cause string) Gap {
		return Gap{From: gapTime(r[0]), To: gapTime(r[1]), Minutes: int((r[1] - r[0]) / 60000), Cause: cause}
	}

	// Mayak's own gaps: from when the first device was there
	first := to
	for _, x := range devs {
		first = min(first, x.start)
	}
	run := int64(-1)
	for b := first; b <= to; b += step {
		if b < to && !fleet[b] {
			if run < 0 {
				run = b
			}
			continue
		}
		if run >= 0 && (b-run)/step >= minBuckets {
			out.Mayak = append(out.Mayak, gap([2]int64{run, b}, "mayak"))
		}
		run = -1
	}

	for _, x := range devs {
		if !visible[x.d.ID] || x.start >= to {
			continue
		}
		out.Checked++
		x.d.Checked = int((to - x.start) / 60000)
		x.d.Gaps = []Gap{}
		for _, r := range x.runs {
			// a device polled a few minutes after Mayak came back is not
			// to blame for Mayak's gap: only its own minutes count
			var own int64
			for b := r[0]; b < r[1]; b += step {
				if fleet[b] {
					own++
				}
			}
			cause := "mayak"
			if own >= minBuckets {
				cause = "device"
			}
			g := gap(r, cause)
			g.DeviceMinutes = int(own * step / 60000)
			x.d.Gaps = append(x.d.Gaps, g)
			x.d.Missing += g.Minutes
		}
		if len(x.d.Gaps) > 0 {
			out.Devices = append(out.Devices, x.d)
		}
	}
	sort.SliceStable(out.Devices, func(i, j int) bool { return out.Devices[i].Missing > out.Devices[j].Missing })
	return out, nil
}
