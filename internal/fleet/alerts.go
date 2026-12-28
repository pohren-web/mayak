package fleet

// Metric threshold alerts (SPEC M3.7): the ones that fired and did not
// recover yet.

import (
	"context"
	"strings"
	"time"

	"mayak/internal/auth"
)

// AlertMetrics: what can have a threshold, with its unit and highest limit.
var AlertMetrics = []struct {
	Name, Label, Unit string
	Max               int
}{
	{"cpu", "CPU", "%", 100},
	{"memory", "RAM", "%", 100},
	{"temperature", "Temperature", "°C", 150},
}

// StateMetrics: the limits on the state of the router itself (queue 63, 65),
// in thresholds like the metrics above. "storage" is a floor: less free
// memory than that is an alert; "pool" holds for each DHCP pool of the
// router, whose own alerts are named "pool:<name>".
var StateMetrics = []struct {
	Name, Label, Unit string
	Max               int
}{
	{"storage", "free storage", "KiB", 1048576},
	{"bad-blocks", "bad flash blocks", "%", 100},
	{"clock", "clock off by", "s", 86400},
	{"pool", "DHCP pool", "%", 100},
}

// PoolPrefix: the metric name of a DHCP pool's use ("pool:lan").
const PoolPrefix = "pool:"

// LinkMetrics: the limits on how well an uplink carries (queue 92, SPEC
// M16.3), in thresholds like the others; each holds for every uplink of the
// router, whose own alerts are named "uplink-loss:<interface>".
var LinkMetrics = []struct {
	Name, Label, Unit string
	Max               int
}{
	{"uplink-loss", "packet loss", "%", 100},
	{"uplink-rtt", "delay", "ms", 10000},
	{"uplink-jitter", "jitter", "ms", 10000},
}

// LinkMetric: "uplink-loss:ether1" -> "uplink-loss", "ether1".
func LinkMetric(metric string) (name, iface string, ok bool) {
	name, iface, _ = strings.Cut(metric, ":")
	for _, m := range LinkMetrics {
		if m.Name == name {
			return name, iface, true
		}
	}
	return "", "", false
}

// Alert: a metric above its threshold.
type Alert struct {
	DeviceID   int64   `json:"deviceId"`
	DeviceName string  `json:"deviceName"`
	Metric     string  `json:"metric"`
	Value      float64 `json:"value"`
	Threshold  int     `json:"threshold"`
	Since      int64   `json:"since"`
	Comment    *string `json:"comment,omitempty"` // of the interface, for an uplink's (LinkMetrics)
}

// Alerts: every active alert (the watcher's state after a restart).
func (s *Store) Alerts(ctx context.Context) ([]Alert, error) {
	return s.queryAlerts(ctx, "1=1", nil)
}

// AlertsFor: the active alerts of devices u sees; deviceID 0 = all of them.
func (s *Store) AlertsFor(ctx context.Context, u *auth.User, deviceID int64) ([]Alert, error) {
	where, args := u.DeviceFilter("d")
	if deviceID != 0 {
		where, args = where+" AND d.id=?", append(args, deviceID)
	}
	return s.queryAlerts(ctx, where, args)
}

func (s *Store) queryAlerts(ctx context.Context, where string, args []any) ([]Alert, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT a.device_id, d.name, a.metric, a.value, a.threshold, a.since, NULLIF(i.comment, '')
		FROM metric_alerts a JOIN devices d ON d.id = a.device_id
		LEFT JOIN interfaces i ON a.metric LIKE 'uplink-%:%' AND i.device_id = a.device_id AND i.name = substr(a.metric, instr(a.metric, ':') + 1)
		WHERE `+where+` ORDER BY a.since DESC, d.name, a.metric`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.DeviceID, &a.DeviceName, &a.Metric, &a.Value, &a.Threshold, &a.Since, &a.Comment); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SetAlert(ctx context.Context, deviceID int64, metric string, value float64, threshold int) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO metric_alerts (device_id, metric, value, threshold, since) VALUES (?,?,?,?,?)
		ON CONFLICT (device_id, metric) DO UPDATE SET value=excluded.value, threshold=excluded.threshold`,
		deviceID, metric, value, threshold, time.Now().UnixMilli())
	return err
}

func (s *Store) ClearAlert(ctx context.Context, deviceID int64, metric string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM metric_alerts WHERE device_id=? AND metric=?`, deviceID, metric)
	return err
}
