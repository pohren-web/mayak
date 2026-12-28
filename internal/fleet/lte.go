package fleet

// LTE (SPEC M4.8, the read part): the radio of each LTE interface as last
// read on the device row, and its signal as history in the sensor tiers
// (sensors.go) under "lte.<default-name>.<reading>". The default-name is the
// key, as for SFP: an admin renames interfaces, RouterOS never changes a
// default-name.

import (
	"context"
	"regexp"
)

// LTESnap is one LTE interface, as read. No subscriber identifiers.
type LTESnap struct {
	Port         string   `json:"port"` // default-name: lte1 …
	Name         string   `json:"name"` // the interface's name now
	Registration string   `json:"registration"`
	Operator     string   `json:"operator"`
	Technology   string   `json:"technology"`
	Band         string   `json:"band"`
	CellID       string   `json:"cellId"`
	PhyCellID    string   `json:"phyCellId"`
	RSRP         *float64 `json:"rsrp"` // dBm
	RSRQ         *float64 `json:"rsrq"` // dB
	SINR         *float64 `json:"sinr"` // dB
	RSSI         *float64 `json:"rssi"` // dBm
}

// LTEReadings: the readings kept as history, in this order.
var LTEReadings = []string{"rsrp", "rsrq", "sinr", "rssi"}

var lteSensorRe = regexp.MustCompile(`^lte\.lte[a-z0-9-]{0,20}\.(rsrp|rsrq|sinr|rssi)$`)

// LTESensor: the sensor name of an interface's reading.
func LTESensor(port, reading string) string { return "lte." + port + "." + reading }

func (s LTESnap) value(reading string) *float64 {
	switch reading {
	case "rsrp":
		return s.RSRP
	case "rsrq":
		return s.RSRQ
	case "sinr":
		return s.SINR
	case "rssi":
		return s.RSSI
	}
	return nil
}

// recordLTE adds this read's numbers to their 5-minute sensor rows.
func recordLTE(ctx context.Context, tx querier, deviceID int64, list []LTESnap) error {
	b := bucket(now(), sensor5m.step)
	for _, p := range list {
		for _, r := range LTEReadings {
			v := p.value(r)
			name := LTESensor(p.Port, r)
			if v == nil || !lteSensorRe.MatchString(name) {
				continue
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO sensor_names (name) VALUES (?) ON CONFLICT (name) DO NOTHING", name); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, sensorSampleSQL, deviceID, name, b, *v, *v, *v); err != nil {
				return err
			}
		}
	}
	return nil
}
