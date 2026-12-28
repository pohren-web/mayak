package fleet

// SFP optics (SPEC M3.5): the modules as last read on the device row, and
// their readings as history in the sensor tiers (sensors.go) under
// "sfp.<default-name>.<reading>". The port's default-name, not its name, is
// the key: an admin renames ports, RouterOS never changes a default-name.

import (
	"context"
	"regexp"
)

// SFPSnap is one port with a module, as read.
type SFPSnap struct {
	Port       string   `json:"port"` // default-name: sfp1, sfp-sfpplus1, combo1 …
	Name       string   `json:"name"` // the port's name now
	Vendor     string   `json:"vendor"`
	PartNumber string   `json:"partNumber"`
	Type       string   `json:"type"`
	Wavelength string   `json:"wavelength"`
	RxLoss     bool     `json:"rxLoss"`  // no light received
	RxPower    *float64 `json:"rxPower"` // dBm
	TxPower    *float64 `json:"txPower"` // dBm
	Temp       *float64 `json:"temp"`    // °C
	Voltage    *float64 `json:"voltage"` // V
	BiasMA     *float64 `json:"biasMa"`  // mA
}

// SFPReadings: the readings kept as history, in this order.
var SFPReadings = []string{"rx", "tx", "temp", "volt", "bias"}

var sfpSensorRe = regexp.MustCompile(`^sfp\.(sfp|qsfp|combo)[a-z0-9-]{0,30}\.(rx|tx|temp|volt|bias)$`)

// SFPSensor: the sensor name of a port's reading.
func SFPSensor(port, reading string) string { return "sfp." + port + "." + reading }

func (s SFPSnap) value(reading string) *float64 {
	switch reading {
	case "rx":
		return s.RxPower
	case "tx":
		return s.TxPower
	case "temp":
		return s.Temp
	case "volt":
		return s.Voltage
	case "bias":
		return s.BiasMA
	}
	return nil
}

// recordSFP adds this read's numbers to their 5-minute sensor rows.
func recordSFP(ctx context.Context, tx querier, deviceID int64, list []SFPSnap) error {
	b := bucket(now(), sensor5m.step)
	for _, p := range list {
		for _, r := range SFPReadings {
			v := p.value(r)
			name := SFPSensor(p.Port, r)
			if v == nil || !sfpSensorRe.MatchString(name) {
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
