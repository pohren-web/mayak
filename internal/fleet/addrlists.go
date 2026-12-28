package fleet

// Address-list thresholds (SPEC M17.6): the global ones (setting
// alerts.address_lists) and a device's own, kept with its other alert limits
// (Thresholds) under "addrlist:<list>": a number is its limit there, 0 stops
// the count of that list on that device.

import (
	"regexp"
	"strings"
)

// ListPrefix: the metric name of an address list's count ("addrlist:ddos").
const ListPrefix = "addrlist:"

// MaxDeviceLists: the most lists of a device's own.
const MaxDeviceLists = 20

// ListNameRE: what a list name may be (it goes into a router command).
var ListNameRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// ListLimits: the address lists counted on the device and their limits -
// the global ones, then its own (0 = not counted there).
func ListLimits(thresholds map[string]int, global map[string]int) map[string]int {
	out := map[string]int{}
	for k, v := range global {
		out[k] = v
	}
	for k, v := range thresholds {
		name, ok := strings.CutPrefix(k, ListPrefix)
		if !ok {
			continue
		}
		if v <= 0 {
			delete(out, name)
		} else {
			out[name] = v
		}
	}
	return out
}
