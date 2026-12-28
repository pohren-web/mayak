package poller

// Static DHCP leases on the simulator (queue 127): the scripts of
// internal/routeros/lease.go are known by their first line. What a device was
// given stays while the program runs. x.x.x.250 answers without a lease.

import (
	"fmt"
	"net/netip"
	"strings"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

var mockLeases = map[int64][]rec{} // device -> its leases once a command changed them (mockState held)

func mockLAN(seed uint32) string { return fmt.Sprintf("10.%d.%d", 100+seed%100, seed>>8&255) }

// mockLeasesOf: the leases of a simulated router.
func mockLeasesOf(id int64, seed uint32) []rec {
	mockState.Lock()
	defer mockState.Unlock()
	return mockLeasesHeld(id, seed)
}

func mockLeasesHeld(id int64, seed uint32) []rec {
	if l, ok := mockLeases[id]; ok {
		return copyRecs(l)
	}
	var leases []rec
	for i := 0; i < 6; i++ {
		leases = append(leases, rec{".id": fmt.Sprintf("*%d", i+1), "address": fmt.Sprintf("%s.%d", mockLAN(seed), 100+i), "mac-address": fmt.Sprintf("02:00:00:%02X:00:%02X", seed&255, i),
			"host-name": []string{"printer", "nas", "laptop-anna", "phone", "camera-1", ""}[i], "server": "dhcp-lan", "status": "bound",
			"dynamic": fmt.Sprint(i != 1), "expires-after": fmt.Sprintf("%dm", 10+i*7), "comment": map[bool]string{true: "office printer; floor 2"}[i == 0]})
	}
	return leases
}

func mockLease(t fleet.Target, seed uint32, readOnly bool, script string) (string, error, bool) {
	first, rest, _ := strings.Cut(script, "\n")
	verb, ok := strings.CutPrefix(first, "# mayak lease ")
	if !ok {
		return "", nil, false
	}
	var address string
	fmt.Sscanf(rest, ":local a %s", &address)
	text := routeros.Literals(rest)
	mac, server, comment := text[0], text[1], text[2]
	no := func(why string) (string, error, bool) {
		return "", &CommandError{Line: "mayak-lease " + why + " (:error; line 6)"}, true
	}
	mockState.Lock()
	defer mockState.Unlock()
	list := mockLeasesHeld(t.ID, seed)
	if verb != "add" && verb != "pin" {
		return mockLeaseEdit(t, seed, readOnly, verb, address, mac, comment, rest, list, no)
	}
	if server != "dhcp-lan" && verb == "add" {
		return no("no-server")
	}
	at := -1
	for i, l := range list {
		if verb == "add" && l["mac-address"] == mac && l["dynamic"] == "false" {
			return no("client " + l["address"])
		}
		if l["address"] == address {
			if verb == "add" && l["mac-address"] != mac {
				return no("taken " + l["mac-address"])
			}
			if l["mac-address"] == mac && l["dynamic"] == "true" && l["server"] == server {
				at = i
			}
		}
	}
	if verb == "pin" && at < 0 {
		return no("gone")
	}
	if verb == "add" {
		if why := mockNoLease(seed, address); why != "" {
			return no(why)
		}
	}
	if readOnly {
		return "", &CommandError{Line: "not enough permissions (9) (/ip/dhcp-server/lease/add; line 40)"}, true
	}
	row := rec{".id": fmt.Sprintf("*%X", len(list)+1), "address": address, "mac-address": mac, "server": server, "status": "waiting"}
	if at >= 0 {
		row = rec{}
		for k, v := range list[at] {
			row[k] = v
		}
		list = append(list[:at], list[at+1:]...)
	}
	row["dynamic"] = "false"
	delete(row, "expires-after")
	if comment != "" {
		row["comment"] = comment
	}
	mockLeases[t.ID] = append(list, row)
	return "mayak-lease done\r\n", nil, true
}

// mockNoLease: why a simulated router gives nobody this address.
func mockNoLease(seed uint32, address string) string {
	a, _ := netip.ParseAddr(address)
	switch n := a.As4()[3]; {
	case !strings.HasPrefix(address, mockLAN(seed)+"."):
		return "outside"
	case n == 0 || n == 255:
		return "no-host"
	case n == 1:
		return "own"
	case n == 250:
		return "answers 02:00:5E:00:00:FA"
	}
	return ""
}

// mockLeaseEdit (queue 139; mockState held): off, on, another address or
// comment, deleted. Mayak comes from x.x.x.101 on a router tagged sim-lease-way.
func mockLeaseEdit(t fleet.Target, seed uint32, readOnly bool, verb, address, mac, comment, script string, list []rec, no func(string) (string, error, bool)) (string, error, bool) {
	at := -1
	for i, l := range list {
		if l["address"] == address && l["mac-address"] == mac && l["dynamic"] == "false" {
			at = i
		}
	}
	if at < 0 {
		return no("no-lease")
	}
	to := address
	if _, rest, ok := strings.Cut(script, "\n:set a "); ok {
		to, _, _ = strings.Cut(rest, "\n")
	}
	if (verb == "disable" || verb == "delete" || to != address) && hasTag(t, "sim-lease-way") && address == mockLAN(seed)+".101" {
		return no("way")
	}
	if to != address {
		for _, l := range list {
			if l["address"] == to && l["mac-address"] != mac {
				return no("taken " + l["mac-address"])
			}
		}
		if why := mockNoLease(seed, to); why != "" {
			return no(why)
		}
	}
	if readOnly {
		return "", &CommandError{Line: "not enough permissions (9) (/ip/dhcp-server/lease/set; line 14)"}, true
	}
	switch verb {
	case "disable", "enable":
		list[at]["disabled"] = fmt.Sprint(verb == "disable")
	case "change":
		list[at]["address"], list[at]["comment"] = to, comment
	case "delete":
		list = append(list[:at], list[at+1:]...)
	}
	mockLeases[t.ID] = list
	return "mayak-lease done\r\n", nil, true
}
