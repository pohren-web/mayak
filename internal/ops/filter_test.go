package ops

import (
	"sort"
	"strings"
	"testing"

	"mayak/internal/fleet"
)

func sp(s string) *string { return &s }

var fleetForFilter = []struct {
	d    fleet.Device
	site string
}{
	{fleet.Device{Name: "hq-core", Role: "router", Host: "10.0.0.1", Board: sp("RB5009UPr+S+IN"), RouterOS: sp("7.24.4"), Channel: sp("stable"), Status: "online",
		Tags: []string{"core", "PoE"}, UpdateLatest: sp("7.24.4"), UpdateCheckedAt: sp("2026-09-27 10:00:00"),
		FirmwareCurrent: sp("7.24.4"), FirmwareUpgrade: sp("7.24.4")}, "HQ"},
	{fleet.Device{Name: "hq-switch", Role: "switch", Host: "10.0.0.2", Board: sp("CRS326-24G-2S+"), RouterOS: sp("7.23.5"), Channel: sp("long-term"), Status: "online",
		Tags: []string{"access"}, UpdateLatest: sp("7.23.6"), UpdateCheckedAt: sp("2026-09-27 10:00:00"),
		FirmwareCurrent: sp("7.15.2"), FirmwareUpgrade: sp("7.23.5")}, "HQ"},
	{fleet.Device{Name: "north-gw", Role: "router", Host: "198.18.1.1", Board: sp("hAP ax^2"), RouterOS: sp("7.9"), Channel: sp("stable"), Status: "offline",
		Tags: []string{"core"}}, "Main office"},
	{fleet.Device{Name: "south-cap", Role: "ap", Host: "10.2.0.5", Board: sp("cAP ax"), RouterOS: sp("7.25beta2"), Channel: sp("testing"), Status: "stale"}, ""},
}

// the latest version of each channel, as the MikroTik feed says
var feed = map[string]string{"stable": "7.24.4", "long-term": "7.23.6"}

func names(t *testing.T, filter string) string {
	t.Helper()
	f, err := ParseFilter(filter)
	if err != nil {
		t.Fatalf("%q: %v", filter, err)
	}
	var out []string
	for _, x := range fleetForFilter {
		if f.Match(&x.d, Facts{Site: x.site, Latest: feed[str(x.d.Channel)]}) {
			out = append(out, x.d.Name)
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestFilterLanguage(t *testing.T) {
	for filter, want := range map[string]string{
		"":                             "hq-core hq-switch north-gw south-cap",
		"hq":                           "hq-core hq-switch",
		"10.0.0":                       "hq-core hq-switch",
		"name:core":                    "hq-core",
		"name:/^(hq|north)-/":          "hq-core hq-switch north-gw",
		"site:hq":                      "hq-core hq-switch",
		`site:"main office"`:           "north-gw",
		"site:hq site:main":            "hq-core hq-switch north-gw", // same key: either
		"site:hq tag:core":             "hq-core",                    // different keys: both
		"tag:poe":                      "hq-core",
		"tag:co":                       "", // tags are exact
		"-tag:core":                    "hq-switch south-cap",
		"model:rb5009":                 "hq-core",
		"model:/^c(rs|ap)/":            "hq-switch south-cap",
		"channel:stable":               "hq-core north-gw",
		"ros:7.24":                     "hq-core",
		"ros:7.2":                      "", // 7.2 is not 7.24: prefix by whole parts
		"ros:<7.24":                    "hq-switch north-gw",
		"ros:>=7.23":                   "hq-core hq-switch south-cap",
		"ros:<7.25":                    "hq-core hq-switch north-gw south-cap", // 7.25beta2 < 7.25
		"status:online":                "hq-core hq-switch",
		"status:behind":                "hq-switch north-gw", // against the feed
		"status:current":               "hq-core",
		"status:unchecked":             "south-cap", // testing: the feed has no version here
		"fw:7.15":                      "hq-switch",
		"fw:<7.24":                     "hq-switch",
		"fw:/^7\\.24/":                 "hq-core",
		"status:fw-behind":             "hq-switch",
		"-status:fw-behind tag:core":   "hq-core north-gw",
		"-status:online host:/^10\\./": "south-cap",
		"role:switch":                  "hq-switch",
		"role:AP":                      "south-cap",
		"-role:router":                 "hq-switch south-cap",
		"role:switch role:ap":          "hq-switch south-cap",
		"role:/^(sw|r)/ site:hq":       "hq-core hq-switch",
	} {
		if got := names(t, filter); got != want {
			t.Errorf("%q: %q, want %q", filter, got, want)
		}
	}
}

func TestFilterErrors(t *testing.T) {
	for _, bad := range []string{`site:"hq`, "nmae:x", "ros:latest", "name:", "name:/(/", "fw:new", "role:firewall", "role:"} {
		if _, err := ParseFilter(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Without the feed, the state comes from the device's last update check.
func TestUpdateStateWithoutFeed(t *testing.T) {
	f, _ := ParseFilter("status:behind")
	d := fleetForFilter[1].d // 7.23.5, its check said 7.23.6
	if !f.Match(&d, Facts{}) {
		t.Error("the update check was not used")
	}
	u, _ := ParseFilter("status:unchecked")
	d2 := fleetForFilter[2].d // no check, no feed
	if !u.Match(&d2, Facts{}) {
		t.Error("no source: unchecked")
	}
}
