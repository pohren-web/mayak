package unixsvc

import (
	"encoding/xml"
	"slices"
	"strings"
	"testing"
)

// SPEC M0.2: the unit runs the exact command line as the service account,
// sandboxed, writing only the data folder; odd characters stay one word.
func TestSystemdUnit(t *testing.T) {
	u := SystemdUnit("/opt/mayak dir/mayak", []string{"serve", "--port", "3000", "--data-dir", "/var/lib/mayak", "--allowed-hosts", "a%b"}, "/var/lib/mayak", "mayak", false)
	for _, want := range []string{
		`ExecStart="/opt/mayak dir/mayak" serve --port 3000 --data-dir /var/lib/mayak --allowed-hosts a%%b`,
		"User=mayak\n", "Group=mayak\n", "ReadWritePaths=/var/lib/mayak\n", "ProtectSystem=strict\n", "NoNewPrivileges=yes\n",
		"Restart=on-failure\n", "CapabilityBoundingSet=\n", "WantedBy=multi-user.target\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
	if u := SystemdUnit("/usr/local/bin/mayak", []string{"serve", "--syslog-port", "514"}, "/var/lib/mayak", "mayak", true); !strings.Contains(u, "AmbientCapabilities=CAP_NET_BIND_SERVICE\n") {
		t.Errorf("a low port without the capability:\n%s", u)
	}
}

func TestLaunchdPlist(t *testing.T) {
	p := LaunchdPlist("/usr/local/bin/mayak", []string{"serve", "--allowed-hosts", "a&b<c"}, "/Library/Logs/Mayak", MacUser)
	var doc struct {
		Dict struct {
			Inner string `xml:",innerxml"`
		} `xml:"dict"`
	}
	if err := xml.Unmarshal([]byte(p), &doc); err != nil {
		t.Fatalf("not XML: %v\n%s", err, p)
	}
	for _, want := range []string{"<string>app.mayak.server</string>", "<string>serve</string>", "<string>a&amp;b&lt;c</string>",
		"<key>UserName</key><string>_mayak</string>", "<string>/Library/Logs/Mayak/mayak.log</string>"} {
		if !strings.Contains(p, want) {
			t.Errorf("plist lacks %q", want)
		}
	}
}

// Audit D19: `mayak reset-admin` and the other commands read the data folder
// of the installed service from its definition - what was written comes back.
func TestInstalledCommandLine(t *testing.T) {
	args := []string{"serve", "--data-dir", `/srv/my data/50% "off" $HOME;x\y`, "--allowed-hosts", "a&b<c,.corp", "--read-only"}
	got, env := unitCommand(SystemdUnit("/opt/mayak dir/mayak", args, "/var/lib/mayak", "mayak", false))
	if !slices.Equal(got, args) || len(env) != 0 {
		t.Errorf("unit:\n got %q %q\nwant %q", got, env, args)
	}
	got, env = plistCommand(LaunchdPlist("/usr/local/bin/mayak", args, "/Library/Logs/Mayak", MacUser))
	if !slices.Equal(got, args) || len(env) != 0 {
		t.Errorf("plist:\n got %q %q\nwant %q", got, env, args)
	}
	// edited by hand: a line continued, the environment set, a later line wins
	got, env = unitCommand("[Service]\nEnvironment=DATA_DIR=/old LOG_LEVEL=debug\nEnvironment=\"DATA_DIR=/my data\"\nExecStart=/usr/local/bin/mayak serve \\\n  --port 80\n")
	if !slices.Equal(got, []string{"serve", "--port", "80"}) || len(env) != 3 || env[0] != "DATA_DIR=/my data" {
		t.Errorf("edited unit: %q %q", got, env)
	}
	_, env = plistCommand(strings.Replace(LaunchdPlist("/m", nil, "/l", "_mayak"), "<key>UserName</key>",
		"<key>EnvironmentVariables</key><dict><key>DATA_DIR</key><string>/my data</string></dict><key>UserName</key>", 1))
	if !slices.Equal(env, []string{"DATA_DIR=/my data"}) {
		t.Errorf("edited plist: %q", env)
	}
	// a drop-in without a command keeps the unit's
	if got, _ := unitCommand("[Service]\nEnvironment=A=b\n"); got != nil {
		t.Errorf("no command: %q", got)
	}
}
