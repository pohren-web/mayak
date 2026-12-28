// Package unixsvc installs Mayak as a system service on Linux (systemd) and
// macOS (launchd) (SPEC M0.2): a dedicated account without a shell or a
// home, a data folder only it can read, a restart after a crash, and on
// Linux the systemd sandbox (read-only system, no new privileges). The
// texts are built here, on any OS, so they are tested everywhere.
package unixsvc

import (
	"encoding/xml"
	"fmt"
	"strings"
)

const (
	// Name of the systemd unit (mayak.service) and of the account.
	Name = "mayak"
	// Label of the launchd job.
	Label = "app.mayak.server"
	// UnitPath, PlistPath: where the service definitions are written.
	UnitPath  = "/etc/systemd/system/mayak.service"
	PlistPath = "/Library/LaunchDaemons/app.mayak.server.plist"
	// MacUser: the macOS account (system accounts start with "_").
	MacUser = "_mayak"
)

// systemdQuote quotes one word of ExecStart: double quotes around anything
// with a space or a special character, % doubled (systemd specifiers).
func systemdQuote(s string) string {
	s = strings.ReplaceAll(s, "%", "%%")
	if s != "" && !strings.ContainsAny(s, " \t\"'\\$;") {
		return s
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "$$")
	return `"` + r.Replace(s) + `"`
}

// SystemdUnit is mayak.service: exe started with args as user, writing only dataDir.
// lowPort: a port below 1024 is to be bound (CAP_NET_BIND_SERVICE kept).
func SystemdUnit(exe string, args []string, dataDir, user string, lowPort bool) string {
	words := []string{systemdQuote(exe)}
	for _, a := range args {
		words = append(words, systemdQuote(a))
	}
	caps := "CapabilityBoundingSet=\nAmbientCapabilities=\n"
	if lowPort {
		caps = "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"
	}
	return fmt.Sprintf(`# Written by "mayak service install"; "mayak service uninstall" removes it.
[Unit]
Description=Mayak - MikroTik fleet manager
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%[1]s
Group=%[1]s
ExecStart=%[2]s
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
UMask=0077
# the sandbox: only the data folder is writable
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
ReadWritePaths=%[3]s
%[4]s
[Install]
WantedBy=multi-user.target
`, user, strings.Join(words, " "), systemdQuote(dataDir), caps)
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}

// LaunchdPlist is the launchd job: exe with args as user, kept alive,
// logging to logDir.
func LaunchdPlist(exe string, args []string, logDir, user string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Written by "mayak service install"; "mayak service uninstall" removes it. -->
<plist version="1.0">
<dict>
  <key>Label</key><string>` + Label + `</string>
  <key>ProgramArguments</key>
  <array>
`)
	for _, a := range append([]string{exe}, args...) {
		b.WriteString("    <string>" + xmlEscape(a) + "</string>\n")
	}
	b.WriteString(`  </array>
  <key>UserName</key><string>` + xmlEscape(user) + `</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>` + xmlEscape(logDir+"/mayak.log") + `</string>
  <key>StandardErrorPath</key><string>` + xmlEscape(logDir+"/mayak.log") + `</string>
</dict>
</plist>
`)
	return b.String()
}

// unitCommand reads a unit back: the words of ExecStart without the program,
// and the Environment settings, the last one first (systemd takes the last).
func unitCommand(text string) (args, env []string) {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(name) {
		case "ExecStart":
			if words := systemdWords(value); len(words) > 0 { // "ExecStart=" alone clears the one before
				args = words[1:]
			}
		case "Environment":
			for _, w := range systemdWords(value) {
				env = append([]string{w}, env...)
			}
		}
	}
	return args, env
}

// systemdWords splits a line as systemd does: at blanks outside quotes, \x
// and doubled % and $ undone (the other way round: systemdQuote).
func systemdWords(s string) []string {
	var words []string
	var w strings.Builder
	var quote rune
	in, escaped := false, false
	var before rune // the first of a doubled % or $
	for _, c := range s {
		switch {
		case escaped:
			w.WriteRune(c)
			escaped = false
			continue
		case c == before: // the second one
			before = 0
			continue
		}
		before = 0
		switch {
		case c == '\\':
			escaped, in = true, true
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote, in = c, true
		case quote == 0 && (c == ' ' || c == '\t' || c == '\r'):
			if in {
				words = append(words, w.String())
				w.Reset()
				in = false
			}
		default:
			if c == '%' || c == '$' {
				before = c
			}
			w.WriteRune(c)
			in = true
		}
	}
	if in {
		words = append(words, w.String())
	}
	return words
}

// plistCommand reads a launchd job back: ProgramArguments without the
// program, and EnvironmentVariables as NAME=value.
func plistCommand(text string) (args, env []string) {
	d := xml.NewDecoder(strings.NewReader(text))
	var section, name, data string // section: the key whose array or dict is open
	depth := 0
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch x := tok.(type) {
		case xml.StartElement:
			data = ""
			if x.Name.Local == "array" || x.Name.Local == "dict" {
				if depth++; depth == 2 {
					section, name = name, ""
				}
			}
		case xml.CharData:
			data += string(x)
		case xml.EndElement:
			switch x.Name.Local {
			case "array", "dict":
				if depth--; depth == 1 {
					section, name = "", ""
				}
			case "key":
				name = data
			case "string":
				switch {
				case depth == 2 && section == "ProgramArguments":
					args = append(args, data)
				case depth == 2 && section == "EnvironmentVariables":
					env = append(env, name+"="+data)
				}
			}
		}
	}
	if len(args) > 0 {
		args = args[1:]
	}
	return args, env
}
