package ops

// Templates (SPEC M6.5): validation, the warnings about commands that remove,
// disable, reset or reboot, and the command a template runs as.

import (
	"fmt"
	"regexp"
	"strings"

	"mayak/internal/routeros"
)

// Template is what a user writes; the store adds ids and authors.
type Template struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"` // "commands" or "script"
	Description string `json:"description"`
	Body        string `json:"body"`
	ScriptName  string `json:"scriptName"`
}

const (
	maxTemplateBody = 32 << 10
	maxTemplateName = 64
)

var scriptNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Check normalises a template and says what is wrong with it.
func (t *Template) Check() error {
	t.Name = strings.TrimSpace(t.Name)
	t.Description = strings.TrimSpace(t.Description)
	t.ScriptName = strings.TrimSpace(t.ScriptName)
	t.Body = strings.TrimRight(strings.ReplaceAll(t.Body, "\r\n", "\n"), " \n")
	switch {
	case t.Name == "" || len(t.Name) > maxTemplateName || strings.ContainsAny(t.Name, "\r\n\t"):
		return fmt.Errorf("a name of up to %d characters on one line", maxTemplateName)
	case t.Kind != "commands" && t.Kind != "script":
		return fmt.Errorf("kind: commands or script")
	case strings.TrimSpace(t.Body) == "":
		return fmt.Errorf("the template is empty")
	case len(t.Body) > maxTemplateBody || strings.ContainsRune(t.Body, 0):
		return fmt.Errorf("the template is longer than 32 KB or is not text")
	case len(t.Description) > 500:
		return fmt.Errorf("a description of up to 500 characters")
	case t.Kind == "script" && !scriptNameRe.MatchString(t.ScriptName):
		return fmt.Errorf("script name: letters, digits, _ . - (up to 64, starting with a letter or digit)")
	}
	if t.Kind == "commands" {
		t.ScriptName = ""
	}
	return nil
}

// destructive is looked for in a statement as Warnings writes it: its menu
// in front, words apart by one space ("/ip service set www port=81").
var destructive = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?i)\breset-configuration\b`), "resets the whole configuration"},
	{regexp.MustCompile(`(?i)/system (reboot|shutdown)\b`), "reboots or shuts the router down"},
	{regexp.MustCompile(`(?i)/system backup load\b`), "replaces the whole configuration with a backup and reboots"},
	{regexp.MustCompile(`(?i)/import\b`), "runs every command of a file"},
	{regexp.MustCompile(`(?i)/tool fetch\b`), "downloads a file to the router or sends data out of it"},
	{regexp.MustCompile(`(?i)/system package (uninstall|downgrade|update install)|/system routerboard upgrade`), "changes installed software or firmware"},
	{regexp.MustCompile(`(?i)/system device-mode update\b`), "changes the device mode: it waits for a button or a power cut at the router"},
	{regexp.MustCompile(`(?i)(^|\s)remove(\s|$)|\bremove \[`), "removes items"},
	{regexp.MustCompile(`(?i)(^|\s)disable(\s|$)|\bdisabled=(yes|true)\b`), "disables something (an interface, a service, a rule…)"},
	{regexp.MustCompile(`(?i)/user (set|remove|group)|\bpassword=`), "changes accounts or passwords"},
	{regexp.MustCompile(`(?i)/ip service\b.*\b(set|disable|port=|address=|available-from=)`), "changes how the router is reached (IP services)"},
	{regexp.MustCompile(`(?i)\baction=(drop|reject|tarpit)\b`), "adds or changes a rule that drops traffic — it may cut you off"},
	{regexp.MustCompile(`(?i)/ip (address|route)\b.*\b(set|remove|disable)\b|/interface bridge .*\bvlan-filtering=|/interface bridge port (add|set|remove|disable)\b|/ip dhcp-client (release|renew|set|remove|disable)\b`),
		"changes addressing, routing or VLAN filtering"},
}

var (
	// slashPath: "/ip/service/set", the other way RouterOS 7 writes a path. Not
	// after "=" or a word: file=/flash/x and 10.0.0.0/24 are no commands.
	slashPath = regexp.MustCompile(`(^|[\s\[({"])((?:/[A-Za-z0-9-]+)+)`)
	menuOnly  = regexp.MustCompile(`^(/[A-Za-z0-9-]+(?: [A-Za-z0-9-]+)*)$`)
	verb      = regexp.MustCompile(`(?i) (add|set|remove|enable|disable|print|get|find|export|edit|move|unset|comment|reboot|shutdown|run|install|upgrade|downgrade|uninstall|release|renew|load|save|reset|reset-configuration|check-for-updates|update|monitor)$|^/(import|export|ping|quit)$`)
)

// Warnings: what in the text may cut a router off or lose data, by line. It
// reads both ways of writing a path ("/ip service set", "/ip/service/set")
// and a menu on a line of its own with its commands after it (writes audit
// W6). It is a help for the one who confirms, not a guard: a command can
// always be written so that no reading of the text finds it.
func Warnings(body string) []string {
	var out []string
	menu := ""
	for i, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		told := map[string]bool{}
		for _, st := range strings.FieldsFunc(l, func(r rune) bool { return r == ';' || r == '{' || r == '}' }) {
			st = strings.Join(strings.Fields(st), " ")
			st = slashPath.ReplaceAllStringFunc(st, func(m string) string {
				at := strings.IndexByte(m, '/')
				return m[:at+1] + strings.ReplaceAll(m[at+1:], "/", " ")
			})
			switch {
			case st == "":
				continue
			case st == "/":
				menu = ""
			case menuOnly.MatchString(st) && !verb.MatchString(st):
				menu = st
			case menu != "" && st[0] != '/' && st[0] != ':':
				st = menu + " " + st
			}
			for _, d := range destructive {
				if !told[d.what] && d.re.MatchString(st) {
					told[d.what] = true
					out = append(out, fmt.Sprintf("line %d %s", i+1, d.what))
				}
			}
		}
	}
	return out
}

// Command: what a template runs as. Commands run as written (several lines
// as one script); a script template is deployed to /system script, checked,
// and — with run — run once. Tabs become 4 spaces: RouterOS stores them so,
// and the check after the deploy compares the stored source.
func (t Template) Command(replace, run bool) string {
	if t.Kind == "script" {
		return routeros.DeployScript(t.ScriptName, strings.ReplaceAll(t.Body, "\t", "    "), replace, run)
	}
	return t.Body
}
