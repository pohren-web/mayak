package unixsvc

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// Options of an install: the command line (as given to `service install`)
// and the folders the service writes.
type Options struct {
	Args    []string
	DataDir string
	LogDir  string // macOS: where launchd writes its output (Linux: the journal)
}

// lowPort: a port below 1024 among the command line's port flags.
func lowPort(args []string) bool {
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "--port", "--https-port", "--syslog-port":
			if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 && n < 1024 {
				return true
			}
		}
	}
	return false
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
