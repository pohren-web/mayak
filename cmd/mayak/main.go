// Command mayak is the Mayak server (Go backend, docs/adr/0001).
//
//	mayak                          start the web server
//	mayak serve [--host ADDR] [--port N] [--https-port N] [--provider mock|live] [--data-dir DIR]
//	mayak service install [--host ADDR] [--port N] [--https-port N] [--provider mock|live]   (Windows as Administrator; Linux systemd / macOS launchd as root)
//	mayak service uninstall|start|stop
//	mayak --version | --help
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mayak/internal/app"
	"mayak/internal/config"
	"mayak/internal/fullcopy"
	"mayak/internal/logfile"
	"mayak/internal/unixsvc"
	"mayak/internal/winsvc"
)

const usage = `%s %s — self-hosted MikroTik fleet manager

Usage:
  mayak                          start the web server (default)
  mayak serve [--host ADDR] [--port N] [--https-port N [--http-redirect] [--hsts]] [--syslog-host ADDR] [--syslog-port N]
             [--allowed-hosts NAMES] [--trusted-proxies ADDRS] [--provider mock|live] [--data-dir DIR] [--seed-demo] [--read-only]
  mayak reset-admin [--data-dir DIR]
                                set the "admin" account's password to "admin", remove its two-factor sign-in and passkeys
  mayak seed-demo [--data-dir DIR]
                                add demo sites/devices to an empty fleet
  mayak user add <name> --role <role> [--site <site>]... [--full-name <text>] --password-stdin [--data-dir DIR]
  mayak user set-scope <name> (--site <site>... | --all) [--data-dir DIR]
                                accounts; the password is read from stdin, never the command line
  mayak service install [same flags as serve]
                                Windows service under NT SERVICE\Mayak (run as Administrator);
                                Linux: systemd unit as user mayak, data /var/lib/mayak (sudo);
                                macOS: launchd job as user _mayak (sudo)
  mayak service uninstall|start|stop
  mayak backup --to FILE [--full [--password-stdin]] [--data-dir DIR]
                                a checked copy of the database while the server keeps running
                                (the secrets file is not copied: keep it apart); --full: with its key,
                                sealed with a password asked for: all that another computer needs
  mayak restore FILE [--check] [--password-stdin] [--data-dir DIR]
                                put a copy back, a full one or one of the database (stop the server
                                first; the database in use is kept aside); --check only checks the
                                copy and that the key opens it
  mayak --version | --help

reset-admin, seed-demo, user, backup and restore work on the database of the server on
this computer: --data-dir, else DATA_DIR, else the data folder of the
installed service, else the default of "mayak serve". They never make a new one.

Settings come from environment variables (PORT, HOST, DATA_DIR, MAYAK_PROVIDER,
MONITOR_INTERVAL_MS, HTTPS_PORT, ...); serve flags fill in variables that are
not set. --host is the address the web UI listens on (default 0.0.0.0 = every
interface; 127.0.0.1 = this computer only); the syslog receiver listens on
--syslog-host (SYSLOG_HOST), by default the same address — e.g. --host
127.0.0.1 --syslog-host 0.0.0.0 keeps the web UI on this computer and takes
the routers' logs from the network. The web UI answers to IP addresses,
localhost, this computer's name and the HTTPS certificate's names; other
host names only when listed in --allowed-hosts (ALLOWED_HOSTS, e.g.
mayak.example.com,.corp.example; "*" = any). HTTPS: your own certificate as DATA_DIR/tls/server.crt + server.key,
otherwise a self-signed one is made in DATA_DIR/tls.
`

func main() {
	args := os.Args[1:]
	verb := ""
	if len(args) > 0 {
		verb = args[0]
	}
	switch verb {
	case "--version", "-v":
		fmt.Println(config.AppName, config.Version)
	case "--help", "-h", "/?":
		fmt.Printf(usage, config.AppName, config.Version)
	case "service":
		exit(serviceCommand(args[1:]))
	case "user":
		exit(userCommand(args[1:]))
	case "reset-admin":
		exit(resetAdmin(args[1:]))
	case "seed-demo":
		exit(seedDemo(args[1:]))
	case "backup":
		exit(backupCommand(args[1:]))
	case "restore":
		exit(restoreCommand(args[1:]))
	case "serve":
		exit(serve(args[1:]))
	case "":
		exit(serve(nil))
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (see mayak --help)\n", verb)
		os.Exit(2)
	}
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type serveFlags struct {
	host, syslogHost   string
	allowedHosts       string
	trustedProxies     string
	port, httpsPort    int
	syslogPort         int
	httpRedirect, hsts bool
	provider           string
	dataDir            string
	seedDemo           bool
	readOnly           bool
}

func parseServeFlags(name string, args []string) (serveFlags, error) {
	var f serveFlags
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&f.host, "host", "", "address to listen on: 0.0.0.0 = every interface (default), 127.0.0.1 = this computer only")
	fs.IntVar(&f.port, "port", 0, "TCP port for the web UI")
	fs.IntVar(&f.httpsPort, "https-port", 0, "TCP port for HTTPS (0 = off)")
	fs.StringVar(&f.syslogHost, "syslog-host", "", "address the syslog receiver listens on (default: the same as --host)")
	fs.StringVar(&f.allowedHosts, "allowed-hosts", "", "host names the web UI answers to besides addresses, localhost, this computer's name and the certificate's (comma-separated; * = any)")
	fs.StringVar(&f.trustedProxies, "trusted-proxies", "", "addresses or networks of reverse proxies in front of Mayak whose X-Forwarded-For/-Proto/-Host are believed (comma-separated)")
	fs.IntVar(&f.syslogPort, "syslog-port", -1, "UDP and TCP port of the syslog receiver (0 = off; default 5514)")
	fs.BoolVar(&f.httpRedirect, "http-redirect", false, "redirect plain HTTP to HTTPS")
	fs.BoolVar(&f.hsts, "hsts", false, "send HSTS on HTTPS (only with a certificate browsers trust)")
	fs.StringVar(&f.provider, "provider", "", "mock or live")
	fs.StringVar(&f.dataDir, "data-dir", "", "data directory")
	fs.BoolVar(&f.seedDemo, "seed-demo", false, "fill an empty fleet with the 12 simulated demo devices")
	fs.BoolVar(&f.readOnly, "read-only", false, "never change a router: no commands, upgrades, service changes, reboots or blocking")
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	// An address that does not parse would only fail at listen time - for a
	// service, after the installer has finished (attack review A2).
	var err error
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name != "host" && fl.Name != "syslog-host" || err != nil {
			return
		}
		v := fl.Value.String()
		if a, perr := netip.ParseAddr(v); perr != nil || a.Zone() != "" {
			err = fmt.Errorf("--%s %q: expected an IP address, e.g. 127.0.0.1 (this computer only) or 0.0.0.0 (every interface)", fl.Name, v)
		}
	})
	if err == nil && f.trustedProxies != "" {
		if _, perr := config.ParseTrustedProxies(f.trustedProxies); perr != nil {
			err = fmt.Errorf("--trusted-proxies %q: %v", f.trustedProxies, perr)
		}
	}
	if err == nil && f.allowedHosts != "" {
		if _, perr := config.ParseAllowedHosts(f.allowedHosts); perr != nil {
			err = fmt.Errorf("--allowed-hosts %q: %v", f.allowedHosts, perr)
		}
	}
	return f, err
}

// check: env wins over a flag everywhere but here. --read-only is a promise
// that nothing is written to a router; an environment that says READ_ONLY=false
// (on Windows: a value in the service's registry key, next to a command line
// that still shows --read-only) must not take it back silently. The stricter
// one cannot simply win either - somebody meant the other - so the server does
// not start and says which two disagree (attack review A13).
func (f serveFlags) check() error {
	if v := os.Getenv("READ_ONLY"); f.readOnly && v != "" && v != "true" {
		return fmt.Errorf("--read-only is given, but the environment has READ_ONLY=%s: they disagree, and the server will not guess. "+
			"Remove READ_ONLY from the environment (a Windows service: the Environment value of its registry key), or drop --read-only (the Windows installer: -AllowWrites) if routers may be changed", v)
	}
	return nil
}

// apply fills environment variables the operator did not set: env always wins
// (but see check).
func (f serveFlags) apply() {
	set := func(k, v string) {
		if v != "" && os.Getenv(k) == "" {
			os.Setenv(k, v)
		}
	}
	set("HOST", f.host)
	set("SYSLOG_HOST", f.syslogHost)
	set("ALLOWED_HOSTS", f.allowedHosts)
	set("TRUSTED_PROXIES", f.trustedProxies)
	if f.port != 0 {
		set("PORT", strconv.Itoa(f.port))
	}
	if f.httpsPort != 0 {
		set("HTTPS_PORT", strconv.Itoa(f.httpsPort))
	}
	if f.syslogPort >= 0 {
		set("SYSLOG_PORT", strconv.Itoa(f.syslogPort))
	}
	if f.httpRedirect {
		set("HTTP_REDIRECT", "true")
	}
	if f.hsts {
		set("HTTPS_HSTS", "true")
	}
	set("MAYAK_PROVIDER", f.provider)
	set("DATA_DIR", f.dataDir)
	if f.seedDemo {
		set("SEED_DEMO", "true")
	}
	if f.readOnly {
		set("READ_ONLY", "true")
	}
}

// setupLogging: the level starts from LOG_LEVEL; the Settings page may change
// it later (config.LogLevel).
func setupLogging(w io.Writer) {
	level := slog.LevelInfo
	switch strings.ToLower(os.Getenv("LOG_LEVEL")) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	config.LogLevel.Set(level)
	slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: config.LogLevel})))
}

func serve(args []string) error {
	f, err := parseServeFlags("serve", args)
	if err != nil {
		return err
	}
	bad := f.check()
	f.apply()
	if winsvc.IsService() {
		return runAsService(bad) // told in the service's log and to the SCM
	}
	if bad != nil {
		return bad
	}
	setupLogging(os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServer(ctx)
}

// runServer: a copy made ready to be put back takes its place first, before
// anything of the data folder is read; the server that made it ready ends
// with app.ErrRestart, and everything starts anew in the same process.
func runServer(ctx context.Context) error {
	for {
		dir, err := config.DataDir()
		if err != nil {
			return err
		}
		// what the last requests still hold of the database is let go by then
		restored, err := fullcopy.Finish(dir, 30*time.Second)
		if err != nil {
			return err
		}
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		if err := app.Run(ctx, cfg, restored); !errors.Is(err, app.ErrRestart) || ctx.Err() != nil {
			return err
		}
	}
}

// Under the Service Control Manager there is no console: log to mayak.log in
// config.LogDir, a new file every 10 MB, the last five kept (audit D21).
// runAsService: bad is what already forbids the start (serveFlags.check).
func runAsService(bad error) error {
	dataDir, err := config.DataDir()
	if bad != nil {
		err = bad
	}
	if dataDir == "" {
		dataDir = filepath.Join(os.Getenv("ProgramData"), config.AppName, "data")
	}
	logDir := config.LogDir(dataDir)
	os.MkdirAll(logDir, 0o700)
	logFile, ferr := logfile.Open(filepath.Join(logDir, "mayak.log"), 10<<20, 5)
	if ferr == nil {
		defer logFile.Close()
		setupLogging(logFile)
	}
	if err != nil {
		// Still talk to the SCM, so the failure is reported (and the recovery
		// actions apply) instead of a "did not respond" timeout.
		slog.Error("configuration", "err", err)
		return winsvc.RunService(func(context.Context) error { return err })
	}
	return winsvc.RunService(func(ctx context.Context) error {
		err := runServer(ctx)
		if err != nil {
			slog.Error("stopped", "err", err)
		}
		return err
	})
}

// serviceArgs is the command line the Windows service starts with: every
// setting given to `service install`, so that `sc qc Mayak` shows them and an
// upgrade that re-creates the service does not depend on hand-made registry
// values (attack review A2). dataDir must already be absolute.
func (f serveFlags) serviceArgs() []string {
	svcArgs := []string{"serve"}
	if f.host != "" {
		svcArgs = append(svcArgs, "--host", f.host)
	}
	if f.port != 0 {
		svcArgs = append(svcArgs, "--port", strconv.Itoa(f.port))
	}
	if f.httpsPort != 0 {
		svcArgs = append(svcArgs, "--https-port", strconv.Itoa(f.httpsPort))
	}
	if f.syslogHost != "" {
		svcArgs = append(svcArgs, "--syslog-host", f.syslogHost)
	}
	if f.syslogPort >= 0 {
		svcArgs = append(svcArgs, "--syslog-port", strconv.Itoa(f.syslogPort))
	}
	if f.allowedHosts != "" {
		svcArgs = append(svcArgs, "--allowed-hosts", f.allowedHosts)
	}
	if f.trustedProxies != "" {
		svcArgs = append(svcArgs, "--trusted-proxies", f.trustedProxies)
	}
	if f.httpRedirect {
		svcArgs = append(svcArgs, "--http-redirect")
	}
	if f.hsts {
		svcArgs = append(svcArgs, "--hsts")
	}
	if f.provider != "" {
		svcArgs = append(svcArgs, "--provider", f.provider)
	}
	if f.seedDemo {
		svcArgs = append(svcArgs, "--seed-demo")
	}
	if f.readOnly {
		svcArgs = append(svcArgs, "--read-only")
	}
	if f.dataDir != "" {
		svcArgs = append(svcArgs, "--data-dir", f.dataDir)
	}
	return svcArgs
}

func serviceCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("service: expected install, uninstall, start or stop")
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		return unixServiceCommand(args)
	}
	switch args[0] {
	case "install":
		f, err := parseServeFlags("service install", args[1:])
		if err != nil {
			return err
		}
		dataDir := filepath.Join(os.Getenv("ProgramData"), config.AppName, "data")
		if f.dataDir != "" {
			if dataDir, err = filepath.Abs(f.dataDir); err != nil {
				return err
			}
			f.dataDir = dataDir
		}
		svcArgs := f.serviceArgs()
		if err := winsvc.Install(winsvc.InstallOptions{
			Args: svcArgs, DataDir: dataDir, LogDir: config.LogDir(dataDir),
		}); err != nil {
			return err
		}
		fmt.Println("service installed:", winsvc.Name, "as", winsvc.Account)
		return nil
	case "uninstall":
		return winsvc.Uninstall()
	case "start":
		return winsvc.Start()
	case "stop":
		return winsvc.Stop()
	}
	return fmt.Errorf("service: unknown action %q", args[0])
}

// unixServiceCommand: systemd (Linux) or launchd (macOS), SPEC M0.2. The same
// flags as on Windows; the data folder defaults to the system's place.
func unixServiceCommand(args []string) error {
	switch args[0] {
	case "install":
		f, err := parseServeFlags("service install", args[1:])
		if err != nil {
			return err
		}
		dataDir := unixsvc.DefaultDataDir()
		if f.dataDir != "" {
			if dataDir, err = filepath.Abs(f.dataDir); err != nil {
				return err
			}
		}
		f.dataDir = dataDir
		return unixsvc.Install(unixsvc.Options{Args: f.serviceArgs(), DataDir: dataDir})
	case "uninstall":
		return unixsvc.Uninstall()
	case "start":
		return unixsvc.Start()
	case "stop":
		return unixsvc.Stop()
	}
	return fmt.Errorf("service: unknown action %q", args[0])
}
