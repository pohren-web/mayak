package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"

	"mayak/internal/app"
	"mayak/internal/auth"
	"mayak/internal/config"
	"mayak/internal/fullcopy"
	"mayak/internal/seed"
	"mayak/internal/store"
)

// cliError: a refusal for the operator — message on stderr, exit code 1.
type cliError struct{ msg string }

func (e *cliError) Error() string { return e.msg }

// backupCommand: `mayak backup --to FILE [--full] [--data-dir DIR]` (SPEC
// M7.10) - a checked copy of mayak.db while the server keeps running; prints
// the copy as one JSON line. Only the database: the secrets file stays out (it
// is kept apart from copies), the rest of the data folder is plain files.
// --full: the database with its key, sealed with a password (queue 93).
func backupCommand(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	to := fs.String("to", "", "file to write the copy to (must not exist)")
	full := fs.Bool("full", false, "with the key of the stored passwords, sealed with a password")
	stdin := fs.Bool("password-stdin", false, "with --full: read the password of the copy from stdin instead of asking")
	dataDir := fs.String("data-dir", "", dataDirHelp)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *to == "" || fs.NArg() > 0 || *stdin && !*full {
		return &cliError{"backup: usage: mayak backup --to FILE [--full [--password-stdin]] [--data-dir DIR]"}
	}
	dir, err := serverDB("backup", *dataDir)
	if err != nil {
		return err
	}
	info, err := store.CopyInfo{}, error(nil)
	if *full {
		info, err = fullBackup(dir, *to, *stdin)
	} else {
		info, err = store.BackupTo(filepath.Join(dir, "mayak.db"), *to)
	}
	if err != nil {
		return &cliError{"backup: " + err.Error()}
	}
	out, _ := json.Marshal(info)
	fmt.Println(string(out))
	return nil
}

func fullBackup(dir, to string, stdin bool) (info store.CopyInfo, err error) {
	if _, err := os.Lstat(to); err == nil {
		return info, fmt.Errorf("%s exists already", to)
	}
	key, err := config.ExistingKey(dir)
	if err != nil {
		return info, err
	}
	if key == nil {
		return info, fmt.Errorf("there is no key in %s: a server that takes it from ENCRYPTION_KEY needs that variable here too", dir)
	}
	password, err := copyPassword(stdin, true)
	if err != nil {
		return info, err
	}
	if n := utf8.RuneCountInString(password); n < 12 || n > 256 {
		return info, errors.New("the password of the copy needs 12 to 256 characters: it is all that protects the router passwords in the file")
	}
	k, err := fullcopy.NewKey(password)
	if err != nil {
		return info, err
	}
	temp, err := fullcopy.Temp(dir)
	if err != nil {
		return info, err
	}
	defer os.RemoveAll(temp)
	n, err := fullcopy.Make(to, temp, filepath.Join(dir, "mayak.db"), k, fullcopy.About(key, nil))
	return store.CopyInfo{File: to, Bytes: n, Schema: store.Schema()}, err
}

// copyPassword of a full copy: a line of stdin, or typed without showing.
func copyPassword(stdin, twice bool) (string, error) {
	if stdin {
		return readPasswordStdin()
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("a full copy needs its password: run this in a terminal, or pipe it in with --password-stdin")
	}
	ask := func(what string) (string, error) {
		fmt.Fprint(os.Stderr, what)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	p, err := ask("Password of the copy: ")
	if err != nil || !twice {
		return p, err
	}
	if again, err := ask("Again: "); err != nil || again != p {
		return "", errors.Join(err, errors.New("the two differ"))
	}
	return p, nil
}

const dataDirHelp = "data directory of the server (default: DATA_DIR, else the installed service's, else the default of mayak serve)"

// withStore runs fn on the database of the server on this computer (see
// serverDB) - never on a new one.
func withStore(verb, dataDir string, fn func(context.Context, *config.Config) error) error {
	dir, err := serverDB(verb, dataDir)
	if err != nil {
		return err
	}
	os.Setenv("DATA_DIR", dir)
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return fn(context.Background(), cfg)
}

// onlyDataDir reads the arguments of a command that takes --data-dir only.
func onlyDataDir(verb string, args []string) (string, error) {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", dataDirHelp)
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() > 0 { // "reset-admin ivan" must not reset admin
		return "", &cliError{fmt.Sprintf("%s: unexpected %q; usage: mayak %s [--data-dir DIR]", verb, fs.Arg(0), verb)}
	}
	return *dataDir, nil
}

func resetAdmin(args []string) error {
	dir, err := onlyDataDir("reset-admin", args)
	if err != nil {
		return err
	}
	return withStore("reset-admin", dir, func(ctx context.Context, cfg *config.Config) error {
		st, err := app.Open(cfg)
		if err != nil {
			return err
		}
		defer st.DB.Close()
		if err := seed.ResetAdmin(ctx, st.DB); err != nil {
			return err
		}
		fmt.Println("Database:", cfg.DBPath)
		fmt.Println(`The "admin" password is now "admin". Sign in and change it right away.`)
		return nil
	})
}

func seedDemo(args []string) error {
	dir, err := onlyDataDir("seed-demo", args)
	if err != nil {
		return err
	}
	return withStore("seed-demo", dir, func(ctx context.Context, cfg *config.Config) error {
		st, err := app.Open(cfg)
		if err != nil {
			return err
		}
		defer st.DB.Close()
		added, err := seed.SeedDemo(ctx, st.DB, st.Box)
		if err != nil {
			return err
		}
		if added {
			fmt.Println("Demo fleet added.")
		} else {
			fmt.Println("Fleet is not empty — demo not added.")
		}
		return nil
	})
}

type userArgs struct {
	positional              []string
	role, fullName          string
	dataDir                 string
	sites                   []string
	passwordStdin, allSites bool
}

func parseUserArgs(args []string) (userArgs, error) {
	var a userArgs
	value := func(i *int, name string) (string, error) {
		if *i+1 >= len(args) {
			return "", &cliError{name + " needs a value"}
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, inline, hasInline := strings.Cut(arg, "=")
		get := func() (string, error) {
			if hasInline {
				return inline, nil
			}
			return value(&i, name)
		}
		var err error
		switch name {
		case "--role":
			a.role, err = get()
		case "--site":
			var s string
			s, err = get()
			a.sites = append(a.sites, s)
		case "--full-name":
			a.fullName, err = get()
		case "--data-dir":
			a.dataDir, err = get()
		case "--password-stdin":
			a.passwordStdin = true
		case "--all":
			a.allSites = true
		default:
			if strings.HasPrefix(arg, "-") {
				return a, &cliError{fmt.Sprintf("unknown option %s (passwords are read with --password-stdin only)", name)}
			}
			a.positional = append(a.positional, arg)
		}
		if err != nil {
			return a, err
		}
	}
	return a, nil
}

func readPasswordStdin() (string, error) {
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		return "", &cliError{"--password-stdin: pipe the password in, e.g.  echo secret | mayak user add ..."}
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", &cliError{"--password-stdin: no password on stdin"}
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// userCommand implements `mayak user add|set-scope` (same contract as v0.2.0:
// one JSON line on stdout; the tests create their accounts with it).
func userCommand(args []string) error {
	if len(args) == 0 {
		return &cliError{"user: expected add or set-scope (see mayak --help)"}
	}
	a, err := parseUserArgs(args[1:])
	if err != nil {
		return err
	}
	name := ""
	if len(a.positional) > 0 {
		name = a.positional[0]
	}
	return withStore("user "+args[0], a.dataDir, func(ctx context.Context, cfg *config.Config) error {
		var res *seed.UserResult
		switch args[0] {
		case "add":
			if name == "" {
				return &cliError{"user add: missing <name>"}
			}
			if !auth.ValidRole(a.role) {
				return &cliError{"--role must be one of: viewer, operator, admin, superadmin"}
			}
			if a.role == "superadmin" && len(a.sites) > 0 {
				return &cliError{"a superadmin is always unrestricted; drop --site"}
			}
			if !a.passwordStdin {
				return &cliError{"user add: --password-stdin is required (passwords are never taken from the command line)"}
			}
			pw, err := readPasswordStdin()
			if err != nil {
				return err
			}
			st, err := app.Open(cfg)
			if err != nil {
				return err
			}
			defer st.DB.Close()
			res, err = seed.AddUser(ctx, st.DB, name, a.role, a.fullName, pw, a.sites)
			if err != nil {
				return asCLI(err)
			}
		case "set-scope":
			st, err := app.Open(cfg)
			if err != nil {
				return err
			}
			defer st.DB.Close()
			res, err = seed.SetScope(ctx, st.DB, name, a.allSites, a.sites)
			if err != nil {
				return asCLI(err)
			}
		default:
			return &cliError{fmt.Sprintf("unknown command \"user %s\" (see mayak --help)", args[0])}
		}
		out, _ := json.Marshal(res)
		fmt.Println(string(out))
		return nil
	})
}

func asCLI(err error) error {
	var ue *seed.UserError
	if errors.As(err, &ue) {
		return &cliError{ue.Msg}
	}
	return err
}
