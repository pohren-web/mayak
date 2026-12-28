// Package app wires config, store, auth, poller and the HTTP server together
// and runs until the context is cancelled (Ctrl+C, SIGTERM or a service stop).
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"time"

	mayak "mayak"
	"mayak/internal/alerts"
	"mayak/internal/api"
	"mayak/internal/auth"
	"mayak/internal/backup"
	"mayak/internal/certs"
	"mayak/internal/config"
	"mayak/internal/cves"
	"mayak/internal/dbcopy"
	"mayak/internal/fleet"
	"mayak/internal/fullcopy"
	"mayak/internal/geoip"
	"mayak/internal/guard"
	"mayak/internal/ids"
	"mayak/internal/logrules"
	"mayak/internal/mapread"
	"mayak/internal/notify"
	"mayak/internal/ops"
	"mayak/internal/poller"
	"mayak/internal/routeros"
	"mayak/internal/scan"
	"mayak/internal/secret"
	"mayak/internal/seed"
	"mayak/internal/selfupdate"
	"mayak/internal/store"
	"mayak/internal/syslog"
	"mayak/internal/updates"
	"mayak/internal/vpnwatch"
)

// Open opens the database and the data layer (shared with the CLI verbs).
func Open(cfg *config.Config) (*fleet.Store, error) {
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("database %s: %w", cfg.DBPath, err)
	}
	box, err := secret.New(cfg.EncryptionKey)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &fleet.Store{DB: db, Box: box, DefaultSSHPort: cfg.DefaultSSHPort, DefaultAPIPort: cfg.DefaultAPIPort}, nil
}

// keepCopies: how many of the copies made before a migration stay.
const keepCopies = 3

// ErrRestart: Run ended because a restore wants the server started again
// (fullcopy.Finish, then Run anew).
var ErrRestart = errors.New("the server starts again to put a copy back")

// Run the server. restored: what became of a restore just before this start
// (nil: there was none).
func Run(ctx context.Context, cfg *config.Config, restored *fullcopy.Outcome) error {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(200) // measured with 1,000 devices: a seventh less of the processor for 12 MB (PERF-5)
	}
	st, err := Open(cfg)
	if err != nil {
		return err
	}
	defer st.DB.Close()
	ctx, end := context.WithCancel(ctx) // everything ends with this call: another one may follow in this process
	defer end()
	restorer := &fullcopy.Service{DataDir: cfg.DataDir, Last: restored, Began: time.Now()} // queue 93
	if restored != nil && restored.Err != nil {
		st.Log(ctx, nil, "db-restore", restored.Name, "asked for by "+restored.By+", failed, everything is as it was: "+restored.Err.Error())
	}
	if err := fullcopy.ClearTemp(cfg.DataDir); err != nil {
		slog.Warn("leftovers of a full copy not removed", "err", err)
	}

	// the database opened, migrated: only now older copies may go (audit D21)
	if gone, err := store.PruneCopies(cfg.DBPath, keepCopies); err != nil {
		slog.Warn("old copies of the database not deleted", "err", err)
	} else if len(gone) > 0 {
		slog.Info("old copies of the database deleted, the newest kept", "deleted", len(gone), "kept", keepCopies)
	}
	if n, err := st.EncryptLegacyCommunities(ctx); err != nil {
		return err
	} else if n > 0 {
		slog.Info("encrypted SNMP communities stored in clear by v0.2.0", "count", n)
	}
	if cfg.AutoSeedAdmin {
		created, err := seed.EnsureAdmin(ctx, st.DB)
		if err != nil {
			return err
		}
		if created {
			slog.Warn("created default account admin / admin — change the password after the first sign-in")
		}
	}
	if flagged, err := seed.FlagDefaultPasswords(ctx, st.DB); err != nil {
		return err
	} else if flagged {
		slog.Warn("the admin account still uses the default password: it must be changed at the next sign-in")
	}
	if cfg.SeedDemo {
		if added, err := seed.SeedDemo(ctx, st.DB, st.Box); err != nil {
			return err
		} else if added {
			slog.Info("seeded 4 demo sites and 12 demo devices")
		}
	}

	if n, decided, err := st.DecideWrites(ctx, cfg.ReadOnly); err != nil { // queue 138, once after migration 0095
		return fmt.Errorf("the routers Mayak may write to: %w", err)
	} else if decided {
		slog.Info("the routers Mayak may write to are chosen one by one now (Devices, Writing to routers)", "marked", n, "read-only installation", cfg.ReadOnly)
	}

	live := cfg.Provider == "live"
	var rt *config.Runtime                   // set below; read only once polling runs
	lists := func(t fleet.Target) []string { // SPEC M17.6: the address lists counted on the device
		var out []string
		for name := range fleet.ListLimits(t.Thresholds, rt.AddressListLimits()) {
			out = append(out, name)
		}
		slices.Sort(out)
		return out
	}
	simLog := &poller.MockLog{} // the simulated routers' own logs of logins (queue 80)
	var prov poller.Provider = poller.Mock{AddressLists: lists, Log: simLog, Fleet: func() []fleet.Target {
		list, _ := st.PollTargets(ctx)
		return list
	}}
	if live {
		lp := &poller.Live{Store: st, Box: st.Box, AddressLists: lists, SNMPFirst: func(t fleet.Target) bool {
			return rt.Str("monitor.snmp_first") == "on" || slices.Contains(t.Tags, fleet.SNMPFirstTag)
		}}
		defer lp.Close()
		prov = lp
	}
	hub := api.NewHub()
	notifier := &notify.Service{Store: st, Version: config.Version} // webhooks, SPEC M10
	if !live {
		notifier.Backoff, notifier.Tick = []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, 250*time.Millisecond // the simulator is quick
		notifier.CertTick, notifier.LTETick = 2*time.Second, 2*time.Second
	}
	public, err := fs.Sub(mayak.Public, "public")
	if err != nil {
		return err
	}
	stored, err := st.StoredSettings(ctx)
	if err != nil {
		return err
	}
	rt = config.NewRuntime(stored) // Settings page: env > database > default, applied live
	st.Defaults = rt.DefaultPorts
	st.TrafficDays = rt.TrafficDays
	st.PollEvery = rt.Interval
	a := &auth.Service{DB: st.DB, AccessTTL: cfg.AccessTTL, RefreshTTL: cfg.RefreshTTL, TTL: rt.SessionTTL, KioskTTL: rt.KioskTTL, Throttle: auth.NewThrottle(), Box: st.Box, DeviceKey: auth.DeviceKey(cfg.EncryptionKey)}
	guard.Tell(func(task, where string) { // audit D6: what went wrong shows in the activity log, not only in the server's
		st.Log(context.WithoutCancel(ctx), nil, "internal-error", task, "an error of Mayak itself; the rest goes on. For the developer: "+where)
	})
	defer guard.Tell(nil)
	go guard.Loop(ctx, "sessions and activity log: pruning", func(ctx context.Context) { // expired sessions; activity entries past their keeping time (queue 29)
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			a.PruneSessions(ctx)
			if n, err := st.PruneActivity(ctx, rt.Int("activity.retention_days")); err != nil {
				slog.Error("activity log not pruned", "err", err)
			} else if n > 0 {
				slog.Info("activity log pruned", "entries", n)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	if n, err := st.SealRuns(ctx); err != nil { // audit D36; the rest is tried at the next start
		slog.Error("stored commands not encrypted", "err", err)
	} else if n > 0 {
		slog.Info("stored commands and their answers are encrypted now", "texts", n)
	}
	var cm *certs.Manager
	if cfg.HTTPSPort > 0 {
		if cm, err = certs.Open(cfg.DataDir, cfg.TLSCertFile, cfg.TLSKeyFile); err != nil {
			return err
		}
	}
	var rcv *syslog.Receiver // SPEC M8
	rcvCtx, stopReceiver := context.WithCancel(ctx)
	defer stopReceiver()
	// login attacks seen in the routers' syslog (SPEC M9.4)
	countries := &geoip.Service{Dir: filepath.Join(cfg.DataDir, "geoip"), URL: cfg.GeoIPURL, Enabled: func() bool { return rt.Str("security.geoip") == "on" }}
	attack := func(ip string, failures, routers int, vias []string) { // with the country (queue 33)
		country := ""
		if a, err := netip.ParseAddr(ip); err == nil {
			country = countries.Country(a)
		} else if p, err := netip.ParsePrefix(ip); err == nil { // an IPv6 /64
			country = countries.Country(p.Addr())
		}
		notifier.Attack(ip, country, failures, routers, vias)
	}
	watch := &ids.Service{Store: st, OnDetect: attack, OnFlood: notifier.AttackFlood, OnPaused: notifier.AttackPaused, OnResumed: notifier.AttackResumed, Config: func() ids.Config {
		return ids.Config{Mode: rt.Str("ids.mode"), Threshold: rt.Int("ids.threshold"), Window: time.Duration(rt.Int("ids.window")) * time.Minute,
			Timeout: time.Duration(rt.Int("ids.timeout")) * time.Hour, Denied: rt.Str("ids.denied") == "on", MaxPerHour: rt.Int("ids.max_per_hour"),
			ResumeAfter: time.Duration(rt.Int("ids.resume_hours")) * time.Hour}
	}, Pause: func() error { // the safety stop: back to audit, kept over restarts
		// at once, also when it cannot be stored (independent audit I12)
		return errors.Join(rt.Set("ids.mode", "audit"), st.SaveSettings(context.WithoutCancel(ctx), map[string]string{"ids.mode": "audit"}))
	}, Resume: func() error { // ... and back to auto when its time has come (attack review A14)
		if err := st.SaveSettings(context.WithoutCancel(ctx), map[string]string{"ids.mode": "auto"}); err != nil {
			return err
		}
		return rt.Set("ids.mode", "auto")
	}, OwnLogin: func(ctx context.Context, device int64, user string, at time.Time) bool {
		host, err := st.DeviceHost(ctx, device)
		return err == nil && routeros.LoggedInAround(host, user, at, 2*time.Minute)
	}}
	var ex poller.Executor // the only way to a router's configuration (ADR-0005): behind the gate of queue 138
	if x, ok := prov.(poller.Executor); ok && !cfg.ReadOnly {
		ex = poller.Gate{Executor: x, Allowed: st.WriteAllowed}
	}
	if ex != nil { // auto mode writes through ADR-0005
		watch.Blocker = &ids.Blocker{Store: st, Exec: ex, Live: live}
		if !live { // the simulator answers its polls every second or so
			watch.RetryEvery = time.Second
		}
	}
	if r, ok := prov.(poller.LoginReader); ok { // queue 80
		watch.Logins = ids.ReaderOf(st, r)
	}
	if !live {
		watch.LogEvery = 100 * time.Millisecond
	}
	vpn := &vpnwatch.Service{Store: st, Threshold: func() int { return rt.Int("vpn.alert_failures") }, OnAttack: func(a vpnwatch.Attack) { // queue 164
		country := ""
		if ip, err := netip.ParseAddr(a.Address); err == nil {
			country = countries.Country(ip)
		}
		notifier.VPNAttack(a, country)
	}}
	rules := &logrules.Service{Store: st, OnFire: notifier.LogRule} // SPEC M17.4
	if cfg.SyslogPort > 0 {
		rcv = &syslog.Receiver{Store: st, Pub: hub, Addr: net.JoinHostPort(cfg.SyslogHost, strconv.Itoa(cfg.SyslogPort)), Retention: rt.LogRetention,
			Strict:   func() bool { return rt.Str("logs.senders") == "devices" },
			TrustUDP: cfg.IDSTrustUDP, Watch: func(ctx context.Context, device int64, at time.Time, e syslog.Entry, sure bool) {
				proof := ids.Proof{CEF: e.CEF, Outcome: e.Outcome, Src: e.Src}
				if !live { // a simulated router's log is what came from its address
					if m, ok := ids.Match(e.Message); ok && proof.Proves(m) {
						simLog.Hear(device, at, routeros.LoginRecord{Success: m.Kind == "login", Src: m.IP, User: m.User, Via: m.Via})
					}
				}
				watch.ObserveSyslog(ctx, device, at, e.Message, proof, sure)
			},
			Rules: func(ctx context.Context, rows []fleet.LogRow) {
				guard.Do("vpn logins", func() { vpn.Observe(ctx, rows) }) // whatever happens there, the rules see them too
				rules.Observe(ctx, fleet.LinesOf(rows))
			}}
	}
	var silence *fleet.LogSilence // queue 61
	if rcv != nil {
		silence = &fleet.LogSilence{Hours: func() int { return rt.Int("logs.silent_hours") }, Listening: time.Now()}
	}
	notifier.LogSilence = silence
	if silence != nil {
		go guard.Loop(rcvCtx, "silent logs", func(ctx context.Context) { notifier.LogSilenceWatch(ctx, notifier.CertTick) }) // queue 163
	}
	var bk *backup.Service // SPEC M7
	if ex, ok := prov.(poller.Exporter); ok {
		bk = &backup.Service{Store: st, Exporter: ex, Live: live, MirrorDir: filepath.Join(cfg.DataDir, "exports"),
			Mirror: func() bool { return rt.Str("backups.mirror") == "on" }, OnResult: notifier.Backup, OnChange: notifier.BackupChanged}
		guard.Go("backups", func() {
			guard.Do("backups: re-check", func() { bk.Recheck(rcvCtx, config.Version) })
			guard.Loop(rcvCtx, "backups", bk.Run)
		})
	}
	// RouterOS releases from MikroTik (SPEC M6.6): only versions and notes are
	// fetched, never anything about the fleet; Settings switches it off
	upd := &updates.Service{Store: st, Feed: &updates.Feed{URL: cfg.FeedURL}, Enabled: func() bool { return rt.Str("updates.feed") == "on" }, OnNew: notifier.NewVersion,
		OnPatch: notifier.SecurityPatch}
	go guard.Loop(rcvCtx, "RouterOS versions", upd.Run)
	// CVEs of RouterOS from NVD (SPEC M9.1): only the product name is asked
	vulns := &cves.Service{Store: st, Feed: &cves.Feed{URL: cfg.NVDURL}, Enabled: func() bool { return rt.Str("security.nvd") == "on" },
		OnNew: notifier.NewCVE}
	go guard.Loop(rcvCtx, "CVEs", vulns.Run)
	go guard.Loop(rcvCtx, "GeoIP", countries.Run) // queue 31
	// new versions of Mayak itself (SPEC M0.8): one plain request a day, nothing sent
	self := &selfupdate.Service{Store: st, URL: cfg.UpdateURL, Current: config.Version, Enabled: func() bool { return rt.Str("updates.mayak") == "on" }}
	go guard.Loop(rcvCtx, "Mayak versions", self.Run)
	go guard.Loop(rcvCtx, "webhooks", notifier.Run)
	// heartbeat out (SPEC M16.4): only while the polling works
	go guard.Loop(rcvCtx, "certificate warnings", func(ctx context.Context) { // SPEC M16.7
		notifier.CertWatch(ctx, func() int { return rt.Int("certs.warn_days") }, notifier.CertTick)
	})
	copies := &dbcopy.Service{Store: st, DB: filepath.Join(cfg.DataDir, "mayak.db"), Dir: cfg.CopiesDir, OnFail: notifier.CopyFailed, Config: func() dbcopy.Config { // queue 56
		return dbcopy.Config{On: rt.Str("backups.self") == "on", Hour: rt.Int("backups.self_hour"), Keep: rt.Int("backups.self_keep")}
	}}
	notifier.CopyProblem = func(ctx context.Context) string { return copies.Status(ctx, time.Now()).Problem }
	reference := &backup.Reference{Store: st} // SPEC M7.12
	notifier.Differing = reference.Differing
	notifier.CVEs = func(ctx context.Context, version string) ([]string, error) { // queue 54
		list, err := vulns.Matching(ctx, version)
		ids := make([]string, len(list))
		for i, c := range list {
			ids[i] = c.ID
		}
		return ids, err
	}
	go guard.Loop(rcvCtx, "morning summary", func(ctx context.Context) {
		notifier.Daily(ctx, func() int { return rt.Int("summary.hour") })
	})
	go guard.Loop(rcvCtx, "LTE limits", func(ctx context.Context) { notifier.LTEWatch(ctx, notifier.LTETick) }) // SPEC M4.8
	go guard.Loop(rcvCtx, "heartbeat", func(ctx context.Context) {
		notifier.Heartbeat(ctx, func() time.Duration { return time.Duration(rt.Int("heartbeat.seconds")) * time.Second }, rt.Interval)
	})
	go guard.Loop(rcvCtx, "ends of pauses", func(rcvCtx context.Context) { // pauses that end by themselves (SPEC M16.2)
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-rcvCtx.Done():
				return
			case <-tick.C:
				if ids, err := st.ResumeDue(rcvCtx, time.Now()); err != nil {
					slog.Warn("ending pauses", "err", err)
				} else if len(ids) > 0 {
					slog.Info("a pause ended: devices are polled again", "devices", len(ids))
					watch.ReleasePending(ids)  // releases they missed while paused (REVIEW R4)
					api.Resumed(notifier, ids) // webhooks: polled again (SPEC M16.2)
				}
			}
		}
	})
	if cfg.ReadOnly { // SPEC M16.6: ex is nil, nothing below gets a way to write to a router
		slog.Info("read-only installation (READ_ONLY=true): no commands, upgrades or other changes to routers")
	}
	var runner *ops.Runner // SPEC M6
	if ex != nil {
		if n, err := st.InterruptRuns(ctx); err != nil {
			return fmt.Errorf("command runs: %w", err)
		} else if n > 0 {
			slog.Warn("command runs cut by the last stop are marked interrupted; their remaining devices were not run", "runs", n)
		}
		runner = &ops.Runner{Store: st, Exec: ex, Pub: poller.Fanout{hub, notifier}, Live: live, User: a.UserByID}
		watch.RunAs = runner.UsedAs // run-as logins of a run are Mayak's own (REVIEW R5)
		if watch.Blocker != nil {
			watch.Blocker.Claim = runner.Claim // a router in a run takes no block meanwhile, and the other way round (REVIEW R10)
		}
	}
	go guard.Loop(rcvCtx, "login watch: measurement", watch.MeasureLoop) // queue 87
	go guard.Loop(rcvCtx, "login watch", watch.Run)                      // not before RunAs and Claim are set (independent audit I12)
	var upgrader *ops.Upgrader                                           // SPEC M6.7: needs commands and backups
	if ex != nil && bk != nil {
		timing := ops.UpgradeTiming{First: 20 * time.Second, Every: 10 * time.Second, Max: 15 * time.Minute}
		if !live { // the simulator reboots in seconds
			timing = ops.UpgradeTiming{First: time.Second, Every: 500 * time.Millisecond, Max: 30 * time.Second}
		}
		upgrader = &ops.Upgrader{Exec: ex, Backup: bk.BeforeUpgrade, Timing: timing}
		sched := &ops.Scheduler{Store: st, Runner: runner, Upgrader: upgrader, Live: live, User: a.UserByID} // SPEC M6.8
		if !live {
			sched.Every = time.Second
		}
		go guard.Loop(rcvCtx, "upgrade schedules", sched.Run)
	}
	// SPEC M12: the network scan knocks over the network only in live mode
	scanner := &scan.Runner{Prober: scan.Mock{Delay: 5 * time.Millisecond}, Store: st, Live: live}
	if live {
		scanner.Prober = scan.Live{}
	}
	dailyScan := scan.NewDaily(scanner, st, notifier.ScanFound) // queue 116: only with a saved plan
	go guard.Loop(rcvCtx, "daily scan", dailyScan.Loop)
	var netMap *mapread.Service // SPEC M12: what is connected where
	if r, ok := prov.(poller.ConfigReader); ok {
		netMap = &mapread.Service{Store: st, Reader: r, Live: live, First: time.Minute, Tick: 5 * time.Second,
			Every: func() time.Duration { return time.Duration(rt.Int("map.minutes")) * time.Minute },
			Keep:  func() time.Duration { return time.Duration(rt.Int("map.keep_days")) * 24 * time.Hour }}
		if !live { // the simulator: a minute of the setting is a fifth of a second
			netMap.First, netMap.Tick = 2*time.Second, 200*time.Millisecond
			netMap.Every = func() time.Duration { return time.Duration(rt.Int("map.minutes")) * 200 * time.Millisecond }
		}
		go guard.Loop(rcvCtx, "network map", netMap.Run)
	}
	cables := &mapread.Cables{Store: st, First: time.Minute, Every: time.Minute} // queue 107: asks no router
	if !live {
		cables.First, cables.Every = 2*time.Second, time.Second
	}
	go guard.Loop(rcvCtx, "cables of the network map", cables.Run)
	reboots := &ops.RebootWatch{Store: st} // REVIEW R14: in the poller's fan-out below
	restart := make(chan struct{}, 1)
	web := &api.Server{Cfg: cfg, Auth: a, Store: st, Hub: hub, Prober: prov, Live: live, Public: public, TLS: cm, Settings: rt, Syslog: rcv, LogSilence: silence, Backups: bk, Copies: copies, Reference: reference, Resolvers: &backup.Resolvers{Store: st},
		Exec: ex, Runner: runner, Updates: upd, Upgrader: upgrader, Notify: notifier, CVEs: vulns, GeoIP: countries, Self: self, IDS: watch, Reboots: reboots, Rules: rules, Scan: scanner, ScanDaily: dailyScan, Map: netMap,
		Restore: restorer, Restart: func() {
			select {
			case restart <- struct{}{}:
			default:
			}
		}}
	handler := web.Handler()
	copies.About = web.About
	go guard.Loop(rcvCtx, "copies of the database", copies.Run)

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cannot listen on %s (another copy or the service already running? set PORT): %w", addr, err)
	}
	// HTTPS is opened before HTTP answers: HTTP sends browsers there, and whoever
	// sees /api/health (the installer, a monitor) takes the server for ready
	var tln net.Listener
	tlsAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.HTTPSPort))
	if cm != nil {
		if tln, err = net.Listen("tcp", tlsAddr); err != nil {
			ln.Close()
			return fmt.Errorf("cannot listen on %s for HTTPS (set HTTPS_PORT): %w", tlsAddr, err)
		}
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	serveErr := make(chan error, 2)
	go func() { serveErr <- srv.Serve(ln) }() // unguarded: net/http recovers every request by itself
	slog.Info(config.AppName+" "+config.Version+" listening", "addr", addr, "data", cfg.DataDir, "provider", cfg.Provider)

	var tlsSrv *http.Server
	if cm != nil {
		tlsSrv = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cm.GetCertificate}}
		go func() { serveErr <- tlsSrv.ServeTLS(tln, "", "") }() // unguarded: as above
		certFile, _ := cm.Files()
		slog.Info("HTTPS listening", "addr", tlsAddr, "certificate", certFile, "self-signed", cm.SelfSigned(),
			"sha256", cm.Fingerprint(), "valid until", cm.NotAfter().Format(time.DateOnly))
		go guard.Loop(ctx, "HTTPS certificate", func(ctx context.Context) { // renew the self-signed certificate / pick up a replaced one
			t := time.NewTicker(12 * time.Hour)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if changed, err := cm.Refresh(); err != nil {
						slog.Warn("HTTPS certificate refresh failed; the current one stays", "err", err)
					} else if changed {
						slog.Info("HTTPS certificate replaced", "sha256", cm.Fingerprint(), "valid until", cm.NotAfter().Format(time.DateOnly))
					}
				}
			}
		})
	}

	rcvDone := make(chan struct{})
	if rcv != nil {
		guard.Go("syslog receiver", func() { defer close(rcvDone); rcv.Run(rcvCtx) })
	} else {
		close(rcvDone)
	}

	pollCtx, stopPolling := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	guard.Go("poller", func() {
		defer close(pollDone)
		watcher := &alerts.Watcher{Store: st, Pub: poller.Fanout{hub, notifier}, Limits: func() alerts.Limits { // SPEC M3.7
			return alerts.Limits{Samples: rt.Int("alerts.samples"),
				Values: map[string]int{"cpu": rt.Int("alerts.cpu"), "memory": rt.Int("alerts.memory"), "temperature": rt.Int("alerts.temperature"),
					"storage": rt.Int("alerts.storage_kib"), "bad-blocks": rt.Int("alerts.bad_blocks"), "clock": rt.Int("alerts.clock"), "pool": rt.Int("alerts.dhcp_pool"),
					"uplink-loss": rt.Int("alerts.uplink_loss"), "uplink-rtt": rt.Int("alerts.uplink_rtt"), "uplink-jitter": rt.Int("alerts.uplink_jitter")},
				Lists: rt.AddressListLimits(), Links: len(rt.LinkTargets()) > 0}
		}}
		accounts := func(ctx context.Context, id int64, items []fleet.Notable) { // queue 165
			if err := st.AddNotable(ctx, id, 0, 0, items); err != nil {
				slog.Warn("new accounts were not stored", "device", id, "err", err)
			}
			notifier.Notable(id, items, nil)
		}
		(&poller.Poller{Store: st, Provider: prov, Accounts: accounts, Pub: poller.Fanout{hub, notifier, reboots}, Live: live, Watch: watcher.Observe, WatchLinks: watcher.ObserveLinks,
			UplinkWords: rt.UplinkWords, LinkTargets: rt.LinkTargets,
			Tuning: func() (time.Duration, int, int) { return rt.Interval(), rt.Concurrency(), rt.RetentionDays() }}).Run(pollCtx)
	})

	var runErr error
	select {
	case <-ctx.Done():
	case <-restart:
		runErr = ErrRestart
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = err
		}
	}
	slog.Info("shutting down")
	runner.Close() // a run does not go on to its next router while the server stops
	stopPolling()
	hub.CloseAll()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdownCtx)
	if tlsSrv != nil {
		tlsSrv.Shutdown(shutdownCtx)
	}
	select {
	case <-pollDone:
	case <-shutdownCtx.Done():
		slog.Warn("poller did not stop in time")
	}
	// the syslog receiver resets its routers' connections before the process
	// ends (a FIN alone RouterOS ignores) and writes what it still holds
	stopReceiver()
	select {
	case <-rcvDone:
	case <-shutdownCtx.Done():
		slog.Warn("syslog receiver did not stop in time")
	}
	return runErr
}
