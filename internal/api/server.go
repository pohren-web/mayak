// Package api is the HTTP layer: JSON API under /api, the embedded UI
// everywhere else, security headers on every response.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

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
	"mayak/internal/scan"
	"mayak/internal/selfupdate"
	"mayak/internal/syslog"
	"mayak/internal/updates"
)

type Server struct {
	Cfg    *config.Config
	Auth   *auth.Service
	Store  *fleet.Store
	Hub    *Hub
	Prober poller.Provider // Test Connection uses the same provider as the poller
	Live   bool
	Public fs.FS          // rooted at public/
	TLS    *certs.Manager // nil: no HTTPS listener
	// Settings: the live settings (Settings page)
	Settings  *config.Runtime
	Syslog    *syslog.Receiver  // nil: no receiver (SYSLOG_PORT=0)
	Reference *backup.Reference // the reference configuration (SPEC M7.12)
	Resolvers *backup.Resolvers // routers whose DNS answers the internet (SPEC M16.8)
	// LogSilence: when a router that sends no log is raised (queue 61); nil: never
	LogSilence *fleet.LogSilence
	Backups    *backup.Service
	Exec       poller.Executor     // writes to routers (ADR-0005); nil: the provider cannot
	Runner     *ops.Runner         // bulk commands (SPEC M6); nil without an Executor
	Updates    *updates.Service    // RouterOS releases and notes (SPEC M6.6)
	CVEs       *cves.Service       // RouterOS CVEs from NVD (SPEC M9.1)
	Self       *selfupdate.Service // new versions of Mayak itself (SPEC M0.8)
	IDS        *ids.Service        // login attacks from syslog (SPEC M9.4)
	GeoIP      *geoip.Service      // countries of addresses (queue 31); nil: none
	Copies     *dbcopy.Service     // copies of the own database (queue 56)
	Restore    *fullcopy.Service   // a copy put back from the page (queue 93)
	Restart    func()              // ... which the next start of the server does
	Upgrader   *ops.Upgrader       // RouterOS upgrades (SPEC M6.7); nil without backups or commands
	Notify     *notify.Service     // webhooks (SPEC M10)
	Reboots    *ops.RebootWatch    // a reboot confirmed by the next polls (REVIEW R14); nil: not confirmed
	Rules      *logrules.Service   // log rules (SPEC M17.4); reloaded after a change
	Scan       *scan.Runner        // network scan (SPEC M12); nil: no scanner
	ScanDaily  *scan.Daily         // the scan once a day (queue 116)
	Map        *mapread.Service    // the switch tables of the network map (SPEC M12); nil: none read

	tickets           tickets     // one-time WebSocket tickets
	challenges        challenges  // second step of a sign-in with 2FA
	signIns           signInWatch // failed sign-ins per address, for the webhooks (queue 35)
	passkeyCeremonies ceremonies  // passkey prompts being answered (SPEC M1.8)
	finding           sync.Map    // user id: a network search of theirs is going (find.go)
	configCache       sync.Map    // device id/area -> configAnswer (config.go)
	wgGiven           sync.Map    // device id/interface -> []wgGiven (wgclient.go), written under wgMu
	wgMu              sync.Mutex
	live              liveWatch    // live traffic per watched device (livetraffic.go)
	routes            []route      // every route, for the API description (openapi.go)
	apiMux            http.Handler // the API routes, for the MCP tools (mcp.go)
}

func (s *Server) Handler() http.Handler {
	api := http.NewServeMux()
	// every route is recorded for the API description (SPEC M11, openapi.go)
	s.routes = nil
	s.apiMux = api
	handle := func(pattern string, h http.Handler) {
		s.routes = append(s.routes, route{pattern, true})
		api.Handle(pattern, h)
	}
	public := func(pattern string, h http.HandlerFunc) {
		s.routes = append(s.routes, route{pattern, false})
		api.Handle(pattern, h)
	}
	public("GET /api/health", s.health)
	public("POST /api/auth/login", s.login)
	public("POST /api/auth/login/2fa", s.loginSecondFactor)
	public("POST /api/auth/login/2fa/passkey", s.loginPasskeyOptions)
	public("POST /api/auth/passkey/begin", s.passkeyLoginBegin)
	public("POST /api/auth/passkey/finish", s.passkeyLoginFinish)
	public("POST /api/auth/refresh", s.refresh)
	public("POST /api/auth/logout", s.logout)
	// usable while the password must still be changed (REVIEW SEC-4)
	handle("GET /api/auth/me", s.signedIn(s.me, gateNone))
	handle("POST /api/auth/password", s.signedIn(s.changePassword, gateNone))
	handle("POST /api/auth/ws-ticket", s.authenticated(s.wsTicket))
	// usable while the second factor required here is still to be set up (queue 117)
	handle("GET /api/auth/2fa", s.signedIn(s.twoFactorStatus, gateSecond))
	handle("POST /api/auth/2fa/setup", s.signedIn(s.twoFactorSetup, gateSecond))
	handle("POST /api/auth/2fa/enable", s.signedIn(s.twoFactorEnable, gateSecond))
	handle("POST /api/auth/2fa/disable", s.authenticated(s.twoFactorDisable))
	handle("POST /api/users/{id}/2fa/reset", s.authenticated(s.resetTwoFactor))
	handle("GET /api/auth/passkeys", s.signedIn(s.passkeys, gateSecond))
	handle("POST /api/auth/passkeys/begin", s.signedIn(s.passkeyBegin, gateSecond))
	handle("POST /api/auth/passkeys/finish", s.signedIn(s.passkeyFinish, gateSecond))
	handle("POST /api/auth/passkeys/confirm", s.authenticated(s.passkeyConfirmBegin))
	handle("POST /api/auth/passkeys/{id}/delete", s.authenticated(s.passkeyDelete))

	handle("GET /api/sites", s.authenticated(s.listSites))
	handle("POST /api/sites", s.authenticated(s.createSite))
	handle("PUT /api/sites/{id}", s.authenticated(s.updateSite))
	handle("DELETE /api/sites/{id}", s.authenticated(s.deleteSite))
	handle("POST /api/sites/{id}/pause", s.authenticated(s.pauseSite))
	handle("POST /api/sites/{id}/resume", s.authenticated(s.resumeSite))

	handle("GET /api/devices", s.authenticated(s.listDevices))
	handle("POST /api/devices", s.authenticated(s.createDevice))
	handle("GET /api/devices/meta/tags", s.authenticated(s.tags))
	handle("GET /api/devices/register.csv", s.authenticated(s.deviceRegister))
	handle("GET /api/devices/port-labels", s.authenticated(s.portLabels))
	handle("GET /api/devices/port-speeds", s.authenticated(s.portSpeeds)) // queue 41
	handle("GET /api/topology", s.authenticated(s.getTopology))           // SPEC M12
	handle("PUT /api/topology/layout", s.authenticated(s.putTopologyLayout))
	handle("DELETE /api/topology/layout", s.authenticated(s.deleteTopologyLayout))
	handle("PUT /api/topology/shown", s.authenticated(s.putTopologyShown)) // queue 103
	handle("PUT /api/topology/notes", s.authenticated(s.putMapNotes))      // queue 208
	handle("GET /api/topology/sites", s.authenticated(s.getSiteMap))       // queue 100
	handle("PUT /api/topology/sites", s.authenticated(s.putSiteMap))       // queue 209
	handle("GET /api/topology/layers", s.authenticated(s.getMapLayers))    // queue 206
	handle("GET /api/topology/history", s.authenticated(s.getMapHistory))  // queue 107, 108
	handle("DELETE /api/topology/cables/{id}", s.authenticated(s.forgetCable))
	handle("POST /api/topology/lines", s.authenticated(s.postMapLine)) // queue 114
	handle("DELETE /api/topology/lines/{id}", s.authenticated(s.deleteMapLine))
	handle("PUT /api/topology/name", s.authenticated(s.putMapName))
	handle("GET /api/topology/connected", s.authenticated(s.getMapConnected)) // queue 115
	handle("GET /api/topology/path", s.authenticated(s.getMapPath))
	handle("GET /api/topology/lost", s.authenticated(s.getMapLost))
	handle("GET /api/topology/groups", s.authenticated(s.getMapGroups)) // queue 109
	handle("POST /api/topology/groups", s.authenticated(s.postMapGroup))
	handle("PUT /api/topology/groups/{id}", s.authenticated(s.putMapGroup))
	handle("DELETE /api/topology/groups/{id}", s.authenticated(s.deleteMapGroup))
	handle("PUT /api/topology/group-of", s.authenticated(s.putMapGroupOf))
	handle("GET /api/topology/plan", s.authenticated(s.getMapPlan)) // queue 110
	handle("PUT /api/topology/plan", s.authenticated(s.putMapPlan))
	handle("DELETE /api/topology/plan", s.authenticated(s.deleteMapPlan))
	handle("GET /api/topology/things", s.authenticated(s.getMapThings))
	handle("PUT /api/topology/things", s.authenticated(s.putMapThing))
	handle("PUT /api/topology/ports", s.authenticated(s.putMapPort))
	handle("POST /api/topology/read", s.authenticated(s.readMap))
	handle("GET /api/ssh-keys", s.authenticated(s.listSSHKeys)) // queue 118
	handle("POST /api/ssh-keys", s.authenticated(s.createSSHKey))
	handle("DELETE /api/ssh-keys/{id}", s.authenticated(s.deleteSSHKey))
	handle("GET /api/discovery/neighbours", s.authenticated(s.listCandidates)) // SPEC M12, M2.8
	handle("GET /api/discovery/scan", s.authenticated(s.getScan))
	handle("POST /api/discovery/scan", s.authenticated(s.startScan))
	handle("DELETE /api/discovery/scan", s.authenticated(s.stopScan))
	handle("GET /api/discovery/schedule", s.authenticated(s.getScanPlan)) // queue 116
	handle("PUT /api/discovery/schedule", s.authenticated(s.putScanPlan))
	handle("DELETE /api/discovery/schedule", s.authenticated(s.deleteScanPlan))
	handle("POST /api/discovery/add", s.authenticated(s.addDiscovered))
	handle("GET /api/devices/{id}", s.authenticated(s.getDevice))
	handle("PUT /api/devices/{id}", s.authenticated(s.updateDevice))
	handle("POST /api/devices/bulk-edit", s.authenticated(s.bulkEditDevices))
	handle("POST /api/devices/export", s.authenticated(s.exportDevices))
	handle("POST /api/devices/import", s.authenticated(s.importDevices))
	handle("DELETE /api/devices/{id}", s.authenticated(s.deleteDevice))
	handle("POST /api/devices/{id}/duplicate", s.authenticated(s.duplicateDevice))
	handle("POST /api/devices/{id}/test", s.authenticated(s.testDevice))
	handle("POST /api/devices/{id}/accept-identity", s.authenticated(s.acceptIdentity))
	handle("POST /api/devices/{id}/pause", s.authenticated(s.pauseDevice))
	handle("POST /api/devices/{id}/resume", s.authenticated(s.resumeDevice))
	handle("POST /api/devices/{id}/reboot", s.authenticated(s.rebootDevice))
	handle("POST /api/devices/{id}/check-updates", s.authenticated(s.checkUpdates))
	handle("PUT /api/devices/{id}/services/{name}", s.authenticated(s.setService))
	handle("POST /api/devices/{id}/dhcp-leases", s.authenticated(s.addLease))
	handle("POST /api/devices/{id}/dhcp-leases/edit", s.authenticated(s.editLease)) // queue 139
	handle("GET /api/devices/{id}/wireguard/offer", s.authenticated(s.wgOffer))
	handle("POST /api/devices/{id}/wireguard/clients", s.authenticated(s.addWGClient))
	handle("POST /api/devices/{id}/wireguard/command", s.authenticated(s.commandWGClient)) // queue 190
	handle("GET /api/devices/{id}/vlans", s.authenticated(s.deviceVLANs))                  // queue 140
	handle("POST /api/devices/{id}/vlans/plan", s.authenticated(s.planVLANs))
	handle("POST /api/devices/{id}/wireguard/clients/edit", s.authenticated(s.editWGClient)) // queue 139
	handle("PUT /api/devices/{id}/channel", s.authenticated(s.setChannel))
	handle("GET /api/devices/{id}/uplinks", s.authenticated(s.getUplinks))
	handle("GET /api/devices/{id}/uplinks/quality", s.authenticated(s.uplinkQuality))
	handle("GET /api/devices/{id}/config/{area}", s.authenticated(s.readConfig))
	handle("GET /api/devices/{id}/exposure", s.authenticated(s.exposure)) // SPEC M16.8
	handle("GET /api/config-areas", s.authenticated(s.configAreas))
	handle("PUT /api/devices/{id}/uplinks", s.authenticated(s.putUplinks))
	handle("GET /api/commands/targets", s.authenticated(s.commandTargets))
	handle("GET /api/commands/runs", s.authenticated(s.listRuns))
	handle("POST /api/commands/runs", s.authenticated(s.startRun))
	handle("POST /api/commands/check", s.authenticated(s.checkCommand)) // queue 75
	handle("GET /api/commands/runs/{id}", s.authenticated(s.getRun))
	handle("POST /api/commands/runs/{id}/stop", s.authenticated(s.stopRun))
	handle("GET /api/tasks", s.authenticated(s.activeTasks))
	handle("POST /api/devices/writes", s.authenticated(s.markWrites)) // queue 138
	handle("GET /api/alerts", s.authenticated(s.listAlerts))
	handle("GET /api/security", s.authenticated(s.securityIssues))
	handle("GET /api/acks", s.authenticated(s.listAcks))
	handle("POST /api/acks", s.authenticated(s.addAck))
	handle("DELETE /api/acks", s.authenticated(s.deleteAck))
	handle("POST /api/security/refresh", s.authenticated(s.refreshFeeds))
	handle("GET /api/mayak/update", s.authenticated(s.mayakUpdate))
	handle("GET /api/mayak/changes", s.authenticated(s.whatsNew))
	handle("POST /api/mayak/update/check", s.authenticated(s.mayakUpdateCheck))
	handle("GET /api/ids", s.authenticated(s.idsOverview))
	handle("POST /api/ids/whitelist", s.authenticated(s.addWhitelist))
	handle("DELETE /api/ids/whitelist/{id}", s.authenticated(s.deleteWhitelist))
	handle("POST /api/ids/routers", s.authenticated(s.idsRouters))
	handle("POST /api/ids/sources", s.authenticated(s.idsSources)) // queue 85
	handle("POST /api/ids/release", s.authenticated(s.idsRelease))
	handle("GET /api/devices/{id}/login-log", s.authenticated(s.loginLog)) // queue 81
	handle("GET /api/ids/countries.rsc", s.authenticated(s.geoList))       // queue 34
	handle("GET /api/upgrades", s.authenticated(s.upgradesOverview))
	handle("GET /api/upgrades/by-hand", s.authenticated(s.upgradesByHand)) // queue 196
	handle("POST /api/upgrades/check", s.authenticated(s.checkReleases))
	handle("GET /api/upgrades/notes", s.authenticated(s.releaseNotes))
	handle("POST /api/upgrades/plan", s.authenticated(s.planUpgrade))
	handle("POST /api/upgrades/runs", s.authenticated(s.startUpgrade))
	handle("GET /api/upgrades/schedules", s.authenticated(s.listUpgradeSchedules))
	handle("POST /api/upgrades/schedules", s.authenticated(s.scheduleUpgrade))
	handle("DELETE /api/upgrades/schedules/{id}", s.authenticated(s.cancelSchedule))
	handle("POST /api/upgrades/schedules/resume", s.authenticated(s.resumeSchedules))
	handle("GET /api/webhooks", s.authenticated(s.listWebhooks))
	handle("POST /api/webhooks", s.authenticated(s.saveWebhook))
	handle("PUT /api/webhooks/{id}", s.authenticated(s.saveWebhook))
	handle("DELETE /api/webhooks/{id}", s.authenticated(s.deleteWebhook))
	handle("POST /api/webhooks/{id}/test", s.authenticated(s.testWebhook))
	handle("GET /api/webhooks/{id}/example", s.authenticated(s.webhookExample)) // queue 40
	handle("GET /api/webhooks/{id}/failures", s.authenticated(s.webhookFailures))
	handle("DELETE /api/webhooks/{id}/failures", s.authenticated(s.clearFailures))
	handle("POST /api/webhooks/{id}/failures/{fid}/resend", s.authenticated(s.resendFailure))
	handle("GET /api/presets", s.authenticated(s.listPresets))
	handle("POST /api/presets", s.authenticated(s.savePreset))
	handle("PUT /api/presets/{id}", s.authenticated(s.savePreset))
	handle("DELETE /api/presets/{id}", s.authenticated(s.deletePreset))
	handle("GET /api/templates", s.authenticated(s.listTemplates))
	handle("POST /api/templates", s.authenticated(s.saveTemplate))
	handle("GET /api/templates/export", s.authenticated(s.exportTemplates))
	handle("POST /api/templates/import", s.authenticated(s.importTemplates))
	handle("PUT /api/templates/{id}", s.authenticated(s.saveTemplate))
	handle("DELETE /api/templates/{id}", s.authenticated(s.deleteTemplate))
	handle("POST /api/templates/{id}/render", s.authenticated(s.renderTemplate))

	handle("GET /api/metrics/{id}", s.authenticated(s.metrics))
	handle("GET /api/metrics/{id}/available", s.authenticated(s.availableMetrics))
	handle("GET /api/traffic/{id}", s.authenticated(s.traffic))                      // SPEC M3.5
	handle("GET /api/traffic/{id}/interfaces", s.authenticated(s.trafficInterfaces)) // SPEC M3.5
	handle("GET /api/traffic/{id}/live", s.authenticated(s.liveTraffic))             // SPEC M3.8
	handle("GET /api/traffic/{id}/ports", s.authenticated(s.trafficPorts))           // queue 36
	handle("GET /api/traffic/{id}/month", s.authenticated(s.trafficMonth))           // SPEC M4.8
	handle("GET /api/devices/{id}/lte", s.authenticated(s.lteUsage))
	handle("PUT /api/devices/{id}/lte", s.authenticated(s.putLTELimit))
	handle("GET /api/devices/{id}/state", s.authenticated(s.routerState))          // queue 63-66
	handle("GET /api/devices/{id}/state/history", s.authenticated(s.stateHistory)) // queue 72
	handle("PUT /api/devices/{id}/tunnels", s.authenticated(s.putTunnels))
	handle("PUT /api/devices/{id}/ports", s.authenticated(s.putPorts)) // queue 90
	handle("GET /api/find", s.authenticated(s.find))                   // queue 74
	handle("GET /api/tunnels", s.authenticated(s.tunnels))             // queue 71
	handle("POST /api/tunnels/watch", s.authenticated(s.watchTunnels))
	handle("PUT /api/devices/{id}/poe-budget", s.authenticated(s.putPoEBudget))
	handle("GET /api/report", s.authenticated(s.monthReport))        // queue 76
	handle("GET /api/availability", s.authenticated(s.availability)) // queue 55
	handle("GET /api/availability.csv", s.authenticated(s.availabilityCSV))
	handle("GET /api/history/gaps", s.authenticated(s.historyGaps)) // SPEC M3.5
	handle("GET /api/dashboard", s.authenticated(s.dashboard))
	handle("GET /api/activity", s.authenticated(s.activity))

	handle("GET /api/users", s.authenticated(s.listUsers))
	handle("POST /api/users", s.authenticated(s.createUser))
	handle("PUT /api/users/{id}", s.authenticated(s.updateUser))
	handle("DELETE /api/users/{id}", s.authenticated(s.deleteUser))
	handle("POST /api/users/{id}/password", s.authenticated(s.resetUserPassword))
	handle("POST /api/users/{id}/sign-out", s.authenticated(s.signOutUser))
	handle("GET /api/backups", s.authenticated(s.listBackupHealth))
	handle("GET /api/system/db-copies", s.authenticated(s.dbCopyStatus)) // queue 56
	handle("POST /api/system/db-copies", s.authenticated(s.dbCopyNow))
	handle("POST /api/system/full-copy", s.authenticated(s.fullCopy)) // queue 93
	handle("PUT /api/system/full-copy/nightly", s.authenticated(s.nightlyFull))
	handle("DELETE /api/system/full-copy/nightly", s.authenticated(s.nightlyFullOff))
	handle("GET /api/system/restore", s.authenticated(s.restoreStatus))
	handle("DELETE /api/system/restore", s.authenticated(s.restoreCancel))
	handle("POST /api/system/restore/upload", s.authenticated(s.restoreUpload))
	handle("POST /api/system/restore/check", s.authenticated(s.restoreCheck))
	handle("POST /api/system/restore/start", s.authenticated(s.restoreStart))
	handle("GET /api/backups/schedules", s.authenticated(s.listSchedules))
	handle("PUT /api/backups/schedules", s.authenticated(s.putSchedule))
	handle("DELETE /api/backups/schedules/{scope}/{ref}", s.authenticated(s.deleteSchedule))
	handle("GET /api/backups/diff", s.authenticated(s.diffBackups))
	handle("POST /api/backups/search", s.authenticated(s.searchBackups)) // queue 59
	handle("GET /api/backups/latest.zip", s.authenticated(s.latestZip))
	handle("GET /api/backups/{id}", s.authenticated(s.getBackup))
	handle("GET /api/backups/{id}/restore", s.authenticated(s.restoreFile))
	handle("PUT /api/backups/{id}/noted", s.authenticated(s.noteRestore))
	handle("GET /api/backups/restore-ready", s.authenticated(s.restoreReady))
	handle("GET /api/devices/{id}/backups", s.authenticated(s.deviceBackups))
	handle("POST /api/devices/{id}/backup", s.authenticated(s.backupNow))
	handle("GET /api/logs", s.authenticated(s.listLogs))
	handle("GET /api/logs/export", s.authenticated(s.exportLogs))
	handle("GET /api/logs/receiver", s.authenticated(s.receiverStatus))
	handle("GET /api/devices/{id}/vpn-users", s.authenticated(s.vpnUsers)) // queue 183
	handle("PUT /api/devices/{id}/vpn-users", s.authenticated(s.putVPNUser))
	handle("GET /api/hardening", s.authenticated(s.hardening))           // queue 166
	handle("GET /api/config-changes", s.authenticated(s.notableChanges)) // queue 165
	handle("PUT /api/config-changes/{id}/seen", s.authenticated(s.seeNotable))
	handle("GET /api/config-rules", s.authenticated(s.configRules)) // queue 67
	handle("POST /api/config-rules", s.authenticated(s.saveConfigRule))
	handle("POST /api/config-rules/try", s.authenticated(s.tryConfigRule))
	handle("PUT /api/config-rules/{id}", s.authenticated(s.saveConfigRule))
	handle("DELETE /api/config-rules/{id}", s.authenticated(s.deleteConfigRule))
	handle("GET /api/log-rules", s.authenticated(s.listLogRules))
	handle("GET /api/logs/sources", s.authenticated(s.logSources)) // queue 61
	handle("GET /api/logs/digest", s.authenticated(s.logDigest))
	handle("POST /api/log-rules", s.authenticated(s.saveLogRule))
	handle("POST /api/log-rules/try", s.authenticated(s.tryLogRule))
	handle("PUT /api/log-rules/{id}", s.authenticated(s.saveLogRule))
	handle("DELETE /api/log-rules/{id}", s.authenticated(s.deleteLogRule))
	handle("GET /api/settings", s.authenticated(s.getSettings))
	handle("PUT /api/settings", s.authenticated(s.putSettings))
	handle("DELETE /api/settings/{key}", s.authenticated(s.resetSetting))
	handle("GET /api/keys", s.authenticated(s.listKeys))
	handle("POST /api/keys", s.authenticated(s.createKey))
	handle("DELETE /api/keys/{id}", s.authenticated(s.deleteKey))
	handle("GET /api/openapi.json", s.authenticated(s.openAPI))
	handle("GET /metrics", s.authenticated(s.prometheus)) // SPEC M11: off unless the setting is on
	handle("POST /mcp", s.authenticated(s.mcp))           // SPEC M11: off unless the setting is on
	handle("GET /mcp", s.authenticated(s.mcp))            // answers 405: no stream
	api.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeError(w, http.StatusNotFound, "not found") })

	static := staticHandler(s.Public)
	return numbered(seenPanics(timedBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", contentPolicy)
		r = s.forwarded(r) // a trusted proxy's X-Forwarded-*; the client for the activity log
		if !s.hostAllowed(r.Host) {
			refuseHost(w, r)
			return
		}
		if isHTTPS(r) && s.Cfg.HSTS {
			h.Set("Strict-Transport-Security", "max-age=15552000")
		}
		if !isHTTPS(r) && s.Cfg.HTTPRedirect && s.TLS != nil && r.URL.Path != "/api/health" {
			host := r.Host
			if h, _, err := net.SplitHostPort(r.Host); err == nil {
				host = h
			}
			http.Redirect(w, r, "https://"+net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(s.Cfg.HTTPSPort))+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/metrics" || r.URL.Path == "/mcp" {
			api.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/ws" {
			s.ws(w, r)
			return
		}
		static.ServeHTTP(w, r)
	}))))
}

// seenPanics: an error of the program while answering a request ends that
// request only (net/http sees to it), and is logged and told like one of a
// background task (audit D6).
func seenPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guard.Do("a web request", func() { next.ServeHTTP(w, r) }) != nil {
			slog.Error("request broken off", requestAttrs(w)...)
			panic(http.ErrAbortHandler) // the connection is cut: half an answer must not look like a whole one
		}
	})
}

// ---- helpers ---------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	if status >= 500 { // the text is on the asker's screen; the log says which request it was
		slog.Warn("request answered with an error", append(requestAttrs(w), "status", status)...)
	}
	writeFailure(w, status, msg)
}

func writeFailure(w http.ResponseWriter, status int, msg string) {
	body := map[string]string{"error": msg}
	if id := w.Header().Get(requestHeader); status >= 500 && id != "" {
		body["request"] = id
	}
	writeJSON(w, status, body)
}

// readJSON decodes a JSON object into dst with strict types and no unknown
// fields: a number or an object where a string is expected is a 400, never a
// 500 (REVIEW BUG-14, SEC-12).
func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var typeErr *json.UnmarshalTypeError
		msg := "invalid JSON body"
		if errors.As(err, &typeErr) {
			msg = "field " + typeErr.Field + " must be a " + typeErr.Type.String()
		} else if strings.HasPrefix(err.Error(), "json: unknown field") {
			msg = strings.TrimPrefix(err.Error(), "json: ")
		}
		writeError(w, http.StatusBadRequest, msg)
		return false
	}
	return true
}

// ---- handlers --------------------------------------------------------------

// health answers without a sign-in. Which version, Go and system run here
// tells an attacker what to try (audit D29): only this computer itself (the
// installer, a local check) and whoever is signed in read them.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"ok": true, "name": config.AppName, "provider": s.Cfg.Provider}
	if s.mayKnow(r) {
		out["version"], out["platform"], out["packaged"], out["runtime"] = config.Version, runtime.GOOS, true, runtime.Version()
	}
	if s.Cfg.ReadOnly { // SPEC M16.6: the UI says so on every page
		out["readOnly"] = true
	}
	if s.TLS != nil { // public anyway (every client sees the certificate): lets you check a browser warning
		out["https"] = map[string]any{"port": s.Cfg.HTTPSPort, "sha256": s.TLS.Fingerprint(), "selfSigned": s.TLS.SelfSigned(),
			"validUntil": s.TLS.NotAfter().UTC().Format(time.RFC3339)}
	}
	writeJSON(w, http.StatusOK, out)
}

// mayKnow: signed in, or a request of this computer that no proxy passed on.
func (s *Server) mayKnow(r *http.Request) bool {
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		if u, sess, err := s.Auth.Authenticate(r.Context(), token); err == nil && s.kioskHere(r, u, sess) {
			return true
		}
	}
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Via"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	from, err := netip.ParseAddr(clientIP(r))
	if err != nil {
		return false
	}
	if from = from.Unmap(); from.IsLoopback() {
		return true
	}
	// its own network address: the connection has the same one at both ends
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if local == nil {
		return false
	}
	at, err := netip.ParseAddrPort(local.String())
	return err == nil && at.Addr().Unmap() == from
}

// bodyTime: how long a request may take to arrive with its body. The header
// has a limit of its own (ReadHeaderTimeout); http.Server.ReadTimeout is not
// used: it would also cut long answers short.
var bodyTime = 30 * time.Second

// timedBody gives the body of a request a deadline, so that one sent slowly
// or never finished does not hold a connection for ever (audit D30).
func timedBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.ContentLength != 0 {
			rc := http.NewResponseController(w)
			if rc.SetReadDeadline(time.Now().Add(bodyTime)) == nil {
				r.Body = &timed{ReadCloser: r.Body, done: func() { rc.SetReadDeadline(time.Time{}) }}
			}
		}
		next.ServeHTTP(w, r)
	})
}

type timed struct {
	io.ReadCloser
	done func()
	once sync.Once
}

func (b *timed) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) { // all here: the handler may take its time
		b.once.Do(b.done)
	}
	return n, err
}

// internal logs the cause and answers a generic 500 — never a stack or a path.
func (s *Server) internal(w http.ResponseWriter, err error) {
	slog.Error("request failed", append(requestAttrs(w), "err", err)...)
	writeFailure(w, http.StatusInternalServerError, "internal error")
}
