// Package config reads settings from the environment and bootstraps the
// secrets file. Invalid values stop the start with a message naming the
// variable (REVIEW BUG-13); unreadable key material is never replaced
// (REVIEW SEC-17).
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const AppName = "Mayak"

// Repository is where Mayak is published: its releases are asked for new
// versions, and the menu links to its source (AGPL-3.0, section 13;
// public/js/app.js, the workflows and the guides name the same).
const Repository = "pohren-web/mayak"

// Version is overridden at build time: -ldflags "-X mayak/internal/config.Version=..."
var Version = "0.8.0-dev"

type Config struct {
	DataDir string
	DBPath  string
	Port    int
	Host    string

	// HTTPS (SPEC M15): off when HTTPSPort is 0. Certificate: see internal/certs.
	HTTPSPort    int
	TLSCertFile  string
	TLSKeyFile   string
	HSTS         bool // only with a certificate browsers trust
	HTTPRedirect bool // plain HTTP answers with a redirect to HTTPS (except /api/health); on by default with HTTPS (REVIEW R16)

	SyslogPort int // UDP and TCP; 0 = no syslog receiver (SPEC M8)
	// SyslogHost: the address the syslog receiver listens on (SYSLOG_HOST,
	// --syslog-host); by default Host. Lets the web UI stay on 127.0.0.1
	// while the routers send their logs over the network.
	SyslogHost string
	// AllowedHosts: host names (beyond IP addresses, localhost, this
	// computer's name and the HTTPS certificate's names) the web server
	// answers to (ALLOWED_HOSTS, --allowed-hosts; "*" = any). Any other Host
	// header gets 421: a DNS rebinding page would otherwise use the API as
	// its own origin (attack review A9).
	AllowedHosts []string
	// TrustedProxies: addresses (or networks) of reverse proxies in front of
	// Mayak (TRUSTED_PROXIES, --trusted-proxies; queue 28). Only from them
	// are X-Forwarded-For / -Proto / -Host believed: the client's address,
	// HTTPS (Secure cookies, passkeys) and the host name the browser used.
	TrustedProxies []netip.Prefix
	// IDSTrustUDP: syslog over UDP from a router's management address may lead
	// to automatic blocks too (IDS_TRUST_UDP=true); by default only TCP may,
	// a datagram's source can be forged (REVIEW S3)
	IDSTrustUDP bool
	// FeedURL: MikroTik's upgrade server, or a mirror (SPEC M6.6); switched
	// on and off by the live setting updates.feed (ROUTEROS_FEED)
	FeedURL string
	// NVDURL: the NVD CVE API, or a mirror (SPEC M9.1); switched on and off
	// by the live setting security.nvd (NVD_FEED)
	NVDURL string
	// GeoIPURL: DB-IP's monthly country table, or a mirror ({month} =
	// YYYY-MM; queue 31); switched by the live setting security.geoip (GEOIP_FEED)
	GeoIPURL string
	// UpdateURL: our own release feed, the GitHub API's "latest release" of
	// Mayak or a mirror in its form (SPEC M0.8); switched on and off by the
	// live setting updates.mayak (MAYAK_UPDATE_CHECK)
	UpdateURL string
	LogLevel  string
	Provider  string

	EncryptionKey []byte
	AccessTTL     time.Duration
	RefreshTTL    time.Duration

	MonitorInterval      time.Duration
	MonitorConcurrency   int
	MetricsRetentionDays int
	DefaultSSHPort       int
	DefaultAPIPort       int

	AutoSeedAdmin bool
	SeedDemo      bool
	// ReadOnly (READ_ONLY=true, SPEC M16.6): this installation never writes to
	// a router — no commands, upgrades, service or channel changes, reboots,
	// blocking. Set at start only: nothing in the UI switches it off.
	ReadOnly bool
	// CopiesDir (DB_COPIES_DIR): where the copies of the database go (queue
	// 56); set at the start only, so that no web account can point it elsewhere
	CopiesDir string
}

// DataDir is the data directory the server uses: DATA_DIR, else the default
// for this system. Nothing is created (`mayak backup` reads only).
func DataDir() (string, error) { return defaultDataDir() }

func defaultDataDir() (string, error) {
	if v := os.Getenv("DATA_DIR"); v != "" {
		return filepath.Abs(v)
	}
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, AppName, "data"), nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "data"), nil
}

// LogDir: where the Windows service writes its log. Beside the data in the
// default place (%ProgramData%\Mayak\logs), else inside the data folder: the
// folder above one chosen by hand is not Mayak's - with D:\Mayak it was
// D:\logs, whose rights the installer changed and which an uninstall with the
// data deleted, whoever's files were there (audit D20). The installer scripts
// follow the same rule.
func LogDir(dataDir string) string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	own := filepath.Join(base, AppName)
	if strings.EqualFold(filepath.Clean(dataDir), filepath.Join(own, "data")) {
		return filepath.Join(own, "logs")
	}
	return filepath.Join(dataDir, "logs")
}

// intEnv parses an integer setting and checks its range.
func intEnv(name string, def, min, max int) (int, error) {
	raw, ok := os.LookupEnv(name)
	if !ok || raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s=%q: expected a whole number from %d to %d", name, raw, min, max)
	}
	return n, nil
}

func Load() (*Config, error) {
	dataDir, err := defaultDataDir()
	if err != nil {
		return nil, err
	}
	c := &Config{
		DataDir:     dataDir,
		DBPath:      filepath.Join(dataDir, "mayak.db"),
		Host:        envOr("HOST", "0.0.0.0"),
		LogLevel:    envOr("LOG_LEVEL", "info"),
		Provider:    envOr("MAYAK_PROVIDER", "mock"),
		AccessTTL:   15 * time.Minute,
		RefreshTTL:  7 * 24 * time.Hour,
		TLSCertFile: os.Getenv("TLS_CERT_FILE"),
		TLSKeyFile:  os.Getenv("TLS_KEY_FILE"),
		FeedURL:     envOr("ROUTEROS_FEED_URL", "https://upgrade.mikrotik.com/routeros"),
		NVDURL:      envOr("NVD_FEED_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
		GeoIPURL:    envOr("GEOIP_FEED_URL", "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz"),
		UpdateURL:   envOr("MAYAK_UPDATE_URL", "https://api.github.com/repos/"+Repository+"/releases/latest"),
	}
	var errs []error
	check := func(name string, def, min, max int, dst *int) {
		v, err := intEnv(name, def, min, max)
		if err != nil {
			errs = append(errs, err)
		}
		*dst = v
	}
	// a typo stops the start: it must neither leave a read-only installation
	// writing nor quietly mean "off" (audit D50)
	onOff := func(name string, def bool, dst *bool) {
		switch v := os.Getenv(name); v {
		case "":
			*dst = def
		case "true", "false":
			*dst = v == "true"
		default:
			errs = append(errs, fmt.Errorf("%s=%q: use true or false", name, v))
		}
	}
	onOff("READ_ONLY", false, &c.ReadOnly)
	c.CopiesDir = filepath.Join(c.DataDir, "copies")
	if v := strings.TrimSpace(os.Getenv("DB_COPIES_DIR")); v != "" {
		if !filepath.IsAbs(v) {
			errs = append(errs, fmt.Errorf("DB_COPIES_DIR=%q must be a full path", v))
		}
		c.CopiesDir = v
	}
	onOff("MAYAK_AUTO_SEED_ADMIN", true, &c.AutoSeedAdmin)
	onOff("SEED_DEMO", false, &c.SeedDemo)
	onOff("HTTPS_HSTS", false, &c.HSTS)
	onOff("IDS_TRUST_UDP", false, &c.IDSTrustUDP)
	var intervalMs int
	check("PORT", 3000, 1, 65535, &c.Port)
	check("HTTPS_PORT", 0, 0, 65535, &c.HTTPSPort)
	check("SYSLOG_PORT", 5514, 0, 65535, &c.SyslogPort)
	c.SyslogHost = envOr("SYSLOG_HOST", c.Host)
	if v := os.Getenv("SYSLOG_HOST"); v != "" {
		if a, err := netip.ParseAddr(v); err != nil || a.Zone() != "" {
			errs = append(errs, fmt.Errorf("SYSLOG_HOST=%q: expected an IP address, e.g. 0.0.0.0 (every interface) or an address of this computer", v))
		}
	}
	if v := os.Getenv("ALLOWED_HOSTS"); v != "" {
		hosts, err := ParseAllowedHosts(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("ALLOWED_HOSTS=%q: %v", v, err))
		}
		c.AllowedHosts = hosts
	}
	if v := os.Getenv("TRUSTED_PROXIES"); v != "" {
		p, err := ParseTrustedProxies(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("TRUSTED_PROXIES=%q: %v", v, err))
		}
		c.TrustedProxies = p
	}
	var logsDays, logsMax int // live settings (runtime.go); checked here so a typo stops the start
	check("LOGS_RETENTION_DAYS", 30, 1, 3650, &logsDays)
	check("LOGS_MAX_PER_DEVICE", 100000, 1000, 10000000, &logsMax)
	check("MONITOR_INTERVAL_MS", 60000, 1000, 24*3600*1000, &intervalMs)
	check("MONITOR_CONCURRENCY", 10, 1, 1000, &c.MonitorConcurrency)
	check("METRICS_RETENTION_DAYS", 90, 1, 3650, &c.MetricsRetentionDays)
	var trafficDays int
	check("TRAFFIC_RETENTION_DAYS", 30, 1, 3650, &trafficDays)
	check("DEFAULT_SSH_PORT", 22, 1, 65535, &c.DefaultSSHPort)
	check("DEFAULT_API_PORT", 443, 1, 65535, &c.DefaultAPIPort)
	c.MonitorInterval = time.Duration(intervalMs) * time.Millisecond
	// HTTP_REDIRECT (REVIEW R16): with HTTPS on, plain HTTP redirects to it
	// unless switched off — passwords and tokens never go over plain HTTP by
	// default; a typo stops the start rather than leaving HTTP open
	redirect := os.Getenv("HTTP_REDIRECT")
	switch redirect {
	case "":
		c.HTTPRedirect = c.HTTPSPort != 0
	case "true", "false":
		c.HTTPRedirect = redirect == "true"
	default:
		errs = append(errs, fmt.Errorf("HTTP_REDIRECT=%q: use true or false", redirect))
	}
	switch {
	case c.HTTPSPort != 0 && c.HTTPSPort == c.Port:
		errs = append(errs, fmt.Errorf("HTTPS_PORT=%d: must differ from PORT", c.HTTPSPort))
	case (c.TLSCertFile == "") != (c.TLSKeyFile == ""):
		errs = append(errs, errors.New("TLS_CERT_FILE and TLS_KEY_FILE: set both or neither"))
	case c.HTTPSPort == 0 && (c.TLSCertFile != "" || c.HSTS || redirect == "true"):
		errs = append(errs, errors.New("TLS_CERT_FILE, HTTPS_HSTS and HTTP_REDIRECT need HTTPS_PORT (e.g. 3443)"))
	}
	if u, err := url.Parse(c.FeedURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		errs = append(errs, fmt.Errorf("ROUTEROS_FEED_URL=%q: an http(s) URL of an upgrade server", c.FeedURL))
	}
	if u, err := url.Parse(c.NVDURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" {
		errs = append(errs, fmt.Errorf("NVD_FEED_URL=%q: the http(s) URL of the NVD CVE API 2.0, without a query", c.NVDURL))
	}
	if u, err := url.Parse(strings.ReplaceAll(c.GeoIPURL, "{month}", "2026-01")); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || !strings.Contains(c.GeoIPURL, "{month}") {
		errs = append(errs, fmt.Errorf("GEOIP_FEED_URL=%q: the http(s) URL of the monthly country table, with {month} for YYYY-MM", c.GeoIPURL))
	}
	if u, err := url.Parse(c.UpdateURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		errs = append(errs, fmt.Errorf("MAYAK_UPDATE_URL=%q: the http(s) URL of Mayak's latest release (GitHub API form)", c.UpdateURL))
	}
	for _, ch := range []struct{ env, key string }{{"LOG_LEVEL", "log.level"}, {"BACKUPS_MIRROR", "backups.mirror"}, {"ROUTEROS_FEED", "updates.feed"}, {"NVD_FEED", "security.nvd"}, {"GEOIP_FEED", "security.geoip"}, {"MAYAK_UPDATE_CHECK", "updates.mayak"}, {"SYSLOG_SENDERS", "logs.senders"}} {
		if v := os.Getenv(ch.env); v != "" {
			if _, err := Normalize(ch.key, v); err != nil {
				errs = append(errs, fmt.Errorf("%s=%q: %v", ch.env, v, err))
			}
		}
	}
	if c.Provider != "mock" && c.Provider != "live" {
		errs = append(errs, fmt.Errorf("MAYAK_PROVIDER=%q: expected mock or live", c.Provider))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := c.loadSecrets(); err != nil {
		return nil, err
	}
	return c, nil
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

type secretsFile struct {
	JWTSecret     string `json:"JWT_SECRET,omitempty"` // v0.2.0 only; kept when present, no longer used
	EncryptionKey string `json:"ENCRYPTION_KEY,omitempty"`
}

// loadSecrets reads DATA_DIR/.secrets.json (same format as the Node version).
// A file that exists but cannot be parsed stops the start and is left as is:
// replacing it would make every stored router password undecryptable.
func (c *Config) loadSecrets() error {
	path := KeyFile(c.DataDir)
	var s secretsFile
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("secrets file %s is unreadable (%v); refusing to start. Restore it from a backup, or set ENCRYPTION_KEY", path, err)
		}
	case errors.Is(err, os.ErrNotExist):
		if _, dbErr := os.Stat(c.DBPath); dbErr == nil && os.Getenv("ENCRYPTION_KEY") == "" {
			return fmt.Errorf("database %s exists but secrets file %s is missing: stored router passwords cannot be decrypted; refusing to start. Restore the secrets file or set ENCRYPTION_KEY", c.DBPath, path)
		}
	default:
		return fmt.Errorf("secrets file %s: %v", path, err)
	}

	changed := false
	if os.Getenv("ENCRYPTION_KEY") == "" && s.EncryptionKey == "" {
		s.EncryptionKey = randomHex(32)
		changed = true
	}
	if changed {
		if err := writeFileAtomic(path, s); err != nil {
			return fmt.Errorf("writing secrets file: %w", err)
		}
	}

	key, err := hex.DecodeString(envOr("ENCRYPTION_KEY", s.EncryptionKey))
	if err != nil || len(key) != 32 {
		return errors.New("ENCRYPTION_KEY must be exactly 64 hex characters (32 bytes)")
	}
	c.EncryptionKey = key
	return nil
}

// ExistingKey: the encryption key of the installation in dataDir as the
// server would take it (ENCRYPTION_KEY, else the secrets file), never making
// one; nil: there is none.
func ExistingKey(dataDir string) ([]byte, error) {
	v := os.Getenv("ENCRYPTION_KEY")
	if v == "" {
		path := KeyFile(dataDir)
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		var s secretsFile
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("secrets file %s is unreadable: %v", path, err)
		}
		if v = s.EncryptionKey; v == "" {
			return nil, nil
		}
	}
	key, err := hex.DecodeString(v)
	if err != nil || len(key) != 32 {
		return nil, errors.New("the encryption key must be exactly 64 hex characters (32 bytes)")
	}
	return key, nil
}

// KeyFile: the secrets file of a data folder.
func KeyFile(dataDir string) string { return filepath.Join(dataDir, ".secrets.json") }

// WriteKey makes a secrets file with this encryption key (a restored full
// copy brings its own).
func WriteKey(path string, key []byte) error {
	return writeFileAtomic(path, secretsFile{EncryptionKey: hex.EncodeToString(key)})
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// writeFileAtomic writes JSON to a temp file in the same folder, then renames
// it over the target, so a crash never leaves a half-written secrets file.
func writeFileAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secrets-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ParseTrustedProxies reads TRUSTED_PROXIES / --trusted-proxies: IP
// addresses or networks (CIDR) separated by commas. No "*": believing
// forwarded headers from anybody lets anybody choose their address.
func ParseTrustedProxies(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			n, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, fmt.Errorf("%q: expected an address or a network, e.g. 127.0.0.1 or 10.0.0.0/24", p)
			}
			if n.Bits() == 0 {
				return nil, fmt.Errorf("%q: every address cannot be a proxy", p)
			}
			out = append(out, n.Masked())
			continue
		}
		a, err := netip.ParseAddr(p)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%q: expected an address or a network, e.g. 127.0.0.1 or 10.0.0.0/24", p)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if len(out) == 0 {
		return nil, errors.New("no address given")
	}
	return out, nil
}

// ParseAllowedHosts reads ALLOWED_HOSTS / --allowed-hosts: host names
// separated by commas (lower-cased; ".example.com" also takes every name
// under it), or "*" alone for any. No ports, no addresses: IP addresses are
// always answered (attack review A9).
func ParseAllowedHosts(v string) ([]string, error) {
	var out []string
	for _, h := range strings.Split(v, ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if h == "*" {
			if strings.TrimSpace(v) != "*" {
				return nil, errors.New(`"*" (any host) stands alone`)
			}
			return []string{"*"}, nil
		}
		if !validHostName(strings.TrimPrefix(h, ".")) {
			return nil, fmt.Errorf("%q: expected host names separated by commas, e.g. mayak.example.com,admin-pc (no port, no scheme)", h)
		}
		out = append(out, h)
	}
	if len(out) == 0 {
		return nil, errors.New("no host name")
	}
	return out, nil
}

func validHostName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
