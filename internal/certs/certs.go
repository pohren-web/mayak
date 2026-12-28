// Package certs provides the certificate of the built-in HTTPS listener
// (SPEC M15, REVIEW SEC-8), in this order:
//
//  1. TLS_CERT_FILE / TLS_KEY_FILE;
//  2. DATA_DIR/tls/server.crt and server.key — your own certificate, e.g.
//     from an internal CA; replaced files are picked up without a restart;
//  3. otherwise a self-signed certificate, made on first start in
//     DATA_DIR/tls/self-signed.crt|.key, valid 397 days and renewed 30 days
//     before it expires (browsers warn once; compare the fingerprint).
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	validity  = 397 * 24 * time.Hour // the most browsers accept for a server certificate
	renewLeft = 30 * 24 * time.Hour
)

// Now is the clock (tests move it).
var Now = time.Now

// Manager serves the current certificate and keeps it fresh.
type Manager struct {
	certFile, keyFile string
	selfSigned        bool

	mu      sync.RWMutex
	cert    *tls.Certificate
	leaf    *x509.Certificate
	modTime time.Time
}

// Open picks the certificate for dataDir (see the package comment).
func Open(dataDir, certFile, keyFile string) (*Manager, error) {
	if certFile != "" || keyFile != "" {
		m := &Manager{certFile: certFile, keyFile: keyFile}
		return m, m.load()
	}
	dir := filepath.Join(dataDir, "tls")
	own := &Manager{certFile: filepath.Join(dir, "server.crt"), keyFile: filepath.Join(dir, "server.key")}
	if exists(own.certFile) || exists(own.keyFile) {
		return own, own.load()
	}
	m := &Manager{certFile: filepath.Join(dir, "self-signed.crt"), keyFile: filepath.Join(dir, "self-signed.key"), selfSigned: true}
	if err := m.load(); err != nil {
		if exists(m.certFile) || exists(m.keyFile) {
			slog.Warn("self-signed HTTPS certificate unreadable, making a new one", "err", err)
		}
		if err := m.create(); err != nil {
			return nil, err
		}
	}
	if _, err := m.Refresh(); err != nil {
		return nil, err
	}
	return m, nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func (m *Manager) load() error {
	pair, err := tls.LoadX509KeyPair(m.certFile, m.keyFile)
	if err != nil {
		return fmt.Errorf("HTTPS certificate %s / key %s: %w", m.certFile, m.keyFile, err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("HTTPS certificate %s: %w", m.certFile, err)
	}
	st, _ := os.Stat(m.certFile)
	m.mu.Lock()
	m.cert, m.leaf = &pair, leaf
	if st != nil {
		m.modTime = st.ModTime()
	}
	m.mu.Unlock()
	return nil
}

// create makes a new self-signed certificate for this machine's names and
// addresses and saves it (key readable by the owner only).
func (m *Manager) create() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	dns, ips := []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	if host != "" {
		dns = append(dns, strings.ToLower(host))
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				ips = append(ips, n.IP)
			}
		}
	}
	now := Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Mayak " + host, Organization: []string{"Mayak (self-signed)"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.certFile), 0o700); err != nil {
		return err
	}
	if err := writeAtomic(m.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	if err := writeAtomic(m.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	if err := m.load(); err != nil {
		return err
	}
	slog.Info("made a self-signed HTTPS certificate", "sha256", m.Fingerprint(), "valid until", m.NotAfter().Format(time.DateOnly), "names", strings.Join(dns, ","))
	return nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tls-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	os.Chmod(tmp.Name(), mode)
	return os.Rename(tmp.Name(), path)
}

// Refresh renews a self-signed certificate that expires within 30 days, and
// reloads your own certificate when its file changed. true = a new certificate
// is served from now on.
func (m *Manager) Refresh() (bool, error) {
	if m.selfSigned {
		if m.NotAfter().Sub(Now()) > renewLeft {
			return false, nil
		}
		return true, m.create()
	}
	st, err := os.Stat(m.certFile)
	if err != nil {
		return false, err
	}
	m.mu.RLock()
	same := st.ModTime().Equal(m.modTime)
	m.mu.RUnlock()
	if same {
		return false, nil
	}
	old := m.Fingerprint()
	if err := m.load(); err != nil {
		return false, err // keep serving the previous one
	}
	return old != m.Fingerprint(), nil
}

// GetCertificate is tls.Config.GetCertificate.
func (m *Manager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil, errors.New("no certificate")
	}
	return m.cert, nil
}

// Fingerprint: SHA-256 of the certificate, hex with colons (as browsers show it).
func (m *Manager) Fingerprint() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.leaf == nil {
		return ""
	}
	sum := sha256.Sum256(m.leaf.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(sum))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func (m *Manager) NotAfter() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.leaf == nil {
		return time.Time{}
	}
	return m.leaf.NotAfter
}

// SelfSigned: the certificate was made by the server (not your own).
func (m *Manager) SelfSigned() bool { return m.selfSigned }

// Files: where the certificate and key are read from.
func (m *Manager) Files() (cert, key string) { return m.certFile, m.keyFile }

// Names: the DNS names the current certificate is for (lower case). A
// browser that reaches the server under one of them is not a DNS rebinding
// page (attack review A9, api/hosts.go).
func (m *Manager) Names() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.leaf == nil {
		return nil
	}
	out := make([]string, 0, len(m.leaf.DNSNames))
	for _, n := range m.leaf.DNSNames {
		out = append(out, strings.ToLower(n))
	}
	return out
}
