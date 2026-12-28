package certs

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(name string) string { return filepath.Join("..", "..", "test", "fixtures", "tls", name) }

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSelfSignedIsMadeOnceAndReused(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !m.SelfSigned() || len(m.Fingerprint()) != 95 { // 32 bytes as XX:XX:...
		t.Fatalf("self-signed %v, fingerprint %q", m.SelfSigned(), m.Fingerprint())
	}
	c, _ := m.GetCertificate(&tls.ClientHelloInfo{})
	if c == nil || !strings.Contains(strings.Join(m.leaf.DNSNames, ","), "localhost") || len(m.leaf.IPAddresses) < 2 {
		t.Fatalf("names %v, addresses %v", m.leaf.DNSNames, m.leaf.IPAddresses)
	}
	if left := time.Until(m.NotAfter()); left < 390*24*time.Hour || left > 398*24*time.Hour {
		t.Fatalf("valid for %v, want 397 days", left)
	}
	again, err := Open(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint() != m.Fingerprint() {
		t.Fatal("a restart made a new certificate: every browser would warn again")
	}
}

func TestSelfSignedIsRenewedBeforeItExpires(t *testing.T) {
	m, err := Open(t.TempDir(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	old, oldEnd := m.Fingerprint(), m.NotAfter()
	if changed, _ := m.Refresh(); changed {
		t.Fatal("renewed a fresh certificate")
	}
	Now = func() time.Time { return oldEnd.Add(-10 * 24 * time.Hour) }
	defer func() { Now = time.Now }()
	changed, err := m.Refresh()
	if err != nil || !changed || m.Fingerprint() == old || !m.NotAfter().After(oldEnd) {
		t.Fatalf("renewal: changed %v err %v, still %s until %v", changed, err, m.Fingerprint(), m.NotAfter())
	}
}

func TestBrokenSelfSignedIsReplaced(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "tls"), 0o700)
	os.WriteFile(filepath.Join(dir, "tls", "self-signed.crt"), []byte("garbage"), 0o600)
	m, err := Open(dir, "", "")
	if err != nil || m.Fingerprint() == "" {
		t.Fatalf("a broken self-signed certificate stopped the start: %v", err)
	}
}

// Your own certificate in DATA_DIR/tls is used as is and picked up again
// when the file is replaced (e.g. renewed by an internal CA).
func TestOwnCertificateAndHotReplace(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "tls", "server.crt"), filepath.Join(dir, "tls", "server.key")
	copyFile(t, fixture("router-a.crt"), crt)
	copyFile(t, fixture("router-a.key"), key)
	m, err := Open(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if m.SelfSigned() || m.leaf.Subject.CommonName != "router-a.test" {
		t.Fatalf("own certificate not used: %v %q", m.SelfSigned(), m.leaf.Subject.CommonName)
	}
	a := m.Fingerprint()
	copyFile(t, fixture("router-b.crt"), crt)
	copyFile(t, fixture("router-b.key"), key)
	later := time.Now().Add(time.Minute)
	os.Chtimes(crt, later, later)
	changed, err := m.Refresh()
	if err != nil || !changed || m.Fingerprint() == a || m.leaf.Subject.CommonName != "router-b.test" {
		t.Fatalf("replaced file not picked up: %v %v %q", changed, err, m.leaf.Subject.CommonName)
	}
}

// A half-installed own certificate is an error, not a silent fall-back to a
// self-signed one.
func TestIncompleteOwnCertificateStopsTheStart(t *testing.T) {
	dir := t.TempDir()
	copyFile(t, fixture("router-a.crt"), filepath.Join(dir, "tls", "server.crt"))
	if _, err := Open(dir, "", ""); err == nil || !strings.Contains(err.Error(), "server.key") {
		t.Fatalf("want an error naming server.key, got %v", err)
	}
}

func TestExplicitFiles(t *testing.T) {
	m, err := Open(t.TempDir(), fixture("router-b.crt"), fixture("router-b.key"))
	if err != nil || m.SelfSigned() || m.leaf.Subject.CommonName != "router-b.test" {
		t.Fatalf("TLS_CERT_FILE not used: %v", err)
	}
}
