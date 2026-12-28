package secret

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func box(t *testing.T) *Box {
	b, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRoundTripAndRandomIV(t *testing.T) {
	b := box(t)
	x, _ := b.Encrypt("router-pass")
	y, _ := b.Encrypt("router-pass")
	if x == y {
		t.Fatal("same ciphertext twice: IV not random")
	}
	if !LooksEncrypted(x) {
		t.Fatalf("format: %s", x)
	}
	for _, c := range []string{x, y} {
		if p, err := b.Decrypt(c); err != nil || p != "router-pass" {
			t.Fatalf("decrypt: %q %v", p, err)
		}
	}
	if e, _ := b.Encrypt(""); e != "" {
		t.Fatal("empty secret should store nothing")
	}
}

func TestTamperedOrForeignKeyIsUnreadable(t *testing.T) {
	b := box(t)
	c, _ := b.Encrypt("secret")
	last := "00" // another last byte than it has: one in 256 ends with 00 by itself
	if strings.HasSuffix(c, last) {
		last = "01"
	}
	tampered := c[:len(c)-2] + last
	if _, err := b.Decrypt(tampered); err != ErrUnreadable {
		t.Fatalf("tampered: %v", err)
	}
	other, _ := New(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Decrypt(c); err != ErrUnreadable {
		t.Fatalf("foreign key: %v", err)
	}
	if LooksEncrypted("public") {
		t.Fatal("plain text taken for ciphertext")
	}
}

// Values written by the v0.2.0 Node server (src/crypto/aes.js) must decrypt.
func TestReadsNodeCiphertext(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	script := `
const crypto = require('crypto');
const key = Buffer.alloc(32, 7), iv = crypto.randomBytes(12);
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
const enc = Buffer.concat([c.update('from-node', 'utf8'), c.final()]);
process.stdout.write(iv.toString('hex') + ':' + c.getAuthTag().toString('hex') + ':' + enc.toString('hex'));`
	cmd := exec.Command(node, "-e", script)
	cmd.Dir = root
	cmd.Env = os.Environ()
	out, err := cmd.Output()
	if err != nil { // say why: a bare "exit status 1" from a busy machine told nothing
		var stderr []byte
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = ee.Stderr
		}
		t.Fatalf("node %s: %v\nstdout: %q\nstderr: %s", node, err, out, stderr)
	}
	if p, err := box(t).Decrypt(strings.TrimSpace(string(out))); err != nil || p != "from-node" {
		t.Fatalf("node ciphertext %q: %q %v", out, p, err)
	}
}
