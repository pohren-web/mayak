package fleet

import (
	"context"
	"path/filepath"
	"testing"

	"mayak/internal/secret"
	"mayak/internal/store"
)

// A bundle carries the secrets and the pinned identity from one store to
// another with a different encryption key (SPEC M2.7).
func TestBundleRoundTrip(t *testing.T) {
	ctx := context.Background()
	from := testStore(t)
	db, err := store.Open(filepath.Join(t.TempDir(), "other.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	key := make([]byte, 32)
	key[0] = 7 // another instance, another key
	box, _ := secret.New(key)
	to := &Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}

	id, err := from.CreateDevice(ctx, DeviceInput{Name: str("gw"), Host: str("10.9.0.1"), Username: str("mon"), Password: str("Poll-Pass-1"),
		WriteUsername: str("ops"), WritePassword: str("Write-Pass-1"), SNMPCommunity: str("c0mm"), Tags: &[]string{"core"}})
	if err != nil {
		t.Fatal(err)
	}
	from.PinHostKey(ctx, id, "SHA256:abc")
	if _, err := from.DB.Exec("UPDATE devices SET serial='HG1234', software_id='AB12-CD34' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	b, err := from.BundleOf(ctx, nil, []int64{id})
	if err != nil {
		t.Fatal(err)
	}
	if b[0].Password != "Poll-Pass-1" || b[0].WritePassword != "Write-Pass-1" || b[0].SNMPCommunity != "c0mm" || b[0].SSHHostKey != "SHA256:abc" {
		t.Fatalf("bundle: %+v", b[0])
	}
	x := b[0]
	ids, err := to.ImportDevices(ctx, []DeviceInput{{Name: &x.Name, Host: &x.Host, Method: &x.Method, Username: &x.Username, Password: &x.Password,
		WriteUsername: &x.WriteUsername, WritePassword: &x.WritePassword, SNMPCommunity: &x.SNMPCommunity, Tags: &x.Tags}},
		[]Pins{{SSHHostKey: x.SSHHostKey, Serial: x.Serial, SoftwareID: x.SoftwareID}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := to.GetDevice(ctx, nil, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	for name, enc := range map[string]string{"Poll-Pass-1": d.PasswordEnc, "Write-Pass-1": d.WritePasswordEnc, "c0mm": d.CommunityEnc} {
		if got, err := to.Box.Decrypt(enc); err != nil || got != name {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if *d.SSHHostKey != "SHA256:abc" || *d.Serial != "HG1234" || *d.SoftwareID != "AB12-CD34" || d.TLSFingerprint != nil {
		t.Fatalf("pins: %v %v %v %v", *d.SSHHostKey, *d.Serial, *d.SoftwareID, d.TLSFingerprint)
	}
	if same, _ := to.SameDevice(ctx, nil, "10.9.0.1", "ssh", 22); same != "already here as gw" {
		t.Fatalf("same device: %q", same)
	}
	if same, _ := to.SameDevice(ctx, nil, "10.9.0.1", "ssh", 2222); same != "" {
		t.Fatalf("another port is another device: %q", same)
	}
}
