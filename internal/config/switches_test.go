package config

import (
	"strings"
	"testing"
)

// Audit D50: a switch written wrong stops the start, it does not mean "off".
func TestSwitchTypoStopsTheStart(t *testing.T) {
	for _, name := range []string{"SEED_DEMO", "IDS_TRUST_UDP", "HTTPS_HSTS", "READ_ONLY", "MAYAK_AUTO_SEED_ADMIN"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DATA_DIR", t.TempDir())
			t.Setenv(name, "yes")
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s=yes: %v", name, err)
			}
		})
	}
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("SEED_DEMO", "true")
	c, err := Load()
	if err != nil || !c.SeedDemo || c.IDSTrustUDP || c.ReadOnly || !c.AutoSeedAdmin {
		t.Errorf("%+v %v", c, err)
	}
}
