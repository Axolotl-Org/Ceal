package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultsAreUsable(t *testing.T) {
	c := Default()
	c.Normalize()
	if c.Listen != DefaultListen {
		t.Errorf("listen = %q", c.Listen)
	}
	if len(c.MITMPorts) != 1 || c.MITMPorts[0] != 443 {
		t.Errorf("mitm ports = %v", c.MITMPorts)
	}
	if !c.FallbackToDNS {
		t.Error("fallback_to_dns should default to true")
	}
	if c.RuleMode != "browser" || c.EmptySNI != "keep" {
		t.Errorf("bad defaults: %s / %s", c.RuleMode, c.EmptySNI)
	}
}

func TestNormalizeClampsInvalidValues(t *testing.T) {
	c := &Config{RuleMode: "bogus", EmptySNI: "nope", DialTimeoutSeconds: -1}
	c.Normalize()
	if c.RuleMode != "browser" || c.EmptySNI != "keep" {
		t.Errorf("invalid values not clamped: %+v", c)
	}
	if c.DialTimeoutSeconds <= 0 || c.HandshakeTimeoutSecs <= 0 || c.UpstreamIdleSeconds <= 0 {
		t.Errorf("timeouts not defaulted: %+v", c)
	}
}

func TestMITMDisabledIsRespected(t *testing.T) {
	c := &Config{MITMDisabled: true}
	c.Normalize()
	if len(c.MITMPorts) != 0 {
		t.Errorf("explicit no-mitm must not be overwritten, got %v", c.MITMPorts)
	}
}

func TestWantMITM(t *testing.T) {
	c := Default()
	if !c.WantMITM("443") {
		t.Error("443 should be intercepted by default")
	}
	if c.WantMITM("8080") || c.WantMITM("abc") {
		t.Error("unexpected port intercepted")
	}
	c.MITMPorts = []int{443, 8443}
	if !c.WantMITM("8443") {
		t.Error("custom port not honoured")
	}
}

func TestLoadFileAndOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ConfigFileName)
	body := `{"listen":"127.0.0.1:9000","rule_mode":"global","rules_update_hours":0}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:9000" || c.RuleMode != "global" {
		t.Errorf("file values not applied: %+v", c)
	}
	// Unspecified fields keep their defaults.
	if !c.FallbackToDNS || len(c.MITMPorts) != 1 {
		t.Errorf("defaults lost when merging: %+v", c)
	}
}

func TestLoadMissingFileIsNotAnError(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatalf("missing config should not fail: %v", err)
	}
	if c.Listen != DefaultListen {
		t.Errorf("unexpected listen: %s", c.Listen)
	}
}

func TestLoadRejectsBrokenJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("expected a parse error")
	}
}

func TestResolveDataDirCreatesWritableDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "data")
	got, err := ResolveDataDir(dir)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if st, err := os.Stat(got); err != nil || !st.IsDir() {
		t.Errorf("data dir not created: %s", got)
	}
}

func TestSaveAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", ConfigFileName)
	c := Default()
	c.Listen = "127.0.0.1:9050"
	c.DoHURL = "https://dns.example/dns-query"
	if err := c.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	re, err := Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if re.Listen != "127.0.0.1:9050" || re.DoHURL != "https://dns.example/dns-query" {
		t.Errorf("round trip lost values: %+v", re)
	}
	// Saving with defaults keeps the DoH field populated.
	def := Default()
	if err := def.Save(filepath.Join(dir, "def.json")); err != nil {
		t.Fatalf("save default: %v", err)
	}
	re2, err := Load(filepath.Join(dir, "def.json"))
	if err != nil {
		t.Fatalf("reload default: %v", err)
	}
	if re2.DoHURL != DefaultDoHURL {
		t.Errorf("default doh_url lost: %q", re2.DoHURL)
	}
}
