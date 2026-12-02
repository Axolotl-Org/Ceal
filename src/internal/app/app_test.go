package app

import (
	"testing"

	"cealproxy/src/internal/config"
	"cealproxy/src/internal/rules"
)

func TestRuntimeNew_MissingConfig(t *testing.T) {
	_, err := New(Options{})
	if err == nil {
		t.Fatal("expected error when Config is nil")
	}
}

func TestRuntimeNew_CreatesDirectories(t *testing.T) {
	cfg := config.Default()
	rt, err := New(Options{
		Config:           cfg,
		NoSingleInstance: true,
		NoFileLog:        true,
		SkipUpdate:       true,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer rt.Close()

	if rt.DataDir == "" {
		t.Error("expected DataDir to be set")
	}
	if rt.CA == nil {
		t.Error("expected CA to be initialized")
	}
	if rt.Rules == nil {
		t.Error("expected Rules to be initialized")
	}
	if rt.Proxy == nil {
		t.Error("expected Proxy to be initialized")
	}
}

func TestRuntimeStartStop(t *testing.T) {
	cfg := config.Default()
	rt, err := New(Options{
		Config:           cfg,
		NoSingleInstance: true,
		NoFileLog:        true,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer rt.Close()

	if err := rt.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	if !rt.IsListening() {
		t.Error("expected proxy to be listening")
	}

	// Verify rules loaded
	set := rt.Rules.Current()
	if set == nil {
		t.Error("expected rules to be loaded after bootstrap")
	}
	if set != nil && len(set.Rules) == 0 {
		t.Error("expected at least some rules")
	}

	// Verify proxy URL
	url := rt.ProxyURL()
	if url == "" {
		t.Error("expected proxy URL to be set")
	}
	t.Logf("proxy URL: %s", url)

	// Stop
	rt.Close()
}

func TestRuntimeSetLogLevel(t *testing.T) {
	cfg := config.Default()
	rt, err := New(Options{
		Config:           cfg,
		NoSingleInstance: true,
		NoFileLog:        true,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer rt.Close()

	newLevel, err := rt.SetLogLevel("debug")
	if err != nil {
		t.Fatalf("SetLogLevel failed: %v", err)
	}
	if newLevel != "debug" {
		t.Errorf("expected debug, got %s", newLevel)
	}

	// Invalid level should fail
	_, err = rt.SetLogLevel("invalid-level")
	if err == nil {
		t.Error("expected error for invalid log level")
	}
}

func TestRuntimeRuleMatch(t *testing.T) {
	cfg := config.Default()
	rt, err := New(Options{
		Config:           cfg,
		NoSingleInstance: true,
		NoFileLog:        true,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer rt.Close()

	set := rt.Rules.Current()
	if set == nil {
		t.Fatal("rules not loaded")
	}

	// Unmatched host returns nil
	rule := set.Match("this-host-should-never-exist-xyz.invalid", rules.ModeBrowser)
	if rule != nil {
		t.Error("expected nil rule for non-existent host")
	}
}

func TestRuntimeAddr(t *testing.T) {
	cfg := config.Default()
	rt, err := New(Options{
		Config:           cfg,
		NoSingleInstance: true,
		NoFileLog:        true,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer rt.Close()

	// Before start, returns configured listen address
	if rt.Addr() != cfg.Listen {
		t.Errorf("before start: expected %s, got %s", cfg.Listen, rt.Addr())
	}

	if err := rt.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// After start, returns bound address (might differ from config if port was 0)
	if rt.Addr() == "" {
		t.Error("expected non-empty address after start")
	}
}

func TestFirstNonEmpty(t *testing.T) {
	tests := []struct {
		vals []string
		want string
	}{
		{nil, ""},
		{[]string{""}, ""},
		{[]string{"", "b"}, "b"},
		{[]string{"a", "b"}, "a"},
	}
	for _, tt := range tests {
		got := firstNonEmpty(tt.vals...)
		if got != tt.want {
			t.Errorf("firstNonEmpty(%v) = %q, want %q", tt.vals, got, tt.want)
		}
	}
}

func TestRuleCount(t *testing.T) {
	if ruleCount(nil) != 0 {
		t.Error("nil set should have 0 rules")
	}
	set := &rules.RuleSet{}
	if ruleCount(set) != 0 {
		t.Error("empty set should have 0 rules")
	}
}

func TestBoolText(t *testing.T) {
	if boolText(true, "yes", "no") != "yes" {
		t.Error("expected 'yes'")
	}
	if boolText(false, "yes", "no") != "no" {
		t.Error("expected 'no'")
	}
}
