// Package config holds the runtime configuration shared by the CLI and GUI
// front-ends, plus the portable data-directory resolution logic.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultRulesURL is the upstream Cealing-Host rule source.
const DefaultRulesURL = "https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json"

// DefaultListen is the local proxy endpoint.
const DefaultListen = "127.0.0.1:8899"

// DefaultDoHURL is the DNS-over-HTTPS endpoint used when a rule pins no IP.
const DefaultDoHURL = "https://1.0.0.1/dns-query"

// Config is the optional runtime configuration. Every field has a sane default,
// so both binaries are fully usable without a config file.
type Config struct {
	// Listen is the local proxy endpoint browsers/apps should be pointed at.
	Listen string `json:"listen"`

	// RulesURL is the upstream Cealing-Host rule source used for auto update.
	RulesURL string `json:"rules_url"`
	// RulesFile overrides the local rule cache path (default: <data>/Cealing-Host.json).
	RulesFile string `json:"rules_file"`
	// RulesUpdateHours <= 0 disables the periodic background refresh.
	RulesUpdateHours float64 `json:"rules_update_hours"`

	// RuleMode decides how the '#' (browser only) and '$' (global only) flags
	// are honoured. "browser" (default), "global" or "all".
	RuleMode string `json:"rule_mode"`

	// EmptySNI controls what happens when a rule's SNI field is "".
	// "keep" (default) keeps the original SNI, "random" invents one,
	// "strip" removes the extension.
	EmptySNI string `json:"empty_sni"`

	// VerifyUpstream verifies the upstream certificate chain. It is false by
	// default because a spoofed SNI almost never matches the upstream cert.
	VerifyUpstream bool `json:"verify_upstream"`

	// FallbackToDNS falls back to the real DNS resolution of the requested host
	// when the rule target is unreachable.
	FallbackToDNS bool `json:"fallback_to_dns"`

	// DoHURL is the DNS-over-HTTPS endpoint used as a degradation path when a
	// rule's target IP is empty. "" enables the default (1.0.0.1); a value
	// without an https:// prefix disables the fallback entirely.
	DoHURL string `json:"doh_url"`

	// MITMPorts lists the tunnel ports that get TLS interception. An empty
	// list disables interception entirely.
	MITMPorts []int `json:"mitm_ports"`

	// MITMDisabled records an explicit "no interception" request so Normalize
	// does not silently restore the default port list.
	MITMDisabled bool `json:"-"`

	LogLevel string `json:"log_level"`

	DataDir string `json:"data_dir"`

	DialTimeoutSeconds   int `json:"dial_timeout_seconds"`
	UpstreamIdleSeconds  int `json:"upstream_idle_seconds"`
	HandshakeTimeoutSecs int `json:"handshake_timeout_seconds"`
}

// Default returns a configuration with every field populated.
func Default() *Config {
	return &Config{
		Listen:               DefaultListen,
		RulesURL:             DefaultRulesURL,
		RulesUpdateHours:     6,
		RuleMode:             "browser",
		EmptySNI:             "keep",
		VerifyUpstream:       false,
		FallbackToDNS:        true,
		DoHURL:               DefaultDoHURL,
		MITMPorts:            []int{443},
		LogLevel:             "info",
		DialTimeoutSeconds:   15,
		UpstreamIdleSeconds:  90,
		HandshakeTimeoutSecs: 15,
	}
}

// Load reads path when it exists and merges the values into the defaults.
// An empty path probes the default locations next to the executable.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		for _, cand := range Candidates() {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				path = cand
				break
			}
		}
	}
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("读取配置失败: %w", err)
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("解析配置失败 (%s): %w", path, err)
	}
	cfg.Normalize()
	return cfg, nil
}

// ConfigFileName is the default config file name.
const ConfigFileName = "ceal-config.json"

// Candidates lists the default config file locations.
func Candidates() []string {
	var out []string
	for _, dir := range ExecutableDirs() {
		out = append(out, filepath.Join(dir, ConfigFileName))
	}
	out = append(out, ConfigFileName)
	return out
}

// Save writes the config back to the given file path, creating the directory
// when needed. When path is empty the first candidate location is used.
func (c *Config) Save(path string) error {
	if path == "" {
		cands := Candidates()
		if len(cands) == 0 {
			return fmt.Errorf("没有可用的配置文件位置")
		}
		path = cands[0]
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	c.Normalize()
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(path, data); err != nil {
		return fmt.Errorf("写入配置失败 (%s): %w", path, err)
	}
	return nil
}

// writeFileAtomic replaces path via a temp file + rename, retrying briefly.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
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
	var lastErr error
	for i := 0; i < 5; i++ {
		if err := os.Rename(name, path); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return lastErr
}

// ExecutableDirs returns the directory of the running binary.
func ExecutableDirs() []string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	return []string{filepath.Dir(exe)}
}

// Normalize clamps every field into a supported value.
func (c *Config) Normalize() {
	clampString(&c.Listen, DefaultListen)
	clampString(&c.RulesURL, DefaultRulesURL)

	// An explicitly disabled DoH stays disabled; an omitted or empty field enables the default.
	switch strings.ToLower(strings.TrimSpace(c.DoHURL)) {
	case "", "default":
		c.DoHURL = DefaultDoHURL
	case "none", "off", "disabled":
		c.DoHURL = "none"
	}

	clampEnum(&c.RuleMode, ModeBrowser, ModeGlobal, ModeAll)
	clampEnum(&c.EmptySNI, EmptySNIKeep, EmptySNIRandom, EmptySNIStrip)

	if len(c.MITMPorts) == 0 && !c.MITMDisabled {
		c.MITMPorts = []int{443}
	}
	clampPositive(&c.DialTimeoutSeconds, 15)
	clampPositive(&c.UpstreamIdleSeconds, 90)
	clampPositive(&c.HandshakeTimeoutSecs, 15)
}

// Mode constants.
const (
	ModeBrowser = "browser"
	ModeGlobal  = "global"
	ModeAll     = "all"
)

// EmptySNI policy constants.
const (
	EmptySNIKeep   = "keep"
	EmptySNIRandom = "random"
	EmptySNIStrip  = "strip"
)

// clampString sets s to def when it is empty/whitespace-only.
func clampString(s *string, def string) {
	if strings.TrimSpace(*s) == "" {
		*s = def
	}
}

// clampEnum sets s to the first valid value (first of vals) when its current
// trimmed/lowercased value is not in the allowed set.
func clampEnum(s *string, allowed ...string) {
	v := strings.ToLower(strings.TrimSpace(*s))
	for _, a := range allowed {
		if v == a {
			*s = v
			return
		}
	}
	*s = allowed[0]
}

// clampPositive ensures v > 0, falling back to def.
func clampPositive(v *int, def int) {
	if *v <= 0 {
		*v = def
	}
}

// DialTimeout is the TCP connect timeout.
func (c *Config) DialTimeout() time.Duration {
	return time.Duration(c.DialTimeoutSeconds) * time.Second
}

// HandshakeTimeout bounds both the client-side and upstream TLS handshakes.
func (c *Config) HandshakeTimeout() time.Duration {
	return time.Duration(c.HandshakeTimeoutSecs) * time.Second
}

// WantMITM reports whether the given tunnel port gets TLS interception.
func (c *Config) WantMITM(port string) bool {
	n, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	for _, p := range c.MITMPorts {
		if p == n {
			return true
		}
	}
	return false
}

// ResolveDataDir picks a writable directory for the CA and the rule cache.
// Preference order: explicit value -> next to the executable -> LOCALAPPDATA.
func ResolveDataDir(explicit string) (string, error) {
	var candidates []string
	if explicit != "" {
		candidates = append(candidates, explicit)
	} else {
		for _, dir := range ExecutableDirs() {
			candidates = append(candidates, filepath.Join(dir, "cealproxy-data"))
		}
		if base := os.Getenv("LOCALAPPDATA"); base != "" {
			candidates = append(candidates, filepath.Join(base, "CealProxy"))
		}
		candidates = append(candidates, filepath.Join(os.TempDir(), "cealproxy"))
	}
	var lastErr error
	for _, dir := range candidates {
		abs, err := filepath.Abs(dir)
		if err != nil {
			lastErr = err
			continue
		}
		if err := os.MkdirAll(abs, 0o755); err != nil {
			lastErr = err
			continue
		}
		probe := filepath.Join(abs, ".write-test")
		if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
			lastErr = err
			continue
		}
		_ = os.Remove(probe)
		return abs, nil
	}
	return "", fmt.Errorf("找不到可写的数据目录: %v", lastErr)
}
