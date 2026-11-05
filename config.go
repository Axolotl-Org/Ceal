package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the optional runtime configuration. Every field has a sane default,
// the tool is fully usable without a config file.
type Config struct {
	// Listen is the local proxy endpoint browsers/apps should be pointed at.
	Listen string `json:"listen"`

	// RulesURL is the upstream Cealing-Host rule source used for auto update.
	RulesURL string `json:"rules_url"`
	// RulesFile is the local rule file (cache + working copy).
	RulesFile string `json:"rules_file"`
	// RulesUpdateHours <= 0 disables the periodic background refresh.
	RulesUpdateHours float64 `json:"rules_update_hours"`

	// RuleMode decides how the '#' (browser only) and '$' (global only) flags
	// are honoured. "browser" (default) honours SNI replacement, "global"
	// honours pure DNS redirection, "all" ignores both flags.
	RuleMode string `json:"rule_mode"`

	// EmptySNI controls what happens when a rule's SNI field is "".
	// "keep" (default) keeps the original SNI, "random" invents a unique one.
	EmptySNI string `json:"empty_sni"`

	// VerifyUpstream verifies the upstream certificate chain. It is false by
	// default because a spoofed SNI almost never matches the upstream cert.
	VerifyUpstream bool `json:"verify_upstream"`

	// FallbackToDNS makes the proxy fall back to the real DNS resolution of the
	// requested host when the rule target is unreachable. Enabled by default:
	// a rule IP can be dead (or IPv6-only) while the site itself still works.
	FallbackToDNS bool `json:"fallback_to_dns"`

	// MITMPorts lists the tunnel ports that get TLS interception. An empty list
	// disables interception entirely.
	MITMPorts []int `json:"mitm_ports"`
	// MITMDisabled records an explicit "no interception" request so normalize()
	// does not silently restore the default port list.
	MITMDisabled bool `json:"-"`

	LogLevel string `json:"log_level"`

	DataDir string `json:"data_dir"`

	DialTimeoutSeconds   int `json:"dial_timeout_seconds"`
	UpstreamIdleSeconds  int `json:"upstream_idle_seconds"`
	HandshakeTimeoutSecs int `json:"handshake_timeout_seconds"`
}

const (
	defaultRulesURL   = "https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json"
	defaultListenAddr = "127.0.0.1:8899"
)

func defaultConfig() *Config {
	return &Config{
		Listen:               defaultListenAddr,
		RulesURL:             defaultRulesURL,
		RulesUpdateHours:     6,
		RuleMode:             "browser",
		EmptySNI:             "keep",
		VerifyUpstream:       false,
		FallbackToDNS:        true,
		MITMPorts:            []int{443},
		LogLevel:             "info",
		DialTimeoutSeconds:   15,
		UpstreamIdleSeconds:  90,
		HandshakeTimeoutSecs: 15,
	}
}

// loadConfig reads path when it exists and merges the values into the defaults.
func loadConfig(path string) (*Config, error) {
	cfg := defaultConfig()
	if path == "" {
		for _, cand := range configCandidates() {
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
	cfg.normalize()
	return cfg, nil
}

func configCandidates() []string {
	var out []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		out = append(out, filepath.Join(dir, "cealproxy.json"))
	}
	out = append(out, "cealproxy.json")
	return out
}

func (c *Config) normalize() {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = defaultListenAddr
	}
	if strings.TrimSpace(c.RulesURL) == "" {
		c.RulesURL = defaultRulesURL
	}
	switch strings.ToLower(strings.TrimSpace(c.RuleMode)) {
	case "browser", "global", "all":
		c.RuleMode = strings.ToLower(strings.TrimSpace(c.RuleMode))
	default:
		c.RuleMode = "browser"
	}
	switch strings.ToLower(strings.TrimSpace(c.EmptySNI)) {
	case "random", "keep", "strip":
		c.EmptySNI = strings.ToLower(strings.TrimSpace(c.EmptySNI))
	default:
		c.EmptySNI = "keep"
	}
	if len(c.MITMPorts) == 0 && !c.MITMDisabled {
		c.MITMPorts = []int{443}
	}
	if c.DialTimeoutSeconds <= 0 {
		c.DialTimeoutSeconds = 15
	}
	if c.UpstreamIdleSeconds <= 0 {
		c.UpstreamIdleSeconds = 90
	}
	if c.HandshakeTimeoutSecs <= 0 {
		c.HandshakeTimeoutSecs = 15
	}
}

func (c *Config) dialTimeout() time.Duration {
	return time.Duration(c.DialTimeoutSeconds) * time.Second
}

func (c *Config) handshakeTimeout() time.Duration {
	return time.Duration(c.HandshakeTimeoutSecs) * time.Second
}

func (c *Config) wantMITM(port string) bool {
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

// resolveDataDir picks a writable directory for the CA and the rule cache.
// Preference order: explicit value -> next to the executable -> LOCALAPPDATA.
func resolveDataDir(expl string) (string, error) {
	candidates := []string{}
	if expl != "" {
		candidates = append(candidates, expl)
	} else {
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), "cealproxy-data"))
		}
		if base := os.Getenv("LOCALAPPDATA"); base != "" {
			candidates = append(candidates, filepath.Join(base, "CealProxy"))
		}
		candidates = append(candidates, filepath.Join(os.TempDir(), "cealproxy"))
	}
	var lastErr error
	for _, dir := range candidates {
		dir, err := filepath.Abs(dir)
		if err != nil {
			lastErr = err
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			lastErr = err
			continue
		}
		probe := filepath.Join(dir, ".write-test")
		if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
			lastErr = err
			continue
		}
		_ = os.Remove(probe)
		return dir, nil
	}
	return "", fmt.Errorf("找不到可写的数据目录: %v", lastErr)
}
