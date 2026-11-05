// Package gui provides the WebView2 front-end. The UI is a single embedded HTML
// page; Go exposes a small JSON-RPC surface to it through webview bindings.
//
// The package is split so the "controller" logic stays testable without a real
// window: all state transitions live in Controller, while Run only owns the
// native window lifecycle.
package gui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"cealproxy/src/internal/app"
	"cealproxy/src/internal/config"
	"cealproxy/src/internal/logging"
	"cealproxy/src/internal/platform"
	"cealproxy/src/internal/rules"
)

// Status is the snapshot the UI polls / receives after each command.
type Status struct {
	Version     string            `json:"version"`
	Running     bool              `json:"running"`
	ProxyURL    string            `json:"proxy_url"`
	Listen      string            `json:"listen"`
	RuleCount   int               `json:"rule_count"`
	RuleSource  string            `json:"rule_source"`
	RuleMode    string            `json:"rule_mode"`
	EmptySNI    string            `json:"empty_sni"`
	MITMPorts   []int             `json:"mitm_ports"`
	FallbackDNS bool              `json:"fallback_dns"`
	CATrusted   bool              `json:"ca_trusted"`
	CAPath      string            `json:"ca_path"`
	CAExpires   string            `json:"ca_expires"`
	DataDir     string            `json:"data_dir"`
	SysProxy    bool              `json:"sysproxy_supported"`
	SysProxyOn  bool              `json:"sysproxy_enabled"`
	Stats       STats             `json:"stats"`
	LastError   string            `json:"last_error,omitempty"`
	Log         []string          `json:"log"`
	Checks      []app.CheckResult `json:"checks,omitempty"`
}

// STats mirrors the proxy counters for JSON.
type STats struct {
	ConnTotal   int64 `json:"conn_total"`
	TunnelTotal int64 `json:"tunnel_total"`
	MITMTotal   int64 `json:"mitm_total"`
	RuleHit     int64 `json:"rule_hit"`
	RuleMiss    int64 `json:"rule_miss"`
	SNIReplaced int64 `json:"sni_replaced"`
	UpErrors    int64 `json:"up_errors"`
}

// RuleView is one row of the rules table.
type RuleView struct {
	Index   int    `json:"index"`
	Pattern string `json:"pattern"`
	SNI     string `json:"sni"`
	Target  string `json:"target"`
	Raw     string `json:"raw"`
}

// MatchResult reports what a probe hostname resolves to.
type MatchResult struct {
	Host       string `json:"host"`
	Browser    string `json:"browser"`
	Global     string `json:"global"`
	BrowserSNI string `json:"browser_sni"`
	BrowserIP  string `json:"browser_ip"`
}

// Controller owns the runtime and serialises all UI commands.
type Controller struct {
	mu     sync.Mutex
	rt     *app.Runtime
	cfg    *config.Config
	err    string
	logBuf *ringBuffer

	sysProxyWas platform.ProxySetting
	sysProxySet bool
}

// NewController prepares the controller with the initial configuration.
func NewController(cfg *config.Config) *Controller {
	c := &Controller{cfg: cfg, logBuf: newRingBuffer(400)}
	return c
}

// ------------------------------------------------ runtime lifecycle

// Start boots the runtime if it is not running yet.
func (c *Controller) Start() (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.startLocked()
}

func (c *Controller) startLocked() (Status, error) {
	if c.rt != nil {
		return c.statusLocked(), nil
	}
	cfg := *c.cfg
	log := logging.NewWithWriter(c.logBuf, cfg.LogLevel)
	rt, err := app.New(app.Options{Config: &cfg, Log: log})
	if err != nil {
		c.err = err.Error()
		return c.statusLocked(), err
	}
	if err := rt.Start(); err != nil {
		rt.Close()
		c.err = err.Error()
		return c.statusLocked(), err
	}
	c.rt = rt
	c.err = ""
	rt.RefreshRulesAsync()
	return c.statusLocked(), nil
}

// Stop shuts the runtime down and restores the system proxy if we set it.
func (c *Controller) Stop() (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopLocked()
	return c.statusLocked(), nil
}

func (c *Controller) stopLocked() {
	if c.rt == nil {
		return
	}
	if c.sysProxySet {
		if err := c.rt.RestoreSystemProxy(c.sysProxyWas); err == nil {
			c.sysProxySet = false
		}
	}
	c.rt.Close()
	c.rt = nil
}

// Close releases everything (called when the window closes).
func (c *Controller) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopLocked()
}

// ------------------------------------------------ commands

// Status returns the current snapshot.
func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked()
}

func (c *Controller) statusLocked() Status {
	cfg := c.cfg
	st := Status{
		Version:     app.Version,
		Listen:      cfg.Listen,
		RuleMode:    cfg.RuleMode,
		EmptySNI:    cfg.EmptySNI,
		MITMPorts:   cfg.MITMPorts,
		FallbackDNS: cfg.FallbackToDNS,
		SysProxy:    true,
		LastError:   c.err,
		Log:         c.logBuf.Lines(),
	}
	if c.rt != nil {
		st.Running = true
		st.ProxyURL = c.rt.ProxyURL()
		st.CATrusted = c.rt.CATrusted()
		st.CAPath = c.rt.CA.CertPath
		st.CAExpires = c.rt.CA.Cert.NotAfter.Format("2006-01-02")
		st.DataDir = c.rt.DataDir
		if set := c.rt.Rules.Current(); set != nil {
			st.RuleCount = len(set.Rules)
			st.RuleSource = set.Path
		}
		if s := c.rt.Proxy.Stats().Snapshot(); true {
			st.Stats = STats{
				ConnTotal: s.ConnTotal, TunnelTotal: s.TunnelTotal, MITMTotal: s.MITMTotal,
				RuleHit: s.RuleHit, RuleMiss: s.RuleMiss, SNIReplaced: s.SNIReplaced, UpErrors: s.UpErrors,
			}
		}
		if c.rt.SysProx.Supported() {
			if cur, err := c.rt.SysProx.Current(); err == nil {
				st.SysProxyOn = cur.Enabled && strings.Contains(cur.Server, portOf(c.rt.Addr()))
			}
		}
	}
	return st
}

// InstallCA trusts the local root certificate.
func (c *Controller) InstallCA() (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rt == nil {
		return c.statusLocked(), fmt.Errorf("请先启动代理以生成根证书")
	}
	if err := c.rt.InstallCA(); err != nil {
		c.err = err.Error()
		return c.statusLocked(), err
	}
	c.err = ""
	return c.statusLocked(), nil
}

// SetSystemProxy toggles the OS proxy toward this instance.
func (c *Controller) SetSystemProxy(on bool) (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rt == nil {
		return c.statusLocked(), fmt.Errorf("请先启动代理")
	}
	if on {
		prev, err := c.rt.EnableSystemProxy()
		if err != nil {
			c.err = err.Error()
			return c.statusLocked(), err
		}
		c.sysProxyWas, c.sysProxySet = prev, true
	} else if c.sysProxySet {
		if err := c.rt.RestoreSystemProxy(c.sysProxyWas); err != nil {
			c.err = err.Error()
			return c.statusLocked(), err
		}
		c.sysProxySet = false
	}
	c.err = ""
	return c.statusLocked(), nil
}

// UpdateRules refreshes the rule set from the network.
func (c *Controller) UpdateRules() (Status, error) {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt == nil {
		return c.Status(), fmt.Errorf("请先启动代理")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err := rt.UpdateRules(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.err = err.Error()
		return c.statusLocked(), err
	}
	c.err = ""
	return c.statusLocked(), nil
}

// ListRules returns the rule table, optionally filtered by keyword.
func (c *Controller) ListRules(filter string) []RuleView {
	set := c.ruleset()
	if set == nil {
		return nil
	}
	filter = strings.ToLower(strings.TrimSpace(filter))
	out := make([]RuleView, 0, len(set.Rules))
	for i, r := range set.Rules {
		if filter != "" && !strings.Contains(strings.ToLower(r.Raw), filter) {
			continue
		}
		var pats []string
		for _, p := range r.Patterns {
			pats = append(pats, p.Source)
		}
		out = append(out, RuleView{
			Index:   i,
			Pattern: strings.Join(pats, ", "),
			SNI:     r.SNIDescription(),
			Target:  r.TargetDescription(),
			Raw:     r.Raw,
		})
	}
	return out
}

// Match reports how a hostname would be handled.
func (c *Controller) Match(host string) MatchResult {
	set := c.ruleset()
	res := MatchResult{Host: host}
	if set == nil {
		return res
	}
	b := set.Match(host, rules.ModeBrowser)
	g := set.Match(host, rules.ModeGlobal)
	res.Browser = describeRule(b)
	res.Global = describeRule(g)
	if b != nil {
		res.BrowserSNI = b.SNIDescription()
		res.BrowserIP = b.TargetDescription()
	}
	return res
}

// Check runs the diagnostics report.
func (c *Controller) Check() []app.CheckResult {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt == nil {
		return []app.CheckResult{{Item: "运行时", OK: false, Detail: "尚未启动"}}
	}
	return rt.Diagnose()
}

// Probe fetches a hostname through the running proxy.
func (c *Controller) Probe(host string) string {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt == nil {
		return "请先启动代理"
	}
	code, dur, err := rt.ProbeUpstream(host)
	if err != nil {
		return fmt.Sprintf("失败: %v", err)
	}
	return fmt.Sprintf("HTTP %d · %s", code, dur.Round(time.Millisecond))
}

// ApplyConfig switches listen/rule settings; requires a restart when running.
func (c *Controller) ApplyConfig(listen, ruleMode, emptySNI string, fallback bool) (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	wasRunning := c.rt != nil
	if wasRunning {
		c.stopLocked()
	}
	c.cfg.Listen = listen
	c.cfg.RuleMode = ruleMode
	c.cfg.EmptySNI = emptySNI
	c.cfg.FallbackToDNS = fallback
	c.cfg.Normalize()
	if wasRunning {
		return c.startLocked()
	}
	return c.statusLocked(), nil
}

// ExportCA copies the root certificate next to the executable.
func (c *Controller) ExportCA() (string, error) {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt == nil {
		return "", fmt.Errorf("请先启动代理")
	}
	pemPath, derPath, err := rt.CA.Export(rt.DataDir)
	if err != nil {
		return "", err
	}
	return pemPath + "\n" + derPath, nil
}

// ------------------------------------------------ helpers

func (c *Controller) ruleset() *rules.RuleSet {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt != nil {
		return rt.Rules.Current()
	}
	// Fall back to the embedded snapshot so the rules tab works before start.
	if set, err := rules.Parse(rules.Embedded, "<embedded>"); err == nil {
		return set
	}
	return nil
}

func describeRule(r *rules.Rule) string {
	if r == nil {
		return "未命中"
	}
	return r.SNIDescription() + " → " + r.TargetDescription()
}

func portOf(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[i+1:]
	}
	return addr
}

// SortRuleViews sorts by index (stable, used by tests).
func SortRuleViews(v []RuleView) {
	sort.Slice(v, func(i, j int) bool { return v[i].Index < v[j].Index })
}

// ---------------------------------------------------------------- log capture

// ringBuffer keeps the last N log lines for the in-app log pane.
type ringBuffer struct {
	mu    sync.Mutex
	max   int
	lines []string
}

func newRingBuffer(max int) *ringBuffer { return &ringBuffer{max: max} }

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		r.lines = append(r.lines, line)
	}
	if len(r.lines) > r.max {
		r.lines = r.lines[len(r.lines)-r.max:]
	}
	return len(p), nil
}

func (r *ringBuffer) Lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.lines))
	copy(out, r.lines)
	return out
}

// slogFanout is reserved for mirroring logs to a file; kept minimal.
