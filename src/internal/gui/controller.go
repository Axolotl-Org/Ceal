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
	"os"
	"path/filepath"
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
	DoHURL      string            `json:"doh_url"`
	DoHOn       bool              `json:"doh_on"`
	DoHEndpoint string            `json:"doh_endpoint"`
	CATrusted   bool              `json:"ca_trusted"`
	CAPath      string            `json:"ca_path"`
	CAExpires   string            `json:"ca_expires"`
	DataDir     string            `json:"data_dir"`
	SysProxy    bool              `json:"sysproxy_supported"`
	SysProxyOn  bool              `json:"sysproxy_enabled"`
	Stats       ProxyStats        `json:"stats"`
	LastError   string            `json:"last_error,omitempty"`
	Log         []string          `json:"log"`
	LogLevel    string            `json:"log_level"`
	LogFile     string            `json:"log_file"`
	LogSeq      uint64            `json:"log_seq"`
	LogTotal    uint64            `json:"log_total"`
	LogDropped  uint64            `json:"log_dropped"`
	LogCapacity int               `json:"log_capacity"`
	Checks      []app.CheckResult `json:"checks,omitempty"`
}

// ProxyStats mirrors the proxy counters for JSON serialization.
type ProxyStats struct {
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
	cfgPath string // config file the settings page persists to ("" = default)
	err    string
	ring   *logging.Ring
	log    *logging.Logger
	logLvl string

	sysProxyWas platform.ProxySetting
	sysProxySet bool
}

// NewController prepares the controller with the initial configuration.
// cfgPath, when empty, resolves to the first default candidate (exe dir).
func NewController(cfg *config.Config, cfgPath ...string) *Controller {
	path := ""
	if len(cfgPath) > 0 {
		path = cfgPath[0]
	}
	if path == "" {
		if cands := config.Candidates(); len(cands) > 0 {
			path = cands[0]
		}
	}
	return &Controller{
		cfg:     cfg,
		cfgPath: path,
		ring:    logging.NewRing(2000),
		logLvl:  cfg.LogLevel,
	}
}

// logger returns a logger for controller-level messages (before/independent of
// the runtime). It always feeds the GUI ring buffer.
func (c *Controller) logger() *logging.Logger {
	if c.log == nil {
		c.log = logging.New(logging.Options{Level: c.logLvl, Ring: c.ring})
	}
	return c.log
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
	log := c.logger()
	log.SetLevel(c.logLvl)
	rt, err := app.New(app.Options{
		Config:  &cfg,
		Log:     log,
		LogRing: c.ring,
	})
	if err != nil {
		c.err = err.Error()
		log.Error("启动失败", "err", err)
		return c.statusLocked(), err
	}
	if err := rt.Start(); err != nil {
		rt.Close()
		c.err = err.Error()
		return c.statusLocked(), err
	}
	c.rt = rt
	c.log = rt.Log // runtime may have extended our logger with a file sink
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
		Log:         c.ring.Lines(),
		LogLevel:    c.logLvl,
		LogFile:     c.logger().FilePath(),
		LogSeq:      c.ring.Seq(),
	}
	st.DoHURL = cfg.DoHURL
	st.DoHOn = st.DoHURL != "" && st.DoHURL != "none"
	if st.DoHOn {
		st.DoHEndpoint = st.DoHURL
	}
	st.LogTotal, st.LogDropped, st.LogCapacity = c.ring.Stats()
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
		s := c.rt.Proxy.Stats().Snapshot()
		st.Stats = ProxyStats{
			ConnTotal: s.ConnTotal, TunnelTotal: s.TunnelTotal, MITMTotal: s.MITMTotal,
			RuleHit: s.RuleHit, RuleMiss: s.RuleMiss, SNIReplaced: s.SNIReplaced, UpErrors: s.UpErrors,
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

// ApplyConfig switches listen/rule/DoH settings; requires a restart when
// running. The values are also persisted to the config file so the next
// launch (CLI or GUI) keeps them.
func (c *Controller) ApplyConfig(listen, ruleMode, emptySNI string, fallback bool, dohURL string) (Status, error) {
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
	c.cfg.DoHURL = dohURL
	c.cfg.Normalize()
	// Persist best-effort: a failed write must not block applying settings.
	if err := c.cfg.Save(c.cfgPath); err != nil {
		c.err = "配置已应用但写入文件失败: " + err.Error()
	} else {
		c.err = ""
	}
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

// TestDoH probes the given DoH endpoint (or the configured one when empty) by
// resolving a well-known domain through it. It reports the resolved IPs so the
// user can confirm the degradation path works before relying on it.
func (c *Controller) TestDoH(endpoint string) (string, error) {
	ep := strings.TrimSpace(endpoint)
	c.mu.Lock()
	if ep == "" {
		if c.cfg.DoHURL == "none" {
			c.mu.Unlock()
			return "", fmt.Errorf("DoH 降级已关闭，请先在设置中启用")
		}
		ep = c.cfg.DoHURL
	}
	c.mu.Unlock()
	if !strings.HasPrefix(strings.ToLower(ep), "https://") {
		return "", fmt.Errorf("DoH 地址必须以 https:// 开头: %s", ep)
	}
	res := rules.NewResolver(nil, time.Minute)
	res.SetDoH(ep)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ips, err := res.LookupDoH(ctx, "cdn.jsdelivr.net")
	if err != nil {
		return "", fmt.Errorf("DoH 测试失败 (%s): %w", ep, err)
	}
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return ep + " → " + strings.Join(parts, ", "), nil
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

// ---------------------------------------------------------------- logs

// LogQuery selects a slice of the log buffer for the UI.
type LogQuery struct {
	// After limits the result to entries newer than this sequence number.
	After uint64 `json:"after"`
	// Level is the minimum level tag ("DBG"/"INF"/"WRN"/"ERR"), empty = all.
	Level string `json:"level"`
	// Search is a case-insensitive substring filter.
	Search string `json:"search"`
	// Limit caps the number of returned entries (newest are kept).
	Limit int `json:"limit"`
}

// LogPage is the response for a log query.
type LogPage struct {
	Entries []logging.Entry `json:"entries"`
	Seq     uint64          `json:"seq"`
	Total   uint64          `json:"total"`
	Dropped uint64          `json:"dropped"`
	Level   string          `json:"level"`
	File    string          `json:"file"`
}

// levelRank orders the tags so "WRN" includes warnings and errors.
func levelRank(tag string) int {
	switch tag {
	case "DBG":
		return 0
	case "INF":
		return 1
	case "WRN":
		return 2
	case "ERR":
		return 3
	}
	return 0
}

// Logs returns the filtered log slice.
func (c *Controller) Logs(q LogQuery) LogPage {
	c.mu.Lock()
	level := c.logLvl
	file := c.logger().FilePath()
	c.mu.Unlock()

	entries := c.ring.Since(q.After)
	if q.Level != "" {
		min := levelRank(strings.ToUpper(strings.TrimSpace(q.Level)))
		filtered := make([]logging.Entry, 0, len(entries))
		for _, e := range entries {
			if levelRank(e.Level) >= min {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}
	if s := strings.ToLower(strings.TrimSpace(q.Search)); s != "" {
		filtered := make([]logging.Entry, 0, len(entries))
		for _, e := range entries {
			if strings.Contains(strings.ToLower(e.Line), s) {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}
	limit := q.Limit
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	total, dropped, _ := c.ring.Stats()
	return LogPage{
		Entries: entries,
		Seq:     c.ring.Seq(),
		Total:   total,
		Dropped: dropped,
		Level:   level,
		File:    file,
	}
}

// SetLogLevel switches verbosity at runtime.
// It must not call Logs() while holding c.mu: Logs() takes the same lock.
func (c *Controller) SetLogLevel(level string) (LogPage, error) {
	c.mu.Lock()
	if !logging.ValidLevel(level) {
		c.mu.Unlock()
		return c.Logs(LogQuery{}), fmt.Errorf("未知日志级别 %q", level)
	}
	c.logLvl = level
	c.cfg.LogLevel = level
	log := c.logger()
	log.SetLevel(level)
	if c.rt != nil {
		c.rt.SetLogLevel(level)
	}
	c.mu.Unlock()

	log.Info("日志级别已切换", "level", log.LevelName())
	return c.Logs(LogQuery{}), nil
}

// ClearLogs empties the in-memory buffer (the file is left untouched).
func (c *Controller) ClearLogs() (LogPage, error) {
	c.ring.Clear()
	c.logger().Info("日志缓冲已清空（文件保留）", "file", c.logger().FilePath())
	return c.Logs(LogQuery{}), nil
}

// ExportLogs writes the current buffer to a file and returns its path.
func (c *Controller) ExportLogs(path string) (string, error) {
	if path == "" {
		path = filepath.Join(c.exportDir(), "cealproxy-log-"+time.Now().Format("20060102-150405")+".log")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, line := range c.ring.Lines() {
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		return "", err
	}
	c.logger().Info("日志已导出", "path", path)
	return path, nil
}

// LogFile returns the rotating log file path ("" if disabled).
func (c *Controller) LogFile() string { return c.logger().FilePath() }

// exportDir prefers the data dir, falling back to the temp directory.
func (c *Controller) exportDir() string {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt != nil {
		return rt.DataDir
	}
	dir, err := config.ResolveDataDir(c.cfg.DataDir)
	if err != nil {
		return os.TempDir()
	}
	return dir
}
