// Package app wires the configuration, certificate authority, rule store and
// proxy together. Both front-ends (CLI and GUI) drive the proxy through this
// package so behaviour stays identical.
package app

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"cealproxy/src/internal/cert"
	"cealproxy/src/internal/config"
	"cealproxy/src/internal/logging"
	"cealproxy/src/internal/platform"
	"cealproxy/src/internal/proxy"
	"cealproxy/src/internal/rules"
)

// Version is the application version.
const Version = "1.2.0"

// logFileName is the log file created inside the data directory.
const logFileName = "cealproxy.log"

// Options control how the runtime is created.
type Options struct {
	Config *config.Config
	// DataDir overrides the writable directory for CA and rule cache.
	DataDir string
	// Log receives structured logs. Defaults to a logger built from Config.
	Log *logging.Logger
	// LogFile, when set, redirects logs to that file.
	LogFile string
	// LogToStdout mirrors log entries to the console.
	LogToStdout bool
	// LogRing, when non-nil, also captures entries for an in-app log pane.
	LogRing *logging.Ring
	// NoFileLog disables the rotating log file (tests).
	NoFileLog bool
	// SkipUpdate disables the startup rule refresh.
	SkipUpdate bool
	// NoSingleInstance disables the single-instance lock (tests).
	NoSingleInstance bool
}

// Runtime is a fully wired, startable proxy instance.
type Runtime struct {
	Config  *config.Config
	DataDir string
	CA      *cert.CA
	Rules   *rules.Store
	Proxy   *proxy.Server
	Log     *logging.Logger
	// LogPath is the file receiving log entries ("" when disabled).
	LogPath string

	Trust   platform.TrustStore
	SysProx platform.SystemProxy

	unlock    func()
	updCancel context.CancelFunc
	mu        sync.Mutex
	started   bool
	addr      string
}

// New prepares the runtime: resolves the data dir, loads/generates the CA, and
// bootstrap-loads the rules. It does not start listening yet.
func New(opts Options) (*Runtime, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("缺少配置")
	}
	cfg := opts.Config
	cfg.Normalize()

	dataDir, err := config.ResolveDataDir(firstNonEmpty(opts.DataDir, cfg.DataDir))
	if err != nil {
		return nil, err
	}
	cfg.DataDir = dataDir

	// Logging: build (or extend) the logger so that every front-end gets both a
	// rotating file in the data dir and, when requested, an in-app ring buffer.
	logFile := opts.LogFile
	if logFile == "" && !opts.NoFileLog {
		logFile = filepath.Join(dataDir, logFileName)
	}
	log := opts.Log
	if log == nil {
		log = logging.New(logging.Options{
			Level:  cfg.LogLevel,
			File:   logFile,
			Stdout: opts.LogToStdout,
			Ring:   opts.LogRing,
		})
	} else if logFile != "" && log.FilePath() == "" {
		// An injected logger (the GUI) still deserves file output for post-mortem
		// debugging: attach a second sink that mirrors the same level and ring.
		log = log.WithFile(logFile, opts.LogRing)
	}

	rt := &Runtime{Config: cfg, DataDir: dataDir, Log: log, LogPath: log.FilePath()}
	trust, sysprox := platform.Default()
	rt.Trust, rt.SysProx = trust, sysprox

	if !opts.NoSingleInstance {
		unlock, err := platform.Lock("CealProxy-SingleInstance")
		if err != nil {
			rt.release()
			return nil, err
		}
		rt.unlock = unlock
	}

	log.Info("CealProxy 启动中",
		"version", Version, "data_dir", dataDir, "log_file", rt.LogPath,
		"level", log.LevelName(), "platform", runtimeOS())

	ca, err := cert.LoadOrCreate(dataDir, "ecdsa", func(f string, a ...any) { log.Info(fmt.Sprintf(f, a...)) })
	if err != nil {
		rt.release()
		return nil, fmt.Errorf("准备根证书失败: %w", err)
	}
	rt.CA = ca
	log.Debug("根证书就绪",
		"cn", ca.Cert.Subject.CommonName, "expires", ca.Cert.NotAfter.Format("2006-01-02"),
		"fingerprint", ca.Fingerprint(), "trusted", trust.Trusted(ca))

	rulePath := cfg.RulesFile
	if rulePath == "" {
		rulePath = filepath.Join(dataDir, "Cealing-Host.json")
	}
	store := rules.NewStore(cfg.RulesURL, rulePath, log.Logger)
	var extras []string
	for _, dir := range config.ExecutableDirs() {
		extras = append(extras, filepath.Join(dir, "Cealing-Host.json"))
	}
	if err := store.Bootstrap(extras...); err != nil {
		rt.release()
		return nil, err
	}
	rt.Rules = store

	res := rules.NewResolver(log.Logger, 5*time.Minute)
	res.SetDoH(cfg.DoHURL) // 空值/默认 → 1.0.0.1，"none" → 关闭 DoH 降级
	rt.Proxy = proxy.New(cfg, store, ca, res, log.Logger)
	return rt, nil
}

// Start binds the listener and kicks off background rule updates.
func (rt *Runtime) Start() error {
	rt.mu.Lock()
	if rt.started {
		rt.mu.Unlock()
		return nil
	}
	rt.mu.Unlock()

	if err := rt.Proxy.Start(); err != nil {
		rt.Log.Error("监听失败", "listen", rt.Config.Listen, "err", err)
		return err
	}
	rt.addr = rt.Proxy.Addr()

	ctx, cancel := context.WithCancel(context.Background())
	rt.updCancel = cancel
	if rt.Config.RulesUpdateHours > 0 {
		rt.Rules.StartAutoUpdate(ctx, time.Duration(rt.Config.RulesUpdateHours*float64(time.Hour)))
	}

	rt.mu.Lock()
	rt.started = true
	rt.mu.Unlock()

	rt.Log.Info("代理已启动",
		"listen", rt.Addr(), "rule_mode", rt.Config.RuleMode,
		"mitm_ports", fmt.Sprint(rt.Config.MITMPorts),
		"empty_sni", rt.Config.EmptySNI, "fallback_dns", rt.Config.FallbackToDNS,
		"rules", ruleCount(rt.Rules.Current()))
	return nil
}

// SetLogLevel switches verbosity at runtime (used by `cealproxy log --level`
// and the GUI dropdown). Returns the effective level name.
func (rt *Runtime) SetLogLevel(level string) (string, error) {
	if !logging.ValidLevel(level) {
		return rt.Log.LevelName(), fmt.Errorf("未知日志级别 %q (可用: debug/info/warn/error/off)", level)
	}
	rt.Log.SetLevel(level)
	rt.Config.LogLevel = level
	rt.Log.Info("日志级别已切换", "level", rt.Log.LevelName())
	return rt.Log.LevelName(), nil
}

// RefreshLogLevel re-applies the configured level, useful after a config change.
func (rt *Runtime) RefreshLogLevel() { rt.Log.SetLevel(rt.Config.LogLevel) }

// UpdateRules refreshes the rule set synchronously.
func (rt *Runtime) UpdateRules(ctx context.Context) error {
	rt.Log.Debug("开始更新规则", "url", rt.Config.RulesURL)
	return rt.Rules.Update(ctx)
}

// RefreshRulesAsync triggers a background rule update (used at startup).
func (rt *Runtime) RefreshRulesAsync() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		time.Sleep(500 * time.Millisecond)
		if err := rt.Rules.Update(ctx); err != nil {
			rt.Log.Warn("启动时规则更新失败，继续使用本地规则", "err", err)
		}
	}()
}

// Addr returns the listening address once started.
func (rt *Runtime) Addr() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.addr != "" {
		return rt.addr
	}
	return rt.Config.Listen
}

// ProxyURL returns the endpoint browsers should use.
func (rt *Runtime) ProxyURL() string { return "http://" + rt.Addr() }

// EnableSystemProxy points the OS proxy at this instance and returns the
// previous setting so it can be restored later.
func (rt *Runtime) EnableSystemProxy() (platform.ProxySetting, error) {
	prev, _ := rt.SysProx.Current()
	rt.Log.Info("设置系统代理", "proxy", rt.Addr(), "previous", prev.Server, "previous_enabled", prev.Enabled)
	if err := rt.SysProx.Enable(rt.Addr(), ""); err != nil {
		rt.Log.Error("设置系统代理失败", "err", err)
		return prev, err
	}
	return prev, nil
}

// RestoreSystemProxy puts back a previously captured setting.
func (rt *Runtime) RestoreSystemProxy(prev platform.ProxySetting) error {
	rt.Log.Info("还原系统代理", "server", prev.Server, "enabled", prev.Enabled)
	if prev.Enabled && prev.Server != "" {
		return rt.SysProx.Enable(prev.Server, prev.Bypass)
	}
	return rt.SysProx.Disable()
}

// InstallCA adds the root certificate to the OS trust store.
func (rt *Runtime) InstallCA() error {
	rt.Log.Info("开始安装根证书到信任库", "path", rt.CA.CertPath)
	if err := rt.Trust.Install(rt.CA); err != nil {
		rt.Log.Error("安装根证书失败", "err", err)
		return err
	}
	rt.Log.Info("根证书安装完成", "fingerprint", rt.CA.Fingerprint())
	return nil
}

// CATrusted reports whether the root certificate is trusted by the OS.
func (rt *Runtime) CATrusted() bool { return rt.Trust.Trusted(rt.CA) }

// Close stops everything and releases locks. Safe to call multiple times.
func (rt *Runtime) Close() {
	rt.mu.Lock()
	started := rt.started
	rt.started = false
	rt.mu.Unlock()

	if rt.updCancel != nil {
		rt.updCancel()
	}
	if rt.Proxy != nil {
		_ = rt.Proxy.Close()
	}
	if started {
		s := rt.Proxy.Stats().Snapshot()
		rt.Log.Info("代理已停止",
			"conn", s.ConnTotal, "tunnel", s.TunnelTotal, "mitm", s.MITMTotal,
			"rule_hit", s.RuleHit, "rule_miss", s.RuleMiss,
			"sni_replaced", s.SNIReplaced, "up_errors", s.UpErrors)
	}
	rt.release()
}

func (rt *Runtime) release() {
	if rt.unlock != nil {
		rt.unlock()
		rt.unlock = nil
	}
	if rt.Log != nil {
		rt.Log.Flush()
		rt.Log.Close()
	}
}

// IsListening reports whether the port is currently accepting connections.
func (rt *Runtime) IsListening() bool {
	c, err := net.DialTimeout("tcp", rt.Addr(), 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// CheckResult is one line of the diagnostic report.
type CheckResult struct {
	Item   string `json:"item"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Diagnose runs the self-check used by both `cealproxy check` and the GUI.
func (rt *Runtime) Diagnose() []CheckResult {
	rt.Log.Debug("开始自检")
	trusted := rt.CATrusted()
	out := []CheckResult{
		{Item: "数据目录", OK: true, Detail: rt.DataDir},
		rt.logCheck(),
		{Item: "根证书文件", OK: true, Detail: rt.CA.CertPath},
		{Item: "根证书受信任", OK: trusted, Detail: boolText(trusted, "已安装到系统信任库", "未安装，HTTPS 会报证书错误")},
	}
	if err := rt.CA.SelfTest(); err != nil {
		out = append(out, CheckResult{Item: "证书链自检", OK: false, Detail: err.Error()})
	} else {
		out = append(out, CheckResult{Item: "证书链自检", OK: true, Detail: "叶证书签发与链校验通过"})
	}
	set := rt.Rules.Current()
	if set != nil {
		out = append(out, CheckResult{Item: "规则", OK: true, Detail: fmt.Sprintf("%d 条 · %s", len(set.Rules), set.Path)})
	} else {
		out = append(out, CheckResult{Item: "规则", OK: false, Detail: "未加载"})
	}
	res := rules.NewResolver(rt.Log.Logger, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, h := range []string{"cdn.jsdelivr.net", "www.google.com"} {
		ips, err := res.Lookup(ctx, h)
		if err != nil {
			out = append(out, CheckResult{Item: "DNS " + h, OK: false, Detail: err.Error()})
			continue
		}
		out = append(out, CheckResult{Item: "DNS " + h, OK: true, Detail: ips[0].String()})
	}
	return out
}

// ProbeUpstream checks one host end-to-end through this instance.
func (rt *Runtime) ProbeUpstream(host string) (int, time.Duration, error) {
	proxyURL, err := url.Parse(rt.ProxyURL())
	if err != nil {
		return 0, 0, err
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	// The forged chain is trusted only through the CA, so verify against it.
	pool, err := rt.CA.RootPool()
	if err != nil {
		return 0, 0, err
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	rt.Log.Info("连通性探测开始", "host", host, "via", rt.ProxyURL())
	start := time.Now()
	resp, err := client.Get("https://" + host + "/")
	if err != nil {
		rt.Log.Warn("连通性探测失败", "host", host, "elapsed", time.Since(start).Round(time.Millisecond), "err", err)
		return 0, time.Since(start), err
	}
	defer resp.Body.Close()
	rt.Log.Info("连通性探测成功", "host", host, "status", resp.StatusCode,
		"elapsed", time.Since(start).Round(time.Millisecond))
	return resp.StatusCode, time.Since(start), nil
}

// logCheck reports whether the on-disk log is usable. `check` itself runs with
// logging disabled, so the path comes from the config rather than the logger.
func (rt *Runtime) logCheck() CheckResult {
	path := rt.LogPath
	if path == "" {
		path = filepath.Join(rt.DataDir, logFileName)
	}
	st, err := os.Stat(path)
	switch {
	case err == nil:
		return CheckResult{Item: "日志文件", OK: true,
			Detail: fmt.Sprintf("%s (%d KB)", path, st.Size()/1024)}
	case os.IsNotExist(err):
		return CheckResult{Item: "日志文件", OK: true,
			Detail: path + " (启动 run 后创建)"}
	default:
		return CheckResult{Item: "日志文件", OK: false, Detail: err.Error()}
	}
}

func boolText(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func ruleCount(set *rules.RuleSet) int {
	if set == nil {
		return 0
	}
	return len(set.Rules)
}
