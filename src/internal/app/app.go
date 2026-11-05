// Package app wires the configuration, certificate authority, rule store and
// proxy together. Both front-ends (CLI and GUI) drive the proxy through this
// package so behaviour stays identical.
package app

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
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
const Version = "1.1.0"

// Options control how the runtime is created.
type Options struct {
	Config *config.Config
	// DataDir overrides the writable directory for CA and rule cache.
	DataDir string
	// Log receives structured logs. Defaults to a stdout logger.
	Log *slog.Logger
	// LogFile, when set, redirects logs to that file.
	LogFile string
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
	Log     *slog.Logger

	Trust   platform.TrustStore
	SysProx platform.SystemProxy

	logCloser func()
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

	log := opts.Log
	closer := func() {}
	if log == nil {
		log, closer = logging.NewWithFile(cfg.LogLevel, opts.LogFile)
	}

	dataDir, err := config.ResolveDataDir(firstNonEmpty(opts.DataDir, cfg.DataDir))
	if err != nil {
		closer()
		return nil, err
	}
	cfg.DataDir = dataDir

	rt := &Runtime{Config: cfg, DataDir: dataDir, Log: log, logCloser: closer}
	trust, sysprox := platform.Default()
	rt.Trust, rt.SysProx = trust, sysprox

	if !opts.NoSingleInstance {
		unlock, err := platform.Lock("CealProxy-SingleInstance")
		if err != nil {
			closer()
			return nil, err
		}
		rt.unlock = unlock
	}

	ca, err := cert.LoadOrCreate(dataDir, "ecdsa", func(f string, a ...any) { log.Info(fmt.Sprintf(f, a...)) })
	if err != nil {
		rt.release()
		return nil, fmt.Errorf("准备根证书失败: %w", err)
	}
	rt.CA = ca

	rulePath := cfg.RulesFile
	if rulePath == "" {
		rulePath = filepath.Join(dataDir, "Cealing-Host.json")
	}
	store := rules.NewStore(cfg.RulesURL, rulePath, log)
	var extras []string
	for _, dir := range config.ExecutableDirs() {
		extras = append(extras, filepath.Join(dir, "Cealing-Host.json"))
	}
	if err := store.Bootstrap(extras...); err != nil {
		rt.release()
		return nil, err
	}
	rt.Rules = store

	res := rules.NewResolver(log, 5*time.Minute)
	rt.Proxy = proxy.New(cfg, store, ca, res, log)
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
	return nil
}

// UpdateRules refreshes the rule set synchronously.
func (rt *Runtime) UpdateRules(ctx context.Context) error {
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
	if err := rt.SysProx.Enable(rt.Addr(), ""); err != nil {
		return prev, err
	}
	return prev, nil
}

// RestoreSystemProxy puts back a previously captured setting.
func (rt *Runtime) RestoreSystemProxy(prev platform.ProxySetting) error {
	if prev.Enabled && prev.Server != "" {
		return rt.SysProx.Enable(prev.Server, prev.Bypass)
	}
	return rt.SysProx.Disable()
}

// InstallCA adds the root certificate to the OS trust store.
func (rt *Runtime) InstallCA() error { return rt.Trust.Install(rt.CA) }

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
		rt.Log.Info("代理已停止")
	}
	rt.release()
}

func (rt *Runtime) release() {
	if rt.unlock != nil {
		rt.unlock()
		rt.unlock = nil
	}
	if rt.logCloser != nil {
		rt.logCloser()
		rt.logCloser = nil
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
	out := []CheckResult{
		{Item: "数据目录", OK: true, Detail: rt.DataDir},
		{Item: "根证书文件", OK: true, Detail: rt.CA.CertPath},
		{Item: "根证书受信任", OK: rt.CATrusted(), Detail: boolText(rt.CATrusted(), "已安装到系统信任库", "未安装，HTTPS 会报证书错误")},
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
	res := rules.NewResolver(rt.Log, time.Minute)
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
	start := time.Now()
	resp, err := client.Get("https://" + host + "/")
	if err != nil {
		return 0, time.Since(start), err
	}
	defer resp.Body.Close()
	return resp.StatusCode, time.Since(start), nil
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

// osStat is a tiny indirection so tests can stub file checks.
var osStat = os.Stat
