package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const version = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		if isDoubleClicked() {
			runInteractive()
			return
		}
		printUsage()
		return
	}
	cmd := strings.ToLower(os.Args[1])
	args := os.Args[2:]
	var err error
	switch cmd {
	case "run", "serve", "start":
		err = cmdRun(args)
	case "ca":
		err = cmdCA(args)
	case "rules":
		err = cmdRules(args)
	case "check", "doctor":
		err = cmdCheck(args)
	case "version", "-v", "--version":
		fmt.Printf("CealProxy %s (%s/%s, %s)\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", cmd)
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`CealProxy ` + version + ` - 本地反向代理 / TLS 剥离 / SNI 替换 (Cealing-Host 规则)

用法:
  cealproxy run [选项]        启动代理 (默认 127.0.0.1:8899)
  cealproxy ca install        生成根证书并安装到当前用户信任库
  cealproxy ca export         导出根证书 (.crt/.cer) 供其他设备安装
  cealproxy ca info           查看根证书信息
  cealproxy ca uninstall      从当前用户信任库移除根证书
  cealproxy rules update      立即拉取最新 Cealing-Host 规则
  cealproxy rules list [关键词] 列出规则
  cealproxy rules test <域名>  查看某域名命中的规则与 SNI/IP
  cealproxy check             自检 (规则/证书/上游连通性)
  cealproxy version           版本信息

run 选项:
  -l, --listen <addr>     监听地址 (默认 127.0.0.1:8899)
  -c, --config <file>     配置文件 (默认 exe 同目录 cealproxy.json)
      --data-dir <dir>    数据目录 (根证书/规则缓存)
      --rule-mode <m>     browser|global|all (默认 browser)
      --empty-sni <m>     keep|random|strip (默认 keep)
      --no-update         启动时不检查规则更新
      --update-hours <h>  自动更新间隔小时 (0 关闭, 默认 6)
      --no-mitm           完全关闭 TLS 剥离 (仅做 TCP 转发)
      --verify-upstream   校验上游证书 (SNI 伪造时通常不可用)
      --log-level <lvl>   debug|info|warn|error
      --insecure          (仅 Windows) 跳过本地 CA 存在性检查

浏览器/系统代理设置: HTTP 与 HTTPS 代理均填 127.0.0.1:8899
`)
}

func isDoubleClicked() bool {
	if runtime.GOOS != "windows" {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	return strings.EqualFold(filepath.Base(exe), "cealproxy.exe")
}

// ---------------------------------------------------------------- run

type runOptions struct {
	configPath  string
	dataDir     string
	noUpdate    bool
	updateHrs   float64
	noMITM      bool
	systemProxy bool
	logFile     string
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	opts := runOptions{updateHrs: -1}
	var listen, ruleMode, emptySNI, logLevel string
	var verify bool
	fs.StringVar(&listen, "l", "", "listen address")
	fs.StringVar(&listen, "listen", "", "listen address")
	fs.StringVar(&opts.configPath, "c", "", "config file")
	fs.StringVar(&opts.configPath, "config", "", "config file")
	fs.StringVar(&opts.dataDir, "data-dir", "", "data directory")
	fs.StringVar(&ruleMode, "rule-mode", "", "browser|global|all")
	fs.StringVar(&emptySNI, "empty-sni", "", "keep|random|strip")
	fs.BoolVar(&opts.noUpdate, "no-update", false, "skip rule update at startup")
	fs.Float64Var(&opts.updateHrs, "update-hours", -1, "rule update interval hours")
	fs.BoolVar(&opts.noMITM, "no-mitm", false, "disable TLS interception")
	fs.BoolVar(&opts.systemProxy, "system-proxy", false, "set the Windows system proxy while running")
	fs.StringVar(&opts.logFile, "log-file", "", "write logs to this file instead of stdout")
	fs.BoolVar(&verify, "verify-upstream", false, "verify upstream certificate")
	fs.StringVar(&logLevel, "log-level", "", "debug|info|warn|error")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig(opts.configPath)
	if err != nil {
		return err
	}
	if listen != "" {
		cfg.Listen = listen
	}
	if ruleMode != "" {
		cfg.RuleMode = ruleMode
	}
	if emptySNI != "" {
		cfg.EmptySNI = emptySNI
	}
	if logLevel != "" {
		cfg.LogLevel = logLevel
	}
	if verify {
		cfg.VerifyUpstream = true
	}
	if opts.updateHrs >= 0 {
		cfg.RulesUpdateHours = opts.updateHrs
	}
	if opts.noMITM {
		cfg.MITMPorts = nil
		cfg.MITMDisabled = true
	}
	cfg.normalize()

	log, closeLog := newLoggerWithFile(cfg.LogLevel, opts.logFile)
	if closeLog != nil {
		defer closeLog()
	}

	unlock, err := acquireSingleInstance(`Local\CealProxy-SingleInstance`)
	if err != nil {
		return err
	}
	defer unlock()

	dataDir, err := resolveDataDir(opts.dataDir)
	if err != nil {
		return err
	}
	if cfg.DataDir == "" {
		cfg.DataDir = dataDir
	}
	log.Debug("数据目录", "dir", dataDir)

	ca, err := loadOrCreateCA(dataDir, "ecdsa", func(f string, a ...any) { log.Info(fmt.Sprintf(f, a...)) })
	if err != nil {
		return fmt.Errorf("准备根证书失败: %w", err)
	}

	store := newRuleStore(cfg, filepath.Join(dataDir, "Cealing-Host.json"), log)
	if err := store.bootstrap(); err != nil {
		return err
	}

	if !opts.noUpdate {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			// Give the proxy a moment to be listening before the first fetch.
			time.Sleep(500 * time.Millisecond)
			if err := store.update(ctx); err != nil {
				log.Warn("启动时规则更新失败，继续使用本地规则", "err", err)
			}
		}()
	}
	if cfg.RulesUpdateHours > 0 {
		startRuleTicker(cfg, store, log)
	}

	res := newResolver(log, 5*time.Minute)
	proxy := newProxy(cfg, store, ca, res, log)
	if err := proxy.Start(); err != nil {
		return err
	}

	printBanner(cfg, ca, store, proxy.Addr(), dataDir)

	var previousProxy *systemProxy
	if opts.systemProxy {
		if prev, err := readSystemProxy(); err == nil {
			previousProxy = &prev
		}
		if err := enableSystemProxy(proxy.Addr(), ""); err != nil {
			log.Warn("设置系统代理失败", "err", err)
			fmt.Printf("  ! 自动设置系统代理失败 (%v)\n", err)
			fmt.Printf("    请手动在「设置 → 网络和 Internet → 代理」中填写 %s\n\n", proxy.Addr())
		} else {
			fmt.Printf("  ✓ 已将 Windows 系统代理指向 %s (退出时自动恢复)\n\n", proxy.Addr())
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	<-sig
	log.Info("正在退出...")
	if opts.systemProxy {
		if previousProxy != nil && previousProxy.Enabled && previousProxy.Server != "" {
			if err := enableSystemProxy(previousProxy.Server, previousProxy.Bypass); err != nil {
				log.Warn("恢复原系统代理失败", "err", err)
			}
		} else if err := disableSystemProxy(); err != nil {
			log.Warn("关闭系统代理失败", "err", err)
		}
	}
	_ = proxy.Close()
	printStats(proxy)
	return nil
}

func startRuleTicker(cfg *Config, store *ruleStore, log *slog.Logger) {
	interval := time.Duration(cfg.RulesUpdateHours * float64(time.Hour))
	if interval < 5*time.Minute {
		interval = 5 * time.Minute
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			if err := store.update(ctx); err != nil {
				log.Warn("定时规则更新失败", "err", err)
			}
			cancel()
		}
	}()
}

func printBanner(cfg *Config, ca *CA, store *ruleStore, addr, dataDir string) {
	set := store.Current()
	fmt.Println()
	fmt.Println("  CealProxy " + version + "  ·  本地反向代理 (TLS 剥离 / SNI 替换)")
	fmt.Println("  ─────────────────────────────────────────────────────────")
	fmt.Printf("  代理地址     http://%s   (HTTP/HTTPS 均填这里)\n", addr)
	fmt.Printf("  规则数量     %d   来源: %s\n", len(set.Rules), set.Path)
	fmt.Printf("  规则模式     %s   空 SNI 策略: %s\n", cfg.RuleMode, cfg.EmptySNI)
	mitmDesc := fmt.Sprintf("%v", cfg.MITMPorts)
	if len(cfg.MITMPorts) == 0 {
		mitmDesc = "已禁用 (纯 TCP 转发)"
	}
	fmt.Printf("  TLS 剥离端口 %s   上游证书校验: %v\n", mitmDesc, cfg.VerifyUpstream)
	fmt.Printf("  根证书       %s\n", ca.certPath)
	fmt.Printf("  证书主体     %s   有效期至 %s\n", ca.Cert.Subject.CommonName, ca.Cert.NotAfter.Format("2006-01-02"))
	fmt.Printf("  数据目录     %s\n", dataDir)
	if !isCATrusted(ca) {
		fmt.Println()
		fmt.Println("  ⚠ 根证书尚未安装到信任库，HTTPS 站点会报证书错误：")
		fmt.Println("      cealproxy ca install      (或手动导入上方的 .crt)")
	}
	fmt.Println()
}

func printStats(p *Proxy) {
	fmt.Printf("\n本轮统计: 连接 %d · 隧道 %d · 剥离 %d · 规则命中 %d · 未命中 %d · SNI 替换 %d · 上游失败 %d\n",
		p.stats.ConnTotal.Load(), p.stats.TunnelTotal.Load(), p.stats.MITMTotal.Load(),
		p.stats.RuleHit.Load(), p.stats.RuleMiss.Load(), p.stats.SNIReplaced.Load(),
		p.stats.UpErrors.Load())
}

func newLogger(level string) *slog.Logger {
	log, _ := newLoggerWithFile(level, "")
	return log
}

// newLoggerWithFile builds the logger; returns a closer when a file is used.
func newLoggerWithFile(level, path string) (*slog.Logger, func()) {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	var w io.Writer = os.Stdout
	closer := func() {}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
				w = f
				closer = func() { _ = f.Close() }
			}
		}
	}
	h := slog.NewTextHandler(w, &slog.HandlerOptions{
		Level: lv,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				a.Value = slog.StringValue(time.Now().Format("2006-01-02 15:04:05"))
			}
			return a
		},
	})
	return slog.New(h), closer
}

// runInteractive is used when the exe is double-clicked: keep the window open.
func runInteractive() {
	fmt.Println("CealProxy 交互模式：正在以前台方式启动代理，关闭此窗口即停止。")
	err := cmdRun(nil)
	if err != nil {
		fmt.Printf("\n启动失败: %v\n按回车退出...", err)
		fmt.Scanln()
		os.Exit(1)
	}
	fmt.Print("\n按回车退出...")
	fmt.Scanln()
}

// ---------------------------------------------------------------- ca

func cmdCA(args []string) error {
	sub := "info"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	dataDir, err := resolveDataDir("")
	if err != nil {
		return err
	}
	log := newLogger("warn")
	ca, err := loadOrCreateCA(dataDir, "ecdsa", func(f string, a ...any) { fmt.Printf(f+"\n", a...) })
	if err != nil {
		return err
	}
	_ = log
	switch sub {
	case "install":
		if err := installCA(ca); err != nil {
			return err
		}
		fmt.Println("✓ 根证书已安装到当前用户「受信任的根证书颁发机构」")
		fmt.Println("  浏览器 (Chrome/Edge/Firefox*) 无需重启即可生效；Firefox 若开启独立证书库请手动导入。")
		return nil
	case "uninstall":
		if err := uninstallCA(ca); err != nil {
			return err
		}
		fmt.Println("✓ 已从当前用户信任库移除根证书")
		return nil
	case "export":
		outDir := dataDir
		if len(args) > 1 {
			outDir = args[1]
		}
		pemPath, derPath, err := ca.Export(outDir)
		if err != nil {
			return err
		}
		fmt.Println("✓ 已导出根证书:")
		fmt.Println("   PEM:", pemPath)
		fmt.Println("   DER:", derPath, "(Windows/iOS/Android 双击或导入此文件)")
		return nil
	case "info":
		fmt.Println("根证书信息")
		fmt.Println("  文件    :", ca.certPath)
		fmt.Println("  私钥    :", ca.keyPath)
		fmt.Println("  主体    :", ca.Cert.Subject.String())
		fmt.Println("  序列号  :", ca.Cert.SerialNumber.Text(16))
		fmt.Println("  生效    :", ca.Cert.NotBefore.Format(time.RFC3339))
		fmt.Println("  过期    :", ca.Cert.NotAfter.Format(time.RFC3339))
		fmt.Println("  指纹SHA1:", fingerprint(ca.Cert))
		fmt.Println("  已安装  :", isCATrusted(ca))
		return nil
	default:
		return fmt.Errorf("未知 ca 子命令 %q (可用: install/export/info/uninstall)", sub)
	}
}

// ---------------------------------------------------------------- rules

func cmdRules(args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	dataDir, err := resolveDataDir("")
	if err != nil {
		return err
	}
	cfg, err := loadConfig("")
	if err != nil {
		return err
	}
	log := newLogger("info")
	store := newRuleStore(cfg, filepath.Join(dataDir, "Cealing-Host.json"), log)
	if err := store.bootstrap(); err != nil {
		return err
	}
	switch sub {
	case "update":
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := store.update(ctx); err != nil {
			return err
		}
		return nil
	case "list":
		kw := ""
		if len(args) > 1 {
			kw = strings.ToLower(args[1])
		}
		set := store.Current()
		n := 0
		for _, r := range set.Rules {
			if kw != "" && !strings.Contains(strings.ToLower(r.Raw), kw) {
				continue
			}
			sni := "<原样>"
			if r.SNI == nil {
				sni = "<移除>"
			} else if *r.SNI == "" {
				sni = "<空>"
			} else {
				sni = *r.SNI
			}
			target := r.Target
			if target == "" {
				target = "<DNS>"
			}
			var pats []string
			for _, p := range r.Patterns {
				pats = append(pats, p.Source)
			}
			fmt.Printf("%-3d %-58s SNI=%-28s → %s\n", n, strings.Join(pats, ","), sni, target)
			n++
		}
		fmt.Printf("\n共 %d 条 (来源: %s)\n", n, set.Path)
		return nil
	case "test":
		if len(args) < 2 {
			return errors.New("用法: cealproxy rules test <域名>")
		}
		host := normalizeHost(args[1])
		set := store.Current()
		for _, mode := range []string{"browser", "global"} {
			r := set.Match(host, mode)
			if r == nil {
				fmt.Printf("[%s] %s: 未命中规则 → 直连 DNS\n", mode, host)
				continue
			}
			sni := "<原样>"
			if r.SNI == nil {
				sni = "<移除>"
			} else if *r.SNI == "" {
				sni = "<空(" + cfg.EmptySNI + ")>"
			} else {
				sni = *r.SNI
			}
			target := r.Target
			if target == "" {
				target = "<DNS 解析>"
			}
			fmt.Printf("[%s] %s: 命中 %s\n      SNI=%s  目标=%s\n", mode, host, r.Raw, sni, target)
		}
		return nil
	default:
		return fmt.Errorf("未知 rules 子命令 %q (可用: update/list/test)", sub)
	}
}

// ---------------------------------------------------------------- check

func cmdCheck(args []string) error {
	dataDir, err := resolveDataDir("")
	if err != nil {
		return err
	}
	cfg, err := loadConfig("")
	if err != nil {
		return err
	}
	log := newLogger("warn")
	fmt.Println("CealProxy 自检")
	fmt.Println("──────────────────────────────")
	fmt.Println("[1/5] 数据目录:", dataDir)

	ca, err := loadOrCreateCA(dataDir, "ecdsa", func(f string, a ...any) { fmt.Printf(f+"\n", a...) })
	if err != nil {
		return err
	}
	fmt.Println("[2/5] 根证书:", ca.certPath)
	fmt.Println("      已安装到信任库:", isCATrusted(ca))
	if err := ca.selfTest(); err != nil {
		fmt.Println("      ✗ 证书链自检失败:", err)
	} else {
		fmt.Println("      ✓ 叶证书签发与链校验通过")
	}

	store := newRuleStore(cfg, filepath.Join(dataDir, "Cealing-Host.json"), log)
	if err := store.bootstrap(); err != nil {
		return err
	}
	set := store.Current()
	fmt.Printf("[3/5] 规则: %d 条 (来源 %s)\n", len(set.Rules), set.Path)

	tests := []string{"www.google.com", "cdn.jsdelivr.net", "x.com", "github.com", "example.com"}
	fmt.Println("[4/5] 规则匹配样例:")
	for _, h := range tests {
		r := set.Match(h, cfg.RuleMode)
		if r == nil {
			fmt.Printf("      %-22s 未命中\n", h)
			continue
		}
		sni := "<原样>"
		if r.SNI == nil {
			sni = "<移除>"
		} else if *r.SNI == "" {
			sni = "<空>"
		} else {
			sni = *r.SNI
		}
		target := r.Target
		if target == "" {
			target = "<DNS>"
		}
		fmt.Printf("      %-22s SNI=%-24s → %s\n", h, sni, target)
	}

	fmt.Println("[5/5] 上游连通性:")
	res := newResolver(log, time.Minute)
	for _, h := range []string{"cdn.jsdelivr.net", "www.google.com"} {
		ips, err := res.lookup(context.Background(), h)
		if err != nil {
			fmt.Printf("      ✗ %-22s %v\n", h, err)
			continue
		}
		fmt.Printf("      ✓ %-22s %s\n", h, ips[0])
	}
	fmt.Println("──────────────────────────────")
	fmt.Println("自检完成。")
	return nil
}

// selfTest issues a leaf certificate and verifies it against the root.
func (ca *CA) selfTest() error {
	leaf, err := ca.LeafCert("selftest.cealproxy.local")
	if err != nil {
		return err
	}
	pool, err := ca.RootPool()
	if err != nil {
		return err
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		return err
	}
	_, err = parsed.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "selftest.cealproxy.local",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

// fingerprint renders the SHA-1 fingerprint used by Windows certificate UIs.
func fingerprint(c *x509.Certificate) string {
	sum := sha1Sum(c.Raw)
	var b strings.Builder
	for i, v := range sum {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%02X", v)
	}
	return b.String()
}
