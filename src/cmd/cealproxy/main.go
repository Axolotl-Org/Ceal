// Command cealproxy is the console front-end.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"cealproxy/src/internal/app"
	"cealproxy/src/internal/logging"
	"cealproxy/src/internal/platform"
)

func main() {
	if len(os.Args) < 2 {
		if isDoubleClicked() {
			runInteractive()
			return
		}
		usage()
		return
	}
	var err error
	switch cmd := strings.ToLower(os.Args[1]); cmd {
	case "run", "serve", "start":
		err = cmdRun(os.Args[2:])
	case "ca":
		err = cmdCA(os.Args[2:])
	case "rules":
		err = cmdRules(os.Args[2:])
	case "log", "logs":
		err = cmdLog(os.Args[2:])
	case "check", "doctor":
		err = cmdCheck(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("CealProxy %s\n", app.Version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	c := newCtl()
	fs.StringVar(&c.cfgPath, "c", "", "config file")
	fs.StringVar(&c.cfgPath, "config", "", "config file")
	fs.StringVar(&c.dataDir, "data-dir", "", "data directory")
	fs.StringVar(&c.cfgFlags.listen, "l", "", "listen address")
	fs.StringVar(&c.cfgFlags.listen, "listen", "", "listen address")
	fs.StringVar(&c.cfgFlags.ruleMode, "rule-mode", "", "browser|global|all")
	fs.StringVar(&c.cfgFlags.emptySNI, "empty-sni", "", "keep|random|strip")
	fs.BoolVar(&c.cfgFlags.noUpdate, "no-update", false, "skip startup rule update")
	fs.Float64Var(&c.cfgFlags.updateHrs, "update-hours", -1, "rule update interval hours")
	fs.BoolVar(&c.cfgFlags.noMITM, "no-mitm", false, "disable TLS interception")
	fs.BoolVar(&c.cfgFlags.verify, "verify-upstream", false, "verify upstream certificate")
	fs.StringVar(&c.cfgFlags.doHURL, "doh-url", "", "DoH endpoint (none to disable)")
	fs.BoolVar(&c.cfgFlags.sysProxy, "system-proxy", false, "set the system proxy while running")
	fs.StringVar(&c.cfgFlags.logLevel, "log-level", "", "debug|info|warn|error")
	fs.StringVar(&c.cfgFlags.logFile, "log-file", "", "log to file")
	fs.BoolVar(&c.cfgFlags.noLogFile, "no-log-file", false, "disable the rotating log file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := c.load(); err != nil {
		return err
	}
	if !logging.ValidLevel(c.cfg.LogLevel) {
		return fmt.Errorf("未知日志级别 %q (可用: debug/info/warn/error)", c.cfg.LogLevel)
	}
	rt, err := c.runtime()
	if err != nil {
		return err
	}
	defer rt.Close()
	if err := rt.Start(); err != nil {
		return err
	}
	printBanner(rt)

	var prevSysProxy restorable
	if c.cfgFlags.sysProxy {
		if before, err := rt.EnableSystemProxy(); err != nil {
			fmt.Printf("  ! 自动设置系统代理失败 (%v)\n    请手动填写 %s\n\n", err, rt.Addr())
		} else {
			prevSysProxy = restorable{set: before, ok: true}
			fmt.Printf("  ✓ 系统代理已指向 %s (退出时自动恢复)\n\n", rt.Addr())
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	<-sig
	rt.Log.Info("正在退出...")
	if prevSysProxy.ok {
		if err := rt.RestoreSystemProxy(prevSysProxy.set); err != nil {
			rt.Log.Warn("恢复系统代理失败", "err", err)
		}
	}
	printStats(rt)
	return nil
}

type restorable struct {
	set platform.ProxySetting
	ok  bool
}

func cmdCA(args []string) error {
	sub := "info"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	c := newCtl()
	rt, err := c.inspect()
	if err != nil {
		return err
	}
	defer rt.Close()

	switch sub {
	case "install":
		if err := rt.InstallCA(); err != nil {
			return err
		}
		fmt.Println("✓ 根证书已安装到当前用户「受信任的根证书颁发机构」(无需管理员)")
		fmt.Println("  核对指纹 SHA-256:", rt.CA.Fingerprint256())
		fmt.Println("  Chrome/Edge 立即生效；Firefox 若启用独立证书库需手动导入。")
		return nil
	case "uninstall":
		if err := rt.Trust.Uninstall(rt.CA); err != nil {
			return err
		}
		fmt.Println("✓ 已从当前用户信任库移除根证书")
		return nil
	case "export":
		outDir := rt.DataDir
		if len(args) > 1 {
			outDir = args[1]
		}
		pemPath, derPath, err := rt.CA.Export(outDir)
		if err != nil {
			return err
		}
		fmt.Println("✓ 已导出根证书:")
		fmt.Println("   PEM:", pemPath)
		fmt.Println("   DER:", derPath, "(Windows/iOS/Android 导入此文件)")
		return nil
	case "info":
		printCAInfo(rt.CA, rt.CATrusted())
		return nil
	default:
		return fmt.Errorf("未知 ca 子命令 %q (可用: install/uninstall/export/info)", sub)
	}
}

func cmdRules(args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	c := newCtl()
	rt, err := c.inspect()
	if err != nil {
		return err
	}
	defer rt.Close()

	switch sub {
	case "update":
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		return rt.UpdateRules(ctx)
	case "list":
		filter := ""
		if len(args) > 1 {
			filter = strings.ToLower(args[1])
		}
		printRules(rt.Rules.Current(), filter)
		return nil
	case "test":
		if len(args) < 2 {
			return errors.New("用法: cealproxy rules test <域名>")
		}
		host := args[1]
		set := rt.Rules.Current()
		for _, mode := range []string{"browser", "global"} {
			r := set.Match(host, mode)
			if r == nil {
				fmt.Printf("[%s] %s: 未命中规则 → 直连 DNS\n", mode, host)
				continue
			}
			fmt.Printf("[%s] %s: 命中 %s\n      SNI=%s  目标=%s\n", mode, host, r.Raw, r.SNIDescription(), r.TargetDescription())
		}
		return nil
	default:
		return fmt.Errorf("未知 rules 子命令 %q (可用: update/list/test)", sub)
	}
}

func cmdCheck(args []string) error {
	c := newCtl()
	rt, err := c.inspect()
	if err != nil {
		return err
	}
	defer rt.Close()

	fmt.Println("CealProxy 自检")
	fmt.Println("──────────────────────────────")
	for _, r := range rt.Diagnose() {
		mark := "✓"
		if !r.OK {
			mark = "✗"
		}
		fmt.Printf("  %s %-16s %s\n", mark, r.Item, r.Detail)
	}
	fmt.Println("──────────────────────────────")
	set := rt.Rules.Current()
	for _, h := range []string{"www.google.com", "cdn.jsdelivr.net", "x.com", "example.com"} {
		rule := set.Match(h, rt.Config.RuleMode)
		if rule == nil {
			fmt.Printf("  %-20s 未命中规则\n", h)
			continue
		}
		fmt.Printf("  %-20s SNI=%-14s → %s\n", h, rule.SNIDescription(), rule.TargetDescription())
	}
	fmt.Println("自检完成。")
	return nil
}

func printBanner(rt *app.Runtime) {
	set := rt.Rules.Current()
	fmt.Println()
	fmt.Println("  CealProxy " + app.Version + "  ·  本地反向代理 (TLS 剥离 / SNI 替换)")
	fmt.Println("  ─────────────────────────────────────────────────────────")
	fmt.Printf("  代理地址     %s   (HTTP/HTTPS 均填这里)\n", rt.ProxyURL())
	fmt.Printf("  规则数量     %d   来源: %s\n", len(set.Rules), set.Path)
	fmt.Printf("  规则模式     %s   空 SNI 策略: %s\n", rt.Config.RuleMode, rt.Config.EmptySNI)
	if len(rt.Config.MITMPorts) == 0 {
		fmt.Printf("  TLS 剥离     已禁用 (纯 TCP 转发)   上游证书校验: %v\n", rt.Config.VerifyUpstream)
	} else {
		fmt.Printf("  TLS 剥离端口 %v   上游证书校验: %v\n", rt.Config.MITMPorts, rt.Config.VerifyUpstream)
	}
	fmt.Printf("  根证书       %s\n", rt.CA.CertPath)
	fmt.Printf("  证书有效期   至 %s\n", rt.CA.Cert.NotAfter.Format("2006-01-02"))
	fmt.Printf("  数据目录     %s\n", rt.DataDir)
	if !rt.CATrusted() {
		fmt.Println()
		fmt.Println("  ⚠ 根证书尚未安装到信任库，HTTPS 站点会报证书错误：")
		fmt.Println("      cealproxy ca install      (或手动导入上方的 .crt)")
	}
	fmt.Println()
}

func printStats(rt *app.Runtime) {
	s := rt.Proxy.Stats().Snapshot()
	fmt.Printf("\n统计: 连接 %d · 隧道 %d · 剥离 %d · 规则命中 %d · 未命中 %d · SNI 替换 %d · 上游失败 %d\n",
		s.ConnTotal, s.TunnelTotal, s.MITMTotal, s.RuleHit, s.RuleMiss, s.SNIReplaced, s.UpErrors)
}

// runInteractive keeps the console open when the exe is double-clicked.
func runInteractive() {
	fmt.Println("CealProxy 前台模式：关闭此窗口即停止代理。")
	if err := cmdRun(nil); err != nil {
		fmt.Printf("\n启动失败: %v\n按回车退出...", err)
		fmt.Scanln()
		os.Exit(1)
	}
	fmt.Print("\n按回车退出...")
	fmt.Scanln()
}
