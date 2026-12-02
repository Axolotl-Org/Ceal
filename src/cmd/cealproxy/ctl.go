package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cealproxy/src/internal/app"
	"cealproxy/src/internal/cert"
	"cealproxy/src/internal/config"
	"cealproxy/src/internal/logging"
	"cealproxy/src/internal/rules"
)

// ctl provides the shared plumbing for every subcommand: config loading with
// command-line overrides and a runtime factory.
type ctl struct {
	cfgPath  string
	dataDir  string
	cfg      *config.Config
	cfgFlags cfgOverrides
}

type cfgOverrides struct {
	listen    string
	ruleMode  string
	emptySNI  string
	doHURL    string
	logLevel  string
	logFile   string
	noLogFile bool
	logStdout bool
	noUpdate  bool
	updateHrs float64
	noMITM    bool
	verify    bool
	sysProxy  bool
}

func newCtl() *ctl {
	return &ctl{cfgFlags: cfgOverrides{updateHrs: -1}}
}

// load reads the config file and applies the override flags.
func (c *ctl) load() error {
	cfg, err := config.Load(c.cfgPath)
	if err != nil {
		return err
	}
	f := c.cfgFlags
	if f.listen != "" {
		cfg.Listen = f.listen
	}
	if f.ruleMode != "" {
		cfg.RuleMode = f.ruleMode
	}
	if f.emptySNI != "" {
		cfg.EmptySNI = f.emptySNI
	}
	if f.logLevel != "" {
		cfg.LogLevel = f.logLevel
	}
	if f.verify {
		cfg.VerifyUpstream = true
	}
	if f.doHURL != "" {
		cfg.DoHURL = f.doHURL
	}
	if f.updateHrs >= 0 {
		cfg.RulesUpdateHours = f.updateHrs
	}
	if f.noMITM {
		cfg.MITMPorts = nil
		cfg.MITMDisabled = true
	}
	cfg.Normalize()
	c.cfg = cfg
	return nil
}

// runtime builds a ready-to-start app.Runtime.
func (c *ctl) runtime() (*app.Runtime, error) {
	rt, err := app.New(app.Options{
		Config:      c.cfg,
		DataDir:     c.dataDir,
		LogFile:     c.cfgFlags.logFile,
		NoFileLog:   c.cfgFlags.noLogFile,
		LogToStdout: true, // the console front-end always mirrors to the terminal
		SkipUpdate:  c.cfgFlags.noUpdate,
	})
	if err != nil {
		return nil, err
	}
	if !c.cfgFlags.noUpdate {
		rt.RefreshRulesAsync()
	}
	return rt, nil
}

// runtimeNoStart builds a runtime only for inspection (ca/rules subcommands) and
// releases the resources when done.
func (c *ctl) inspect() (*app.Runtime, error) {
	if err := c.load(); err != nil {
		return nil, err
	}
	rt, err := app.New(app.Options{
		Config:           c.cfg,
		DataDir:          c.dataDir,
		Log:              logging.Discard(),
		NoFileLog:        true,
		NoSingleInstance: true,
	})
	if err != nil {
		return nil, err
	}
	return rt, nil
}

// usage prints the top-level help.
func usage() {
	fmt.Printf(`CealProxy %s — 本地反向代理 / TLS 剥离 / SNI 替换 (Cealing-Host 规则)

用法:
  cealproxy run [选项]         启动代理 (默认 127.0.0.1:8899)
  cealproxy ca install         生成根证书并安装到当前用户信任库
  cealproxy ca uninstall       从当前用户信任库移除根证书
  cealproxy ca export [目录]   导出 .crt/.cer 供其他设备安装
  cealproxy ca info            查看根证书信息
  cealproxy rules update       立即拉取最新 Cealing-Host 规则
  cealproxy rules list [关键词]  列出规则
  cealproxy rules test <域名>   查看某域名命中的规则、SNI 与目标
  cealproxy log [选项]         查看 / 跟踪日志 (调试用)
  cealproxy check              自检 (规则/证书/连通性)
  cealproxy version            版本信息

run 选项:
  -l, --listen <addr>     监听地址 (默认 127.0.0.1:8899)
  -c, --config <file>     配置文件 (默认 exe 同目录 ceal-config.json)
      --data-dir <dir>    数据目录 (根证书/规则缓存/日志)
      --rule-mode <m>     browser|global|all (默认 browser)
      --empty-sni <m>     keep|random|strip (默认 keep)
      --no-update         启动时不检查规则更新
      --update-hours <h>  自动更新间隔小时 (0 关闭, 默认 6)
      --no-mitm           关闭 TLS 剥离 (仅 TCP 转发)
      --verify-upstream   校验上游证书 (SNI 伪造时通常不可用)
      --doh-url <url>     DoH 服务器 (默认 https://1.0.0.1/dns-query, 失败自动用备选, none 关闭)
      --system-proxy      顺带把 Windows 系统代理指向本实例
      --log-level <lvl>   debug|info|warn|error (默认 info)
      --log-file <file>   日志文件路径 (默认 <数据目录>/cealproxy.log)
      --no-log-file       不写日志文件 (只输出到终端)

log 选项:
  -f, --follow            持续跟踪新日志 (类似 tail -f)
      --level <lvl>       只看该级别及以上
      --grep <text>       只显示包含该文本的行
      --since <dur>       只看最近这段时间 (如 10m, 1h)
  -n <num>                显示最近多少行 (默认 80)
      --json              以 JSON 行输出，便于脚本处理
      --export <file>     把日志导出为报告文件
      --clear             清空日志文件

  调试建议: 先用 "run --log-level debug" 启动，再另开窗口
  "cealproxy log -f --level debug --grep <域名>" 跟踪单个站点。

图形界面见 cealproxy-gui.exe（同一套内核，另附 WebView2 界面）。
`, app.Version)
}

func printCAInfo(ca *cert.CA, trusted bool) {
	fmt.Println("根证书信息")
	fmt.Println("  文件     :", ca.PEMPath, "(含私钥，勿外传)")
	fmt.Println("  导出证书 :", ca.CertPath)
	fmt.Println("  主体     :", ca.Cert.Subject.String())
	fmt.Println("  序列号   :", ca.Cert.SerialNumber.Text(16))
	fmt.Println("  生效     :", ca.Cert.NotBefore.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Println("  过期     :", ca.Cert.NotAfter.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Println("  指纹SHA-256:", ca.Fingerprint256())
	fmt.Println("  指纹SHA-1  :", ca.Fingerprint(), "(对应 certutil 显示)")
	fmt.Println("  已安装   :", trusted)
	if !trusted {
		fmt.Println("  手动导入 :", "certutil -addstore -user Root "+ca.CertPath)
	}
}

func printRules(set *rules.RuleSet, filter string) {
	n := 0
	for _, r := range set.Rules {
		if filter != "" && !strings.Contains(strings.ToLower(r.Raw), filter) {
			continue
		}
		var pats []string
		for _, p := range r.Patterns {
			pats = append(pats, p.Source)
		}
		fmt.Printf("%-4d %-58s SNI=%-26s → %s\n", n, truncate(strings.Join(pats, ","), 58), r.SNIDescription(), r.TargetDescription())
		n++
	}
	fmt.Printf("\n共 %d 条 (来源: %s)\n", n, set.Path)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// isDoubleClicked reports whether the binary was started by Explorer.
func isDoubleClicked() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	return strings.EqualFold(filepath.Base(exe), "cealproxy.exe") && len(os.Args) < 2
}
