// Command cealproxy-gui is the graphical front-end.
//
// Transport selection: when WebView2 is genuinely usable the UI opens in a native
// window; otherwise the identical page is served on 127.0.0.1 and opened in the
// default browser. Both paths drive the same controller, so behaviour matches.
//
// Why probe instead of "try and fall back": go-webview2 panics inside a C
// callback when embedding fails, and a -H windowsgui build dies silently. So we
// check first and only attempt the window when it can work.
package main

import (
	"fmt"
	"os"
	"strings"

	"cealproxy/src/internal/app"
	"cealproxy/src/internal/config"
	"cealproxy/src/internal/gui"
	"cealproxy/src/internal/logging"
)

func main() {
	forceBrowser := false
	if len(os.Args) > 1 {
		switch strings.ToLower(os.Args[1]) {
		case "version", "-v", "--version":
			fmt.Printf("CealProxy GUI %s\n", app.Version)
			if len(os.Args) > 2 && os.Args[2] == "--verbose" {
				printProbe()
			}
			return
		case "help", "-h", "--help":
			printHelp()
			return
		case "doctor", "check":
			printProbe()
			return
		case "serve", "--serve", "browser", "--browser", "--no-webview":
			// Force the browser transport (RDP, VMs, restricted tokens, debugging).
			forceBrowser = true
		}
	}

	// Resolve the config file the same way Load does, so the settings page
	// persists to the file the user actually has (or the first candidate).
	cfgPath := ""
	for _, cand := range config.Candidates() {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			cfgPath = cand
			break
		}
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fatal("配置读取失败: " + err.Error())
	}

	if forceBrowser {
		runBrowser(cfg, cfgPath, "")
		return
	}

	probe := gui.ProbeWebView2()
	if !probe.Usable() {
		runBrowser(cfg, cfgPath, probe.Reason)
		return
	}

	if err := gui.Run(cfg, cfgPath); err != nil {
		runBrowser(cfg, cfgPath, "WebView2 初始化失败: "+err.Error())
	}
}

// runBrowser starts the browser transport and tells the user why, if relevant.
func runBrowser(cfg *config.Config, cfgPath, reason string) {
	if reason != "" {
		logging.Simple("warn").Warn("改用浏览器界面", "reason", reason)
		fmt.Fprintf(os.Stderr, "提示: %s\n改用浏览器界面。\n", reason)
		gui.Notify("CealProxy 提示", reason+"\n\n将改用浏览器界面（自动打开）。")
	}
	if err := gui.RunBrowser(cfg, cfgPath); err != nil {
		fatal(err.Error())
	}
}

// printProbe dumps the WebView2 diagnostic, useful when reporting a bug.
func printProbe() {
	p := gui.ProbeWebView2()
	fmt.Println("CealProxy GUI 环境自检")
	fmt.Println("──────────────────────────────")
	fmt.Printf("  WebView2 运行时 : %s\n", firstNonEmpty(p.RuntimeVersion, "未安装"))
	fmt.Printf("  浏览器程序      : %s\n", firstNonEmpty(p.BrowserExe, "未找到"))
	fmt.Printf("  可启动          : %v\n", p.Spawnable)
	fmt.Printf("  原生窗口可用    : %v\n", p.Usable())
	if p.Reason != "" {
		fmt.Printf("  原因            : %s\n", p.Reason)
	}
	fmt.Println("──────────────────────────────")
	if p.Usable() {
		fmt.Println("直接运行 cealproxy-gui.exe 即可打开原生窗口。")
	} else {
		fmt.Println("原生窗口不可用时，程序会自动使用浏览器界面；")
		fmt.Println("也可显式执行: cealproxy-gui.exe serve")
	}
}

func printHelp() {
	fmt.Printf(`cealproxy-gui %s — CealProxy 图形界面

用法:
  cealproxy-gui              启动（优先 WebView2 原生窗口，不可用时用浏览器）
  cealproxy-gui serve        强制使用浏览器界面
  cealproxy-gui doctor       检查 WebView2 环境并给出原因
  cealproxy-gui version      版本信息

原生窗口依赖 Microsoft Edge WebView2 运行时（Win10/11 通常已预装）。
若受限环境（RDP/虚拟机/受限账户）无法启动 WebView2，会自动降级。
`, app.Version)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// fatal reports through a message box: a windowed build has no console.
func fatal(msg string) {
	if err := gui.ShowError("CealProxy", msg); err != nil {
		fmt.Fprintln(os.Stderr, msg)
	}
	os.Exit(1)
}
