// Command cealproxy-gui is the graphical front-end.
//
// Transport selection: when the WebView2 runtime is available the UI opens in a
// native window; otherwise the identical page is served on 127.0.0.1 and opened
// in the default browser. Both paths drive the same controller, so behaviour is
// identical and the binary stays useful on every platform.
package main

import (
	"fmt"
	"os"

	"cealproxy/src/internal/app"
	"cealproxy/src/internal/config"
	"cealproxy/src/internal/gui"
	"cealproxy/src/internal/logging"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-v", "--version":
			fmt.Printf("CealProxy GUI %s\n", app.Version)
			return
		case "help", "-h", "--help":
			fmt.Println("cealproxy-gui — CealProxy 图形界面\n直接双击运行即可。")
			return
		case "serve", "--serve":
			// Force browser mode (useful over RDP, in VMs or for debugging).
			runBrowserMode()
			return
		}
	}

	cfg, err := config.Load("")
	if err != nil {
		fatal("配置读取失败: " + err.Error())
	}
	if err := gui.Run(cfg); err != nil {
		// Any WebView2 problem (missing runtime, restricted token, headless
		// session) falls back to the browser transport instead of failing.
		runBrowserModeWith(cfg, err)
	}
}

func runBrowserMode() {
	cfg, err := config.Load("")
	if err != nil {
		fatal("配置读取失败: " + err.Error())
	}
	runBrowserModeWith(cfg, nil)
}

func runBrowserModeWith(cfg *config.Config, cause error) {
	if cause != nil {
		logging.Simple("info").Warn("WebView2 不可用，改用浏览器界面", "err", cause)
	}
	if err := gui.RunBrowser(cfg); err != nil {
		fatal(err.Error())
	}
}

// fatal reports through a message box: a windowed build has no console.
func fatal(msg string) {
	if err := gui.ShowError("CealProxy", msg); err != nil {
		fmt.Fprintln(os.Stderr, msg)
	}
	os.Exit(1)
}
