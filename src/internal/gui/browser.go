package gui

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"cealproxy/src/internal/config"
)

// RunBrowser serves the UI over HTTP and opens it in the default browser.
// cfgPath is the config file the settings page persists to ("" = first default
// candidate).
//
// Order matters: the HTTP server starts and the address is persisted BEFORE any
// attempt to launch a browser or show a dialog. Earlier this function opened the
// browser first, and a blocking modal dialog could prevent the server from ever
// starting — so a restricted machine showed "nothing happened".
func RunBrowser(cfg *config.Config, cfgPath string) error {
	ctl := NewController(cfg, cfgPath)
	defer ctl.Close()

	srv, err := ServeHTTP(ctl)
	if err != nil {
		return err
	}
	defer srv.Close()

	url := srv.URL()

	// Persist the address first: this is the recovery path when no console and
	// no automatic browser launch is available.
	urlFile := WriteURLFile(url)

	fmt.Println()
	fmt.Println("  CealProxy GUI 已启动")
	fmt.Println("  ────────────────────────────────────────")
	fmt.Printf("  界面地址  %s\n", url)
	if urlFile != "" {
		fmt.Printf("  地址文件  %s\n", urlFile)
	}
	fmt.Println("  关闭此窗口或按 Ctrl+C 退出")
	fmt.Println()

	// Launch the browser without blocking the server, and never let a modal
	// dialog sit in front of the event loop.
	go func() {
		if err := OpenBrowser(url); err != nil {
			fmt.Fprintf(os.Stderr, "自动打开浏览器失败: %v\n", err)
			fmt.Fprintf(os.Stderr, "请手动访问: %s\n", url)
		}
	}()
	announceURLAsync(url, urlFile)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case <-srv.Done():
	}
	return nil
}
