//go:build windows

package gui

import (
	_ "embed"
	"fmt"
	"log"
	"runtime"

	webview2 "github.com/jchv/go-webview2"

	"cealproxy/src/internal/app"
	"cealproxy/src/internal/config"
)

//go:embed index.html
var indexHTML string

// Run opens the native window and blocks until it is closed.
// It must be called from the main goroutine. cfgPath is the config file the
// settings page persists to ("" = first default candidate).
//
// go-webview2 panics inside a C callback when embedding fails (nil controller
// dereference), which would otherwise kill the process with no message. The
// recover converts that into an error so the caller can fall back to the browser.
func Run(cfg *config.Config, cfgPath string) (err error) {
	runtime.LockOSThread() // the WebView2 message loop must stay on one thread

	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("WebView2 窗口创建失败: %v", r)
		}
	}()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  "CealProxy " + app.Version,
			Width:  1000,
			Height: 720,
			IconId: 0,
			Center: true,
		},
	})
	if w == nil {
		return fmt.Errorf("无法创建 WebView2 窗口，请确认已安装 Microsoft Edge WebView2 运行时")
	}
	defer w.Destroy()

	ctl := NewController(cfg, cfgPath)
	defer ctl.Close()

	// Every binding returns a JSON string; the page parses it. Keeping the
	// surface string-based avoids reflection edge cases in the bridge.
	bindJSON(w, "fn_status", func() string { return mustJSON(ctl.Status()) })
	bindJSON(w, "fn_start", func() string {
		st, err := ctl.Start()
		return resultJSON(st, err)
	})
	bindJSON(w, "fn_stop", func() string {
		st, err := ctl.Stop()
		return resultJSON(st, err)
	})
	bindJSON(w, "fn_install_ca", func() string {
		st, err := ctl.InstallCA()
		return resultJSON(st, err)
	})
	bindJSON(w, "fn_export_ca", func() string {
		paths, err := ctl.ExportCA()
		return resultJSON(map[string]string{"paths": paths}, err)
	})
	bindJSON(w, "fn_set_sysproxy", func(on bool) string {
		st, err := ctl.SetSystemProxy(on)
		return resultJSON(st, err)
	})
	bindJSON(w, "fn_update_rules", func() string {
		st, err := ctl.UpdateRules()
		return resultJSON(st, err)
	})
	bindJSON(w, "fn_list_rules", func(filter string) string {
		return mustJSON(ctl.ListRules(filter))
	})
	bindJSON(w, "fn_match", func(host string) string {
		return mustJSON(ctl.Match(host))
	})
	bindJSON(w, "fn_logs", func(after uint64, level, search string, limit int) string {
		return mustJSON(ctl.Logs(LogQuery{After: after, Level: level, Search: search, Limit: limit}))
	})
	bindJSON(w, "fn_set_log_level", func(level string) string {
		page, err := ctl.SetLogLevel(level)
		return resultJSON(page, err)
	})
	bindJSON(w, "fn_clear_logs", func() string {
		page, err := ctl.ClearLogs()
		return resultJSON(page, err)
	})
	bindJSON(w, "fn_export_logs", func() string {
		path, err := ctl.ExportLogs("")
		return resultJSON(map[string]string{"path": path}, err)
	})
	bindJSON(w, "fn_check", func() string { return mustJSON(ctl.Check()) })
	bindJSON(w, "fn_probe", func(host string) string {
		return mustJSON(map[string]string{"result": ctl.Probe(host)})
	})
	bindJSON(w, "fn_test_doh", func(host string) string {
		out, err := ctl.TestDoH(host)
		return resultJSON(map[string]string{"result": out}, err)
	})
	bindJSON(w, "fn_apply", func(listen, ruleMode, emptySNI string, fallback bool, dohURL string) string {
		st, err := ctl.ApplyConfig(listen, ruleMode, emptySNI, fallback, dohURL)
		return resultJSON(st, err)
	})
	bindJSON(w, "fn_quit", func() string {
		w.Terminate()
		return mustJSON(map[string]bool{"ok": true})
	})

	w.SetHtml(indexHTML)
	w.Run()
	return nil
}

// bindJSON registers a binding whose single return value is a JSON string.
func bindJSON(w webview2.WebView, name string, fn any) {
	if err := w.Bind(name, fn); err != nil {
		log.Printf("bind %s failed: %v", name, err)
	}
}
