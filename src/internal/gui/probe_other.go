//go:build !windows

package gui

// WebView2Status mirrors the Windows type so the front-end compiles everywhere.
type WebView2Status struct {
	RuntimeVersion string
	BrowserExe     string
	Spawnable      bool
	Reason         string
}

// Usable is always false off Windows: the native host is Windows-only.
func (s WebView2Status) Usable() bool { return false }

// ProbeWebView2 explains why the native window is unavailable.
func ProbeWebView2() WebView2Status {
	return WebView2Status{Reason: "WebView2 原生窗口仅支持 Windows"}
}
