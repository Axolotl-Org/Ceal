//go:build windows

package gui

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
)

// WebView2Status reports whether the native window can be used at all.
//
// Problem it solves: go-webview2 does not return an error when the WebView2
// embedding fails — the completion callback dereferences a nil controller and
// panics inside a C callback, which kills the process (and in a -H windowsgui
// build that death is completely silent). So we probe first and fall back to the
// browser transport instead of walking into that trap.
type WebView2Status struct {
	// RuntimeVersion is the installed Evergreen runtime version ("" if none).
	RuntimeVersion string
	// BrowserExe is the msedgewebview2.exe used by the runtime.
	BrowserExe string
	// Spawnable reports whether that process can actually be started. Sandboxed
	// or heavily restricted sessions report a runtime but forbid the spawn.
	Spawnable bool
	// Reason explains a negative result in human terms.
	Reason string
}

// Usable reports whether the WebView2 window should be attempted.
func (s WebView2Status) Usable() bool {
	return s.RuntimeVersion != "" && s.Spawnable
}

// ProbeWebView2 checks the runtime and verifies the browser process can start.
func ProbeWebView2() WebView2Status {
	var st WebView2Status

	version, err := webviewloader.GetInstalledVersion()
	if err != nil {
		st.Reason = "无法读取 WebView2 运行时版本: " + err.Error()
		return st
	}
	if version == "" {
		st.Reason = "系统未安装 WebView2 运行时 (Evergreen Runtime)"
		return st
	}
	st.RuntimeVersion = version

	exe := findWebView2Browser(version)
	if exe == "" {
		st.Reason = "已安装 WebView2 运行时 " + version + "，但找不到 msedgewebview2.exe"
		return st
	}
	st.BrowserExe = exe

	// The runtime version check alone is not enough: sessions with a restricted
	// token can see the runtime yet be refused when launching the browser
	// process. Starting it once with --version is a cheap, side-effect-free test.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "--version")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		st.Reason = "启动 msedgewebview2.exe 超时，可能被安全策略阻塞"
	case err != nil:
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			st.Reason = "msedgewebview2.exe 无法启动: " + err.Error() + " (" + msg + ")"
		} else {
			st.Reason = "msedgewebview2.exe 无法启动: " + err.Error()
		}
	default:
		st.Spawnable = true
	}
	return st
}

// findWebView2Browser locates msedgewebview2.exe for the given runtime version.
func findWebView2Browser(version string) string {
	var roots []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		if base := os.Getenv(env); base != "" {
			roots = append(roots, filepath.Join(base, "Microsoft", "EdgeWebView", "Application"))
		}
	}
	for _, root := range roots {
		if version != "" {
			p := filepath.Join(root, version, "msedgewebview2.exe")
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
		// Fall back to any installed version directory.
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			p := filepath.Join(root, e.Name(), "msedgewebview2.exe")
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	return ""
}

// webviewVersion exposes the library version check for diagnostics.
func webviewVersion() (string, error) { return webviewloader.GetInstalledVersion() }

var _ = webview2.New
