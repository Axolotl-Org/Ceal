//go:build windows

package gui

import (
	"fmt"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
)

// hasConsole reports whether the process is attached to a console window.
// A -H windowsgui build launched from Explorer has none, so anything printed to
// stdout/stderr is lost and we must surface it through a dialog instead.
func hasConsole() bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getConsoleWindow := kernel32.NewProc("GetConsoleWindow")
	hwnd, _, _ := getConsoleWindow.Call()
	return hwnd != 0
}

// OpenBrowser launches the default browser and verifies the hand-off worked.
func OpenBrowser(url string) error {
	// ShellExecuteW is more reliable than rundll32 in restricted sessions.
	shell32 := syscall.NewLazyDLL("shell32.dll")
	proc := shell32.NewProc("ShellExecuteW")
	verb, _ := syscall.UTF16PtrFromString("open")
	target, err := syscall.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	ret, _, callErr := proc.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0, 0, 1, // SW_SHOWNORMAL
	)
	// ShellExecuteW returns a value > 32 on success.
	if ret <= 32 {
		// Fall back to cmd start, which sometimes works where ShellExecute fails.
		cmd := exec.Command("cmd", "/c", "start", "", url)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("无法打开浏览器 (ShellExecute=%d: %v): %w", ret, callErr, err)
		}
	}
	return nil
}

// announceURLAsync shows the UI address without blocking the caller.
// The dialog runs on its own goroutine: a modal message box must never stall the
// HTTP server or the browser launch (that was the "GUI 完全不可用" symptom).
func announceURLAsync(url, urlFile string) {
	if hasConsole() {
		return // the printed banner is enough
	}
	msg := "CealProxy GUI 已启动。\n\n请在浏览器中打开：\n\n" + url
	if urlFile != "" {
		msg += "\n\n地址也已写入：\n" + urlFile
	}
	msg += "\n\n点击「确定」后程序继续运行。"
	go func() {
		time.Sleep(1500 * time.Millisecond) // let the browser window come up first
		_ = Notify("CealProxy GUI", msg)
	}()
}
