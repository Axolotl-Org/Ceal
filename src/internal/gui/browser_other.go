//go:build !windows

package gui

import (
	"fmt"
	"os/exec"
	"runtime"
)

// OpenBrowser launches the default browser on non-Windows platforms.
func OpenBrowser(url string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}

// announceURLAsync prints the address; every non-Windows terminal is a console.
func announceURLAsync(url, urlFile string) {
	fmt.Printf("  界面地址  %s\n", url)
}
