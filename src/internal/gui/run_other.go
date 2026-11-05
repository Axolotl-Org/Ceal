//go:build !windows

package gui

import (
	"errors"

	"cealproxy/src/internal/config"
)

// Run reports that the WebView2 front-end is Windows-only. The core proxy still
// builds and runs everywhere through the CLI.
func Run(cfg *config.Config) error {
	return errors.New("GUI (WebView2) 目前仅支持 Windows；请使用 cealproxy 命令行版")
}
