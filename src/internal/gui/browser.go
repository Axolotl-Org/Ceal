package gui

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"cealproxy/src/internal/config"
)

// RunBrowser serves the UI over HTTP and opens it in the default browser. It
// blocks until the window/page closes the app or the process is interrupted.
func RunBrowser(cfg *config.Config) error {
	ctl := NewController(cfg)
	defer ctl.Close()

	srv, err := ServeHTTP(ctl)
	if err != nil {
		return err
	}
	defer srv.Close()

	if err := OpenBrowser(srv.URL()); err != nil {
		return fmt.Errorf("请手动在浏览器中打开 %s (%w)", srv.URL(), err)
	}
	fmt.Printf("CealProxy GUI 已启动: %s  (关闭此窗口即退出)\n", srv.URL())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case <-srv.Done():
	}
	return nil
}
