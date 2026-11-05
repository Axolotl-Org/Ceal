package main

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// runHidden runs a command without flashing a console window.
func runHidden(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func runCertutil(args ...string) ([]byte, error) {
	return runHidden("certutil", args...)
}

func decodeGBKish(b []byte) string {
	s := string(b)
	// Strip the C1 control characters produced by GBK bytes in a UTF-8 view;
	// the remaining ASCII hints ("success", "0x80070005") are what matter.
	var out strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' {
			out.WriteRune('\n')
			continue
		}
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			continue
		}
		out.WriteRune(r)
	}
	return strings.TrimSpace(out.String())
}

// waitForTrust polls the store briefly: some security products apply the
// change asynchronously.
func waitForTrust(ca *CA, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if isCATrusted(ca) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return isCATrusted(ca)
}

var _ = fmt.Sprintf
var _ = syscall.Getpid
