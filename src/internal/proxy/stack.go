package proxy

import "runtime"

// stackTrace captures the current goroutine stack for panic logs.
func stackTrace() string {
	buf := make([]byte, 16<<10)
	n := runtime.Stack(buf, false)
	return string(buf[:n])
}
