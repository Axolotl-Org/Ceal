package app

import "runtime"

// runtimeOS reports the OS name in log entries (no build tags needed).
func runtimeOS() string { return runtime.GOOS }
