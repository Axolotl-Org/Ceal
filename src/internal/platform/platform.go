// Package platform isolates the OS-specific bits: the certificate trust store,
// the system proxy switch and the single-instance lock.
//
// Windows uses CryptoAPI / certutil / reg.exe directly; other platforms fall
// back to clear "do it manually" errors while keeping the rest of the app fully
// functional.
package platform

import "cealproxy/src/internal/cert"

// TrustStore installs and removes the local root CA.
type TrustStore interface {
	Trusted(ca *cert.CA) bool
	Install(ca *cert.CA) error
	Uninstall(ca *cert.CA) error
}

// SystemProxy reads and writes the OS-wide HTTP proxy setting.
type SystemProxy interface {
	// Supported reports whether the platform implements this feature.
	Supported() bool
	// Current returns the active configuration.
	Current() (ProxySetting, error)
	// Enable points the system proxy at addr.
	Enable(addr, bypass string) error
	// Disable switches the system proxy off.
	Disable() error
}

// ProxySetting is a snapshot of the system proxy configuration.
type ProxySetting struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Bypass  string `json:"bypass"`
}

// Default returns the platform implementations.
func Default() (TrustStore, SystemProxy) {
	return defaultTrustStore{}, defaultSystemProxy{}
}

// Lock acquires an exclusive single-instance lock.
// The returned release function is always non-nil on success.
func Lock(name string) (func(), error) { return lockInstance(name) }
