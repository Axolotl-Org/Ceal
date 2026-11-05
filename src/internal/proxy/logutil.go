package proxy

import (
	"crypto/tls"
	"log"
	"log/slog"
	"strings"
)

// tlsVersionName renders a TLS version constant for logs.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return "unknown"
	}
}

// defaultPort maps a URL scheme to its default port.
func defaultPort(scheme string) string {
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

// truncateURL shortens very long URLs so log lines stay readable.
func truncateURL(u string) string {
	const max = 200
	if len(u) <= max {
		return u
	}
	return u[:max] + "…"
}

// newServerErrorLog routes net/http internals through slog so protocol-level
// problems (bad client requests, TLS errors) appear in the normal log stream.
func newServerErrorLog(logger *slog.Logger) *log.Logger {
	return log.New(&slogWriter{logger: logger}, "", 0)
}

type slogWriter struct {
	logger *slog.Logger
}

func (w *slogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" {
		w.logger.Debug("http", "detail", msg)
	}
	return len(p), nil
}
