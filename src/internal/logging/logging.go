// Package logging builds the slog loggers used by both front-ends.
package logging

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// UserAgent identifies the proxy on rule downloads.
const UserAgent = "CealProxy/1.1 (+https://github.com/SpaceTimee/Cealing-Host)"

// ParseLevel maps the config string onto a slog level.
func ParseLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// New builds a stdout logger.
func New(level string) *slog.Logger {
	l, _ := NewWithFile(level, "")
	return l
}

// NewWithFile builds a logger writing to path (or stdout when path is empty).
// The returned closer is never nil.
func NewWithFile(level, path string) (*slog.Logger, func()) {
	var w io.Writer = os.Stdout
	closer := func() {}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
				w = f
				closer = func() { _ = f.Close() }
			}
		}
	}
	return NewWithWriter(w, level), closer
}

// NewWithWriter builds a logger over an arbitrary writer (used by the GUI's
// in-app log pane).
func NewWithWriter(w io.Writer, level string) *slog.Logger {
	h := slog.NewTextHandler(w, &slog.HandlerOptions{
		Level: ParseLevel(level),
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				a.Value = slog.StringValue(time.Now().Format("2006-01-02 15:04:05"))
			}
			return a
		},
	})
	return slog.New(h)
}

// Discard returns a logger that throws everything away.
func Discard() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}
