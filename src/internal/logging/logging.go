// Package logging builds the loggers used by both front-ends.
//
// Design notes:
//   - One *slog.Logger is handed to every subsystem; the level is switchable at
//     runtime through a shared LevelVar, so `--log-level debug` can be turned on
//     from the GUI without restarting the proxy.
//   - Log lines always go to a rotating file (so a crash leaves evidence) and
//     optionally to stdout and to an in-memory ring buffer for the GUI pane.
//   - The text format is a stable key=value layout with a fixed prefix
//     (time level scope msg) so `cealproxy log` can filter it and humans can
//     still read it.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// UserAgent identifies the proxy on rule downloads.
const UserAgent = "CealProxy/1.2 (+https://github.com/SpaceTimee/Cealing-Host)"

// Level names accepted on the command line and in the config file.
const (
	LevelDebug = "debug"
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
	LevelOff   = "off"
)

// ParseLevel maps the config string onto a slog level.
func ParseLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case LevelDebug, "trace", "verbose":
		return slog.LevelDebug
	case LevelWarn, "warning":
		return slog.LevelWarn
	case LevelError:
		return slog.LevelError
	case LevelOff:
		return slog.Level(12) // above everything
	default:
		return slog.LevelInfo
	}
}

// ValidLevel reports whether s is an accepted level name.
func ValidLevel(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case LevelDebug, "trace", "verbose", LevelInfo, LevelWarn, "warning", LevelError, LevelOff:
		return true
	}
	return false
}

// Levels lists the accepted level names (for help text and the GUI dropdown).
func Levels() []string { return []string{LevelDebug, LevelInfo, LevelWarn, LevelError} }

// Options configure a Logger.
type Options struct {
	// Level is the initial level name.
	Level string
	// File is the log file path. Empty disables file output.
	File string
	// Stdout mirrors entries to the console.
	Stdout bool
	// Ring, when non-nil, receives every entry for the in-app log pane.
	Ring *Ring
	// MaxBytes rotates File once it grows past this size (0 disables rotation).
	MaxBytes int64
	// Keep is how many rotated files to retain.
	Keep int
}

// Logger wraps slog with the extra state the app needs.
type Logger struct {
	*slog.Logger
	level *slog.LevelVar
	file  *rotatingFile
	ring  *Ring
	path  string
	mu    sync.Mutex
}

// New builds a logger from options. The returned logger is never nil; on file
// errors it degrades to stdout/ring so logging never breaks the app.
func New(opts Options) *Logger {
	var lv slog.LevelVar
	lv.Set(ParseLevel(opts.Level))

	l := &Logger{level: &lv, ring: opts.Ring, path: opts.File}

	writers := []slog.Handler{}
	// Console handler: human-oriented text.
	if opts.Stdout {
		writers = append(writers, newTextHandler(os.Stdout, &lv))
	}
	// File handler: same text layout, rotation, always on unless disabled.
	if opts.File != "" {
		if rf, err := openRotatingFile(opts.File, opts.MaxBytes, opts.Keep); err == nil {
			l.file = rf
			writers = append(writers, newTextHandler(rf, &lv))
		}
	}
	// Ring handler last: it must see the same entries the user can inspect.
	if opts.Ring != nil {
		writers = append(writers, newRingHandler(opts.Ring, &lv))
	}
	if len(writers) == 0 {
		writers = append(writers, newTextHandler(io.Discard, &lv))
	}
	l.Logger = slog.New(&fanout{handlers: writers})
	return l
}

// Simple builds a stdout-only logger (tests, one-shot subcommands).
func Simple(level string) *Logger {
	return New(Options{Level: level, Stdout: true})
}

// Discard returns a logger that throws everything away.
func Discard() *Logger {
	var lv slog.LevelVar
	lv.Set(slog.Level(20))
	return &Logger{Logger: slog.New(newTextHandler(io.Discard, &lv)), level: &lv}
}

// SetLevel switches verbosity at runtime.
func (l *Logger) SetLevel(level string) {
	if l == nil || l.level == nil {
		return
	}
	l.level.Set(ParseLevel(level))
}

// LevelName returns the current level as a name.
func (l *Logger) LevelName() string {
	if l == nil || l.level == nil {
		return LevelInfo
	}
	switch l.level.Level() {
	case slog.LevelDebug:
		return LevelDebug
	case slog.LevelWarn:
		return LevelWarn
	case slog.LevelError:
		return LevelError
	default:
		return LevelInfo
	}
}

// FilePath is the active log file path ("" when file logging is off).
func (l *Logger) FilePath() string {
	if l == nil {
		return ""
	}
	return l.path
}

// WithFile returns a logger that also writes every entry to path (rotating),
// keeping the existing sinks. Used when a front-end supplies its own logger but
// still wants the on-disk log for debugging.
//
// If path is already active the receiver is returned unchanged.
func (l *Logger) WithFile(path string, ring *Ring) *Logger {
	if l == nil || path == "" || l.path == path {
		return l
	}
	lv := l.level
	if lv == nil {
		var v slog.LevelVar
		lv = &v
	}
	// Reuse the existing sinks and append the file handler.
	handlers := existingHandlers(l.Logger.Handler())
	rf, err := openRotatingFile(path, 0, 0)
	if err != nil {
		return l
	}
	handlers = append(handlers, newTextHandler(rf, lv))
	if ring == nil {
		ring = l.ring
	}
	out := &Logger{level: lv, ring: ring, path: path, file: rf}
	out.Logger = slog.New(&fanout{handlers: handlers})
	return out
}

// existingHandlers unwraps a fanout so extra sinks can be appended.
func existingHandlers(h slog.Handler) []slog.Handler {
	if f, ok := h.(*fanout); ok {
		out := make([]slog.Handler, len(f.handlers))
		copy(out, f.handlers)
		return out
	}
	return []slog.Handler{h}
}

// Ring returns the in-memory buffer, if any.
func (l *Logger) Ring() *Ring {
	if l == nil {
		return nil
	}
	return l.ring
}

// Flush forces buffered file data to disk.
func (l *Logger) Flush() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Sync()
	}
}

// Close flushes and closes the log file.
func (l *Logger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

// ---------------------------------------------------------------- handlers

// fanout duplicates records to every handler.
type fanout struct {
	handlers []slog.Handler
}

func (f *fanout) Enabled(ctx context.Context, level slog.Level) bool {
	for _, h := range f.handlers {
		if h.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (f *fanout) Handle(ctx context.Context, r slog.Record) error {
	var firstErr error
	for _, h := range f.handlers {
		if !h.Enabled(ctx, r.Level) {
			continue
		}
		if err := h.Handle(ctx, r.Clone()); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (f *fanout) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return &fanout{handlers: next}
}

func (f *fanout) WithGroup(name string) slog.Handler {
	if name == "" {
		return f
	}
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithGroup(name)
	}
	return &fanout{handlers: next}
}

func newTextHandler(w io.Writer, lv *slog.LevelVar) slog.Handler {
	return slog.NewTextHandler(w, &slog.HandlerOptions{
		Level: lv,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			switch a.Key {
			case slog.TimeKey:
				// Local time with milliseconds: enough to order fast requests.
				a.Value = slog.StringValue(time.Now().Format("2006-01-02 15:04:05.000"))
			case slog.LevelKey:
				if lvl, ok := a.Value.Any().(slog.Level); ok {
					a.Value = slog.StringValue(levelName(lvl))
				}
			}
			return a
		},
	})
}

// levelName is the canonical name for a slog level ("debug", "info", ...).
func levelName(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return LevelDebug
	case l < slog.LevelWarn:
		return LevelInfo
	case l < slog.LevelError:
		return LevelWarn
	default:
		return LevelError
	}
}

// levelTag produces fixed-width tags so log columns line up.
func levelTag(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return "DBG"
	case l < slog.LevelWarn:
		return "INF"
	case l < slog.LevelError:
		return "WRN"
	default:
		return "ERR"
	}
}

// ---------------------------------------------------------------- ring buffer

// Entry is one captured log line, pre-split for the UI.
type Entry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"` // compact tag: DBG/INF/WRN/ERR
	Name    string    `json:"name"`  // full name: debug/info/warn/error
	Message string    `json:"message"`
	Attrs   string    `json:"attrs"`
	Line    string    `json:"line"`
	Seq     uint64    `json:"seq"`
}

// Ring is a fixed-size in-memory log buffer. It is safe for concurrent use and
// is what the GUI shows in its log pane.
type Ring struct {
	mu      sync.Mutex
	max     int
	seq     uint64
	items   []Entry
	total   uint64
	dropped uint64
}

// NewRing creates a buffer holding the last max entries.
func NewRing(max int) *Ring {
	if max <= 0 {
		max = 1000
	}
	return &Ring{max: max, items: make([]Entry, 0, max)}
}

// Entries returns a copy of the buffered entries, newest last.
func (r *Ring) Entries() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Entry, len(r.items))
	copy(out, r.items)
	return out
}

// Lines returns just the rendered lines, newest last.
func (r *Ring) Lines() []string {
	entries := r.Entries()
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Line
	}
	return out
}

// Since returns entries with Seq greater than after.
func (r *Ring) Since(after uint64) []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Entry, 0, 32)
	for _, e := range r.items {
		if e.Seq > after {
			out = append(out, e)
		}
	}
	return out
}

// Seq is the sequence number of the newest entry.
func (r *Ring) Seq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seq
}

// Total counts every entry ever written (including evicted ones).
func (r *Ring) Total() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total
}

// Stats reports buffer pressure: total writes, evicted, capacity.
func (r *Ring) Stats() (total, dropped uint64, capacity int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total, r.dropped, r.max
}

// Clear empties the buffer.
func (r *Ring) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = r.items[:0]
}

func (r *Ring) add(e Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	e.Seq = r.seq
	r.total++
	if len(r.items) == r.max {
		// Slide the window: drop the oldest entry.
		copy(r.items, r.items[1:])
		r.items = r.items[:len(r.items)-1]
		r.dropped++
	}
	r.items = append(r.items, e)
}

func newRingHandler(ring *Ring, lv *slog.LevelVar) slog.Handler {
	return &ringHandler{ring: ring, level: lv, attrs: nil}
}

type ringHandler struct {
	ring  *Ring
	level *slog.LevelVar
	attrs []slog.Attr
}

func (h *ringHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *ringHandler) Handle(_ context.Context, r slog.Record) error {
	all := make([]slog.Attr, 0, len(h.attrs)+r.NumAttrs())
	all = append(all, h.attrs...)
	r.Attrs(func(a slog.Attr) bool {
		all = append(all, a)
		return true
	})

	ts := r.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	tag := levelTag(r.Level)
	name := levelName(r.Level)

	var attrText strings.Builder
	for _, a := range all {
		if attrText.Len() > 0 {
			attrText.WriteByte(' ')
		}
		attrText.WriteString(a.Key)
		attrText.WriteByte('=')
		attrText.WriteString(formatValue(a.Value))
	}
	line := fmt.Sprintf("%s %s %s", ts.Format("15:04:05.000"), name, r.Message)
	if attrText.Len() > 0 {
		line += "  " + attrText.String()
	}
	h.ring.add(Entry{
		Time:    ts,
		Level:   tag,
		Name:    name,
		Message: r.Message,
		Attrs:   attrText.String(),
		Line:    line,
	})
	return nil
}

func (h *ringHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	return &ringHandler{ring: h.ring, level: h.level, attrs: merged}
}

func (h *ringHandler) WithGroup(string) slog.Handler { return h }

// formatValue renders an attribute value the same way the text handler does.
func formatValue(v slog.Value) string {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		s := v.String()
		if strings.ContainsAny(s, " \t\"=") || s == "" {
			return fmt.Sprintf("%q", s)
		}
		return s
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().Format("2006-01-02 15:04:05.000")
	default:
		return fmt.Sprintf("%v", v.Any())
	}
}

// ---------------------------------------------------------------- rotating file

const (
	defaultMaxBytes = 8 << 20 // 8 MiB
	defaultKeep     = 3
)

// rotatingFile is an io.WriteCloser that renames the file when it grows past
// maxBytes, keeping at most keep older copies (name.1, name.2, ...).
type rotatingFile struct {
	mu       sync.Mutex
	path     string
	f        *os.File
	size     int64
	maxBytes int64
	keep     int
}

func openRotatingFile(path string, maxBytes int64, keep int) (*rotatingFile, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	if keep <= 0 {
		keep = defaultKeep
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &rotatingFile{path: path, f: f, size: st.Size(), maxBytes: maxBytes, keep: keep}, nil
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return len(p), nil
	}
	if r.size+int64(len(p)) > r.maxBytes {
		r.rotateLocked()
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

func (r *rotatingFile) rotateLocked() {
	_ = r.f.Close()
	// Shift name.(keep-1) -> name.keep, ... name -> name.1
	for i := r.keep - 1; i >= 1; i-- {
		old := fmt.Sprintf("%s.%d", r.path, i)
		next := fmt.Sprintf("%s.%d", r.path, i+1)
		if _, err := os.Stat(old); err == nil {
			_ = os.Rename(old, next)
		}
	}
	_ = os.Rename(r.path, r.path+".1")
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		// Keep the old handle semantics: logging must not panic.
		r.f = nil
		r.size = 0
		return
	}
	r.f = f
	r.size = 0
}

func (r *rotatingFile) Sync() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	return r.f.Sync()
}

func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
