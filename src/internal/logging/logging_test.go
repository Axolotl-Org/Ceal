package logging

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"debug":   slog.LevelDebug,
		"DEBUG":   slog.LevelDebug,
		"info":    slog.LevelInfo,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
		"":        slog.LevelInfo,
		"bogus":   slog.LevelInfo,
	}
	for in, want := range cases {
		if got := ParseLevel(in); got != want {
			t.Errorf("ParseLevel(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestValidLevel(t *testing.T) {
	for _, l := range []string{"debug", "info", "warn", "error", "off"} {
		if !ValidLevel(l) {
			t.Errorf("%q should be valid", l)
		}
	}
	for _, l := range []string{"", "nope", "infoo"} {
		if ValidLevel(l) {
			t.Errorf("%q should be invalid", l)
		}
	}
	// Aliases accepted by ParseLevel.
	for _, l := range []string{"trace", "verbose"} {
		if !ValidLevel(l) {
			t.Errorf("%q should be a valid alias", l)
		}
	}
}

func TestRingCapturesAndEvicts(t *testing.T) {
	ring := NewRing(3)
	log := New(Options{Level: "debug", Ring: ring, Stdout: false})
	for _, msg := range []string{"one", "two", "three", "four"} {
		log.Info(msg)
	}
	entries := ring.Entries()
	if len(entries) != 3 {
		t.Fatalf("ring size = %d, want 3", len(entries))
	}
	if entries[0].Message != "two" || entries[2].Message != "four" {
		t.Errorf("wrong tail kept: %v", messages(entries))
	}
	total, dropped, capacity := ring.Stats()
	if total != 4 || dropped != 1 || capacity != 3 {
		t.Errorf("stats = total %d dropped %d cap %d", total, dropped, capacity)
	}
}

func TestRingLevelFiltering(t *testing.T) {
	ring := NewRing(10)
	log := New(Options{Level: "warn", Ring: ring})
	log.Debug("hidden")
	log.Info("hidden too")
	log.Warn("shown")
	log.Error("also shown")

	entries := ring.Entries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d: %v", len(entries), messages(entries))
	}
	if entries[0].Level != "WRN" || entries[1].Level != "ERR" {
		t.Errorf("unexpected tags: %v", entries)
	}
	if entries[0].Name != "warn" || entries[1].Name != "error" {
		t.Errorf("unexpected level names: %v", entries)
	}
}

func TestSetLevelAtRuntime(t *testing.T) {
	ring := NewRing(20)
	log := New(Options{Level: "info", Ring: ring})
	log.Debug("before")
	if n := len(ring.Entries()); n != 0 {
		t.Fatalf("debug should be filtered at info level, got %d entries", n)
	}
	log.SetLevel("debug")
	if log.LevelName() != "debug" {
		t.Errorf("LevelName = %q", log.LevelName())
	}
	log.Debug("after")
	if n := len(ring.Entries()); n != 1 {
		t.Fatalf("debug should pass after SetLevel, got %d entries", n)
	}
}

func TestSinceReturnsOnlyNewer(t *testing.T) {
	ring := NewRing(50)
	log := New(Options{Level: "info", Ring: ring})
	log.Info("first")
	seq := ring.Seq()
	log.Info("second")
	log.Info("third")

	got := ring.Since(seq)
	if len(got) != 2 || got[0].Message != "second" {
		t.Errorf("Since wrong: %v", messages(got))
	}
	if len(ring.Since(0)) != 3 {
		t.Errorf("Since(0) should return everything")
	}
}

func TestClear(t *testing.T) {
	ring := NewRing(10)
	log := New(Options{Level: "info", Ring: ring})
	log.Info("x")
	ring.Clear()
	if len(ring.Entries()) != 0 {
		t.Error("Clear did not empty the ring")
	}
	// Sequence numbers must keep increasing so the UI does not re-render.
	before := ring.Seq()
	log.Info("y")
	if ring.Seq() <= before {
		t.Error("sequence should advance after Clear")
	}
}

func TestFileSinkAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "test.log")
	log := New(Options{Level: "debug", File: path, MaxBytes: 512, Keep: 2})
	for i := 0; i < 200; i++ {
		log.Info("filler line to force rotation",
			"index", i, "payload", strings.Repeat("x", 60))
	}
	log.Close()

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("log file missing: %v", err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Errorf("expected a rotated file: %v", err)
	}
	// At most `Keep` rotated files.
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Error("rotation kept more files than configured")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Error("current log file is empty")
	}
	if !bytes.Contains(data, []byte("filler line")) {
		t.Error("log content missing")
	}
}

func TestFileOutputFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fmt.log")
	log := New(Options{Level: "debug", File: path})
	log.Info("请求完成", "id", 7, "status", 200, "elapsed", "12ms")
	log.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := string(data)
	for _, want := range []string{"level=info", "请求完成", "id=7", "status=200", "elapsed=12ms"} {
		if !strings.Contains(line, want) {
			t.Errorf("log line missing %q: %s", want, line)
		}
	}
	// The timestamp must be the local "date time.millis" layout so `log --since`
	// and `tail` keep working.
	if !strings.Contains(line, ".") || len(line) < 23 {
		t.Errorf("timestamp layout unexpected: %s", line)
	}
}

func TestQuotedAttributesRoundTrip(t *testing.T) {
	ring := NewRing(5)
	log := New(Options{Level: "info", Ring: ring})
	log.Info("msg", "with space", "a b", "plain", "c")
	e := ring.Entries()[0]
	if !strings.Contains(e.Attrs, `with space="a b"`) {
		t.Errorf("spaced value not quoted: %s", e.Attrs)
	}
	if !strings.Contains(e.Attrs, "plain=c") {
		t.Errorf("plain value mangled: %s", e.Attrs)
	}
}

func TestWithFileAddsSink(t *testing.T) {
	dir := t.TempDir()
	ring := NewRing(10)
	base := New(Options{Level: "info", Ring: ring})
	withFile := base.WithFile(filepath.Join(dir, "extra.log"), nil)
	defer withFile.Close()

	if withFile.FilePath() == "" {
		t.Fatal("WithFile did not report a path")
	}
	if withFile == base {
		t.Fatal("WithFile should return a new logger")
	}
	withFile.Info("to both sinks")

	// Ring (from base) and file both received it.
	if len(ring.Entries()) != 1 {
		t.Errorf("ring should still receive entries, got %d", len(ring.Entries()))
	}
	data, err := os.ReadFile(withFile.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "to both sinks") {
		t.Errorf("file sink empty: %s", data)
	}
}

func TestWithFileIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "once.log")
	log := New(Options{Level: "info", File: path})
	defer log.Close()
	again := log.WithFile(path, nil)
	if again != log {
		t.Error("WithFile on the same path should return the receiver")
	}
}

func TestDiscardIsSilent(t *testing.T) {
	d := Discard()
	if d == nil {
		t.Fatal("Discard returned nil")
	}
	d.Debug("nothing")
	d.Error("nothing")
	if d.Ring() != nil {
		t.Error("discard logger should not have a ring")
	}
}

func TestNilReceiverSafety(t *testing.T) {
	var l *Logger
	l.SetLevel("debug") // must not panic
	l.Flush()           // must not panic
	l.Close()           // must not panic
	if l.FilePath() != "" {
		t.Error("nil logger should report no path")
	}
	if l.LevelName() != "info" {
		t.Error("nil logger should report the default level")
	}
	if l.Ring() != nil {
		t.Error("nil logger should have no ring")
	}
}

func messages(entries []Entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Message
	}
	return out
}
