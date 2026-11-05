package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// logLine builds a line in the exact layout the file handler writes.
func logLine(ts time.Time, level, msg string) string {
	return ts.Format("2006-01-02 15:04:05.000") + " level=" + level + " msg=" + msg
}

func TestLogFilterByLevel(t *testing.T) {
	now := time.Now()
	lines := []string{
		logLine(now, "debug", "dbg-line"),
		logLine(now, "info", "info-line"),
		logLine(now, "warn", "warn-line"),
		logLine(now, "error", "err-line"),
	}
	cases := []struct {
		level string
		want  int
	}{
		{"", 4},
		{"debug", 4},
		{"info", 3},
		{"warn", 2},
		{"error", 1},
	}
	for _, c := range cases {
		f := logFilter{level: c.level}
		if err := f.validate(); err != nil {
			t.Fatalf("validate(%q): %v", c.level, err)
		}
		n := 0
		for _, line := range lines {
			if f.matches(line) {
				n++
			}
		}
		if n != c.want {
			t.Errorf("level=%q matched %d lines, want %d", c.level, n, c.want)
		}
	}
}

func TestLogFilterByGrep(t *testing.T) {
	now := time.Now()
	f := logFilter{grep: "GOOGLE"}
	f.validate()
	if !f.matches(logLine(now, "info", "host=www.google.com")) {
		t.Error("grep should be case-insensitive")
	}
	if f.matches(logLine(now, "info", "host=github.com")) {
		t.Error("non-matching line should be dropped")
	}
}

func TestLogFilterBySince(t *testing.T) {
	old := logLine(time.Now().Add(-2*time.Hour), "info", "old")
	fresh := logLine(time.Now(), "info", "fresh")

	f := logFilter{since: time.Minute}
	f.validate()
	if f.matches(old) {
		t.Error("old line should be filtered out by --since")
	}
	if !f.matches(fresh) {
		t.Error("fresh line should pass --since")
	}
}

func TestLogFilterRejectsBadLevel(t *testing.T) {
	f := logFilter{level: "nope"}
	if err := f.validate(); err == nil {
		t.Error("expected an error for an unknown level")
	}
}

func TestLineTimeParsing(t *testing.T) {
	line := logLine(time.Date(2026, 3, 4, 5, 6, 7, 123000000, time.Local), "info", "x")
	ts, ok := lineTime(line)
	if !ok {
		t.Fatal("timestamp not parsed")
	}
	if ts.Hour() != 5 || ts.Minute() != 6 || ts.Nanosecond()/1e6 != 123 {
		t.Errorf("parsed time wrong: %v", ts)
	}
	if _, ok := lineTime("no timestamp here"); ok {
		t.Error("garbage line should not parse")
	}
}

func TestLineLevelName(t *testing.T) {
	cases := map[string]string{
		"2026-01-01 00:00:00.000 level=debug msg=x": "debug",
		"2026-01-01 00:00:00.000 level=info msg=x":  "info",
		"2026-01-01 00:00:00.000 level=warn msg=x":  "warn",
		"2026-01-01 00:00:00.000 level=error msg=x": "error",
		"2026-01-01 00:00:00.000 DBG msg=x":         "debug", // compact tag
		"garbage":                                   "",
	}
	for in, want := range cases {
		if got := lineLevelName(in); got != want {
			t.Errorf("lineLevelName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPrintLogTailKeepsLastN(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.log")
	now := time.Now()
	var sb strings.Builder
	for i := 0; i < 50; i++ {
		sb.WriteString(logLine(now, "info", "line-"+itoa(i)))
		sb.WriteString("\n")
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	f := logFilter{}
	f.validate()
	if err := printLogTail(&out, path, 5, f, false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 lines, got %d", len(lines))
	}
	if !strings.Contains(lines[4], "line-49") {
		t.Errorf("last line should be the newest, got %q", lines[4])
	}
}

func TestPrintLogTailHandlesMissingFile(t *testing.T) {
	var out strings.Builder
	f := logFilter{}
	f.validate()
	err := printLogTail(&out, filepath.Join(t.TempDir(), "nope.log"), 5, f, false)
	if err != nil {
		t.Errorf("missing file should not error: %v", err)
	}
	if !strings.Contains(out.String(), "不存在") {
		t.Errorf("expected a friendly message, got %q", out.String())
	}
}

func TestExportLog(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.log")
	if err := os.WriteFile(src, []byte("hello\nworld\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "sub", "report.txt")
	if err := exportLog(src, dst); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "CealProxy 日志导出") {
		t.Error("report header missing")
	}
	if !strings.Contains(string(data), "hello") {
		t.Error("log content missing")
	}
}

func TestResolveLogPathFromDataDir(t *testing.T) {
	dir := t.TempDir()
	c := newCtl()
	c.dataDir = dir
	p, err := resolveLogPath(c)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(p) != "cealproxy.log" {
		t.Errorf("unexpected log name: %s", p)
	}
}

func TestJSONOutput(t *testing.T) {
	line := logLine(time.Now(), "warn", "上游请求失败") + " host=x.com err=boom"
	var sb strings.Builder
	emitLine(&sb, line, true)
	out := sb.String()
	for _, want := range []string{`"level":"WRN"`, `"message":"上游请求失败"`, `"attrs":"host=x.com err=boom"`} {
		if !strings.Contains(out, want) {
			t.Errorf("JSON output missing %s: %s", want, out)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
