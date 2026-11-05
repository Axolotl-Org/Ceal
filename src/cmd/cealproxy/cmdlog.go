package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cealproxy/src/internal/config"
	"cealproxy/src/internal/logging"
)

// cmdLog implements `cealproxy log`, the debugging companion:
//
//	cealproxy log                       show the last lines of the log file
//	cealproxy log -f                    follow it (like tail -f)
//	cealproxy log --level debug -f      follow only debug+ lines
//	cealproxy log --grep x.com          filter by substring
//	cealproxy log --since 10m           only the last 10 minutes
//	cealproxy log --json                machine-readable output
//	cealproxy log --export out.txt      copy the buffer/file to a report
func cmdLog(args []string) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	c := newCtl()
	var (
		follow   bool
		level    string
		grep     string
		since    time.Duration
		lines    int
		jsonOut  bool
		exportTo string
		truncate bool
	)
	fs.StringVar(&c.cfgPath, "c", "", "config file")
	fs.StringVar(&c.cfgPath, "config", "", "config file")
	fs.StringVar(&c.dataDir, "data-dir", "", "data directory")
	fs.StringVar(&c.cfgFlags.logFile, "log-file", "", "log file path")
	fs.BoolVar(&follow, "f", false, "follow the log (tail -f)")
	fs.BoolVar(&follow, "follow", false, "follow the log (tail -f)")
	fs.StringVar(&level, "level", "", "minimum level: debug|info|warn|error")
	fs.StringVar(&grep, "grep", "", "only lines containing this text")
	fs.DurationVar(&since, "since", 0, "only entries newer than this duration (e.g. 10m)")
	fs.IntVar(&lines, "n", 80, "number of recent lines to show")
	fs.BoolVar(&jsonOut, "json", false, "emit JSON lines instead of text")
	fs.StringVar(&exportTo, "export", "", "copy the log to this file and exit")
	fs.BoolVar(&truncate, "clear", false, "truncate the log file before exiting")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if err := c.load(); err != nil {
		return err
	}
	path, err := resolveLogPath(c)
	if err != nil {
		return err
	}
	if path == "" {
		return errors.New("未启用日志文件（使用 --log-file 或 --data-dir 指定）")
	}

	filter := logFilter{level: level, grep: grep, since: since}
	if err := filter.validate(); err != nil {
		return err
	}

	if exportTo != "" {
		return exportLog(path, exportTo)
	}
	if truncate {
		if err := os.Truncate(path, 0); err != nil {
			return fmt.Errorf("清空日志失败: %w", err)
		}
		fmt.Println("已清空:", path)
		if !follow {
			return nil
		}
	}

	fmt.Fprintf(os.Stderr, "# 日志文件: %s\n", path)
	if !follow {
		return printLogTail(os.Stdout, path, lines, filter, jsonOut)
	}
	if fp := rotatePath(path); fp != "" {
		fmt.Fprintf(os.Stderr, "# 轮转文件: %s\n", fp)
	}
	return followLog(os.Stdout, path, filter, jsonOut)
}

// resolveLogPath finds the log file: explicit flag, config, or <data>/<name>.
func resolveLogPath(c *ctl) (string, error) {
	if c.cfgFlags.logFile != "" {
		abs, err := filepath.Abs(c.cfgFlags.logFile)
		if err != nil {
			return "", err
		}
		return abs, nil
	}
	dir, err := config.ResolveDataDir(c.dataDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "cealproxy.log"), nil
}

// rotatePath reports the current rotated file, if any.
func rotatePath(path string) string {
	p := path + ".1"
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return ""
}

// logFilter decides whether a line is shown.
type logFilter struct {
	level string
	grep  string
	since time.Duration
	min   int
}

func (f *logFilter) validate() error {
	if f.level == "" {
		return nil
	}
	if !logging.ValidLevel(f.level) {
		return fmt.Errorf("未知级别 %q (可用: debug/info/warn/error)", f.level)
	}
	f.min = levelRanks[strings.ToLower(strings.TrimSpace(f.level))]
	return nil
}

// matches applies the level/grep/time filters to one rendered line.
//
// The text layout is "2006-01-02 15:04:05.000 <level> msg key=value …", so the
// level sits at a fixed offset and the timestamp is the first 23 characters.
func (f logFilter) matches(line string) bool {
	if strings.TrimSpace(line) == "" {
		return false
	}
	if f.min > 0 && lineLevelRank(line) < f.min {
		return false
	}
	if f.grep != "" && !strings.Contains(strings.ToLower(line), strings.ToLower(f.grep)) {
		return false
	}
	if f.since > 0 {
		ts, ok := lineTime(line)
		if !ok || time.Since(ts) > f.since {
			return false
		}
	}
	return true
}

// lineLevelRank extracts the level of a text log line.
func lineLevelRank(line string) int {
	if r, ok := levelRanks[lineLevelName(line)]; ok {
		return r
	}
	return 0
}

// lineLevelName returns the canonical level name found in a line ("" if none).
// The file handler writes slog text format ("level=info"); bare tags such as
// "INF" are accepted as well so hand-edited or older logs still parse.
func lineLevelName(line string) string {
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(strings.Trim(f, `"`), "level="); ok {
			if name := normalizeLevelName(v); name != "" {
				return name
			}
		}
	}
	for _, f := range strings.Fields(line) {
		if name := normalizeLevelName(strings.Trim(f, `"`)); name != "" {
			return name
		}
	}
	return ""
}

// normalizeLevelName maps any accepted spelling to the canonical name.
func normalizeLevelName(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "debug", "dbg":
		return "debug"
	case "info", "inf":
		return "info"
	case "warn", "wrn", "warning":
		return "warn"
	case "error", "err":
		return "error"
	}
	return ""
}

var levelRanks = map[string]int{
	"debug": 0, "dbg": 0,
	"info": 1, "inf": 1,
	"warn": 2, "wrn": 2,
	"error": 3, "err": 3,
}

// lineTag is kept for callers that want the compact tag in JSON output.
func lineTag(line string) string {
	name := lineLevelName(line)
	switch name {
	case "debug":
		return "DBG"
	case "warn":
		return "WRN"
	case "error":
		return "ERR"
	case "info":
		return "INF"
	}
	return ""
}

// lineTime parses the leading timestamp of a text log line.
func lineTime(line string) (time.Time, bool) {
	const layout = "2006-01-02 15:04:05.000"
	if len(line) < len(layout) {
		return time.Time{}, false
	}
	ts, err := time.ParseInLocation(layout, line[:len(layout)], time.Local)
	if err != nil {
		return time.Time{}, false
	}
	return ts, true
}

// printLogTail prints the last n matching lines.
func printLogTail(w io.Writer, path string, n int, f logFilter, jsonOut bool) error {
	fh, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(w, "（日志文件尚不存在: %s）\n", path)
			return nil
		}
		return err
	}
	defer fh.Close()

	var kept []string
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !f.matches(line) {
			continue
		}
		kept = append(kept, line)
		if len(kept) > n {
			kept = kept[1:]
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, line := range kept {
		emitLine(w, line, jsonOut)
	}
	if len(kept) == 0 {
		fmt.Fprintln(w, "（没有匹配的日志行）")
	}
	return nil
}

// followLog streams new lines until interrupted (Ctrl+C).
func followLog(w io.Writer, path string, f logFilter, jsonOut bool) error {
	fh, err := os.Open(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// Wait for the file to appear.
		for i := 0; i < 100; i++ {
			time.Sleep(100 * time.Millisecond)
			if fh, err = os.Open(path); err == nil {
				break
			}
		}
		if err != nil {
			return fmt.Errorf("日志文件不存在: %s", path)
		}
	}
	defer fh.Close()

	// Start at the end: follow shows new activity, not history.
	if _, err := fh.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "# 正在跟踪日志，Ctrl+C 退出")

	reader := bufio.NewReader(fh)
	var partial string
	for {
		chunk, err := reader.ReadString('\n')
		if len(chunk) > 0 {
			partial += chunk
			for {
				idx := strings.IndexByte(partial, '\n')
				if idx < 0 {
					break
				}
				line := strings.TrimRight(partial[:idx], "\r")
				partial = partial[idx+1:]
				if f.matches(line) {
					emitLine(w, line, jsonOut)
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return err
			}
			// Handle log rotation: reopen when the file was moved.
			if st, serr := fh.Stat(); serr == nil {
				if cur, cerr := os.Stat(path); cerr == nil && !os.SameFile(st, cur) {
					fh.Close()
					if nf, oerr := os.Open(path); oerr == nil {
						fh = nf
						reader = bufio.NewReader(nf)
						continue
					}
				} else if cerr == nil && cur.Size() < st.Size() {
					// Truncated in place: rewind.
					_, _ = fh.Seek(0, io.SeekStart)
					reader = bufio.NewReader(fh)
					continue
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}

// emitLine writes one line either verbatim or as JSON.
func emitLine(w io.Writer, line string, jsonOut bool) {
	if !jsonOut {
		fmt.Fprintln(w, line)
		return
	}
	entry := logging.Entry{Level: lineTag(line), Name: lineLevelName(line), Line: line}
	if ts, ok := lineTime(line); ok {
		entry.Time = ts
	}
	entry.Message, entry.Attrs = splitMsgAttrs(line)
	b, err := json.Marshal(entry)
	if err != nil {
		fmt.Fprintln(w, line)
		return
	}
	fmt.Fprintln(w, string(b))
}

// splitMsgAttrs splits a slog text line into the message and the attribute
// tail. The message is the (possibly quoted) value of msg=; everything after it
// is treated as attributes.
func splitMsgAttrs(line string) (msg, attrs string) {
	const marker = " msg="
	i := strings.Index(line, marker)
	if i < 0 {
		return "", ""
	}
	rest := line[i+len(marker):]
	if strings.HasPrefix(rest, `"`) {
		// Quoted message: find the closing quote, honouring backslash escapes.
		escaped := false
		for j := 1; j < len(rest); j++ {
			switch {
			case escaped:
				escaped = false
			case rest[j] == '\\':
				escaped = true
			case rest[j] == '"':
				raw := rest[:j+1]
				if unq, err := strconv.Unquote(raw); err == nil {
					msg = unq
				} else {
					msg = strings.Trim(raw, `"`)
				}
				return msg, strings.TrimSpace(rest[j+1:])
			}
		}
		return strings.Trim(rest, `"`), ""
	}
	// Unquoted: the message runs to the first space.
	if sp := strings.IndexByte(rest, ' '); sp >= 0 {
		return rest[:sp], strings.TrimSpace(rest[sp+1:])
	}
	return rest, ""
}

// exportLog copies the log file into a debug report bundle.
func exportLog(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return fmt.Errorf("读取日志失败: %w", err)
	}
	defer in.Close()

	if dir := filepath.Dir(to); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	defer out.Close()

	fmt.Fprintf(out, "# CealProxy 日志导出\n# 源文件: %s\n# 时间: %s\n\n",
		from, time.Now().Format(time.RFC3339))
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	fmt.Println("已导出日志:", to)
	return nil
}
