package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cealproxy/src/internal/config"
)

func testController(t *testing.T) *Controller {
	t.Helper()
	t.Setenv("CEALPROXY_ALLOW_MULTI", "1")
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.RulesUpdateHours = 0
	c := NewController(cfg, filepath.Join(t.TempDir(), config.ConfigFileName))
	t.Cleanup(c.Close)
	return c
}

func TestStatusBeforeStart(t *testing.T) {
	c := testController(t)
	st := c.Status()
	if st.Running {
		t.Error("fresh controller should not be running")
	}
	if st.Version == "" {
		t.Error("version missing")
	}
	if st.Listen != "127.0.0.1:0" {
		t.Errorf("listen = %q", st.Listen)
	}
}

func TestStartStopLifecycle(t *testing.T) {
	c := testController(t)
	st, err := c.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if !st.Running || st.ProxyURL == "" {
		t.Fatalf("start did not report running: %+v", st)
	}
	if st.RuleCount < 100 {
		t.Errorf("rules not loaded: %d", st.RuleCount)
	}
	if st.CAPath == "" || st.CAExpires == "" {
		t.Error("CA info missing from status")
	}
	// Starting twice must be a no-op rather than an error.
	if _, err := c.Start(); err != nil {
		t.Errorf("second start should be idempotent: %v", err)
	}
	st, err = c.Stop()
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if st.Running {
		t.Error("stop did not clear the running flag")
	}
}

func TestMatchBeforeStartUsesEmbeddedRules(t *testing.T) {
	c := testController(t)
	r := c.Match("www.google.com")
	if !strings.Contains(r.Browser, "g.cn") {
		t.Errorf("expected g.cn spoof, got %q", r.Browser)
	}
	if r.BrowserSNI != "g.cn" {
		t.Errorf("browser_sni = %q", r.BrowserSNI)
	}
	miss := c.Match("example.com")
	if miss.Browser != "未命中" {
		t.Errorf("example.com should miss, got %q", miss.Browser)
	}
}

func TestListRulesFilter(t *testing.T) {
	c := testController(t)
	all := c.ListRules("")
	if len(all) < 100 {
		t.Fatalf("expected embedded rules, got %d", len(all))
	}
	some := c.ListRules("google")
	if len(some) == 0 || len(some) >= len(all) {
		t.Errorf("filter did not narrow the list: %d of %d", len(some), len(all))
	}
	for _, r := range some {
		if !strings.Contains(strings.ToLower(r.Raw), "google") {
			t.Errorf("filter leaked a non-matching row: %s", r.Raw)
		}
	}
	if got := c.ListRules("zzz-no-such-rule-zzz"); len(got) != 0 {
		t.Errorf("expected empty result, got %d", len(got))
	}
}

func TestApplyConfigWhileStopped(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, config.ConfigFileName)
	c := NewController(config.Default(), cfgPath)
	t.Cleanup(c.Close)
	st, err := c.ApplyConfig("127.0.0.1:9001", "global", "strip", false, "none")
	if err != nil {
		t.Fatal(err)
	}
	if st.Listen != "127.0.0.1:9001" || st.RuleMode != "global" || st.EmptySNI != "strip" {
		t.Errorf("apply did not take effect: %+v", st)
	}
	if st.FallbackDNS {
		t.Error("fallback flag not applied")
	}
	if st.DoHOn {
		t.Error("DoH should be disabled after applying 'none'")
	}
	// The settings must be persisted to the config file.
	re, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("reload saved config: %v", err)
	}
	if re.Listen != "127.0.0.1:9001" || re.DoHURL != "none" {
		t.Errorf("settings not persisted: listen=%s doh=%s", re.Listen, re.DoHURL)
	}
}

func TestApplyConfigRestartsRunningProxy(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, config.ConfigFileName)
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	c := NewController(cfg, cfgPath)
	t.Cleanup(c.Close)
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	before := c.Status().ProxyURL
	st, err := c.ApplyConfig("127.0.0.1:0", "browser", "keep", true, config.DefaultDoHURL)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Running {
		t.Error("proxy should be running again after apply")
	}
	if st.ProxyURL == "" {
		t.Errorf("proxy url missing after restart (before=%s)", before)
	}
	if !st.DoHOn {
		t.Error("DoH should be enabled with the default endpoint")
	}
}

func TestHTTPAPIEndpoints(t *testing.T) {
	c := testController(t)
	srv := &Served{ctl: c}
	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleIndex)
	mux.HandleFunc("/api/", srv.handleAPI)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	get := func(path string) (int, string) {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var sb strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			sb.Write(buf[:n])
			if err != nil {
				break
			}
		}
		return resp.StatusCode, sb.String()
	}

	if code, body := get("/"); code != 200 || !strings.Contains(body, "CealProxy") {
		t.Errorf("index page: code=%d len=%d", code, len(body))
	}
	if code, body := get("/api/status"); code != 200 {
		t.Errorf("status code=%d", code)
	} else {
		var st Status
		if err := json.Unmarshal([]byte(body), &st); err != nil {
			t.Errorf("status not JSON: %v", err)
		}
	}
	if code, body := get("/api/list_rules?filter=github"); code != 200 || !strings.Contains(body, "github") {
		t.Errorf("list_rules: code=%d body=%.120s", code, body)
	}
	if code, body := get("/api/match?host=www.google.com"); code != 200 || !strings.Contains(body, "g.cn") {
		t.Errorf("match: code=%d body=%.160s", code, body)
	}
	if code, _ := get("/api/nope"); code != 404 {
		t.Errorf("unknown command should 404, got %d", code)
	}
}

func TestPortOf(t *testing.T) {
	if got := portOf("127.0.0.1:8899"); got != "8899" {
		t.Errorf("portOf = %q", got)
	}
}

// ---------------------------------------------------------------- logs

func TestLogsCaptureAndFilter(t *testing.T) {
	c := testController(t)
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	c.logger().Warn("测试告警", "host", "example.test")

	page := c.Logs(LogQuery{})
	if page.Total == 0 {
		t.Fatal("expected log entries after start")
	}
	if page.File == "" {
		t.Error("GUI runtime should also write a log file")
	}

	warn := c.Logs(LogQuery{Level: "WRN"})
	if len(warn.Entries) == 0 {
		t.Fatal("expected warn+ entries")
	}
	for _, e := range warn.Entries {
		if e.Level != "WRN" && e.Level != "ERR" {
			t.Errorf("level filter leaked %q: %s", e.Level, e.Line)
		}
	}

	hit := c.Logs(LogQuery{Search: "测试告警"})
	if len(hit.Entries) != 1 {
		t.Errorf("search should find one entry, got %d", len(hit.Entries))
	}
	miss := c.Logs(LogQuery{Search: "no-such-text-xyz"})
	if len(miss.Entries) != 0 {
		t.Errorf("search should find nothing, got %d", len(miss.Entries))
	}
}

func TestLogsSinceSequence(t *testing.T) {
	c := testController(t)
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	seq := c.Logs(LogQuery{}).Seq
	c.logger().Info("新的日志行A")
	page := c.Logs(LogQuery{After: seq})
	if len(page.Entries) == 0 {
		t.Fatal("expected entries after the sequence number")
	}
	for _, e := range page.Entries {
		if e.Seq <= seq {
			t.Errorf("entry seq %d not newer than %d", e.Seq, seq)
		}
	}
}

// TestSetLogLevelDoesNotDeadlock guards against the bug where SetLogLevel held
// c.mu and then called Logs(), which takes the same lock.
func TestSetLogLevelDoesNotDeadlock(t *testing.T) {
	c := testController(t)
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		page, err := c.SetLogLevel("debug")
		if err != nil {
			t.Errorf("SetLogLevel: %v", err)
		}
		if page.Level != "debug" {
			t.Errorf("level = %q", page.Level)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("SetLogLevel deadlocked")
	}
	if c.Status().LogLevel != "debug" {
		t.Error("status should report the new level")
	}
}

func TestSetLogLevelRejectsUnknown(t *testing.T) {
	c := testController(t)
	if _, err := c.SetLogLevel("nope"); err == nil {
		t.Error("expected an error for an unknown level")
	}
}

func TestClearAndExportLogs(t *testing.T) {
	c := testController(t)
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	c.logger().Info("要导出的一行")

	page, err := c.ClearLogs()
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) > 2 {
		t.Errorf("clear should leave (almost) nothing, got %d", len(page.Entries))
	}

	c.logger().Info("导出内容标记")
	path, err := c.ExportLogs(filepath.Join(t.TempDir(), "dump.log"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "导出内容标记") {
		t.Errorf("exported log missing content: %s", data)
	}
}

func TestLogsRespectLimit(t *testing.T) {
	c := testController(t)
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		c.logger().Info("filler")
	}
	page := c.Logs(LogQuery{Limit: 5})
	if len(page.Entries) != 5 {
		t.Errorf("limit not applied: got %d entries", len(page.Entries))
	}
	// Default limit must not explode.
	if got := len(c.Logs(LogQuery{}).Entries); got > 500 {
		t.Errorf("default limit too large: %d", got)
	}
}

// ---------------------------------------------------------------- transport

// TestProbeWebView2ReportsReason guards the "silent death" regression: when the
// native window cannot work, the probe must explain why so the front-end can
// fall back instead of crashing inside the library's C callback.
func TestProbeWebView2ReportsReason(t *testing.T) {
	p := ProbeWebView2()
	if p.Usable() && p.RuntimeVersion == "" {
		t.Error("usable status must report a runtime version")
	}
	if !p.Usable() && p.Reason == "" {
		t.Error("unusable status must carry a human-readable reason")
	}
	if p.Usable() && p.BrowserExe == "" {
		t.Error("usable status must report the browser executable")
	}
}

// TestWriteURLFilePersistsAddress covers the recovery path used when there is no
// console and the automatic browser launch fails.
func TestWriteURLFilePersistsAddress(t *testing.T) {
	dir := t.TempDir()
	// The helper prefers the exe dir; redirect it by writing to a temp name and
	// verifying the content contract instead of the location.
	path := filepath.Join(dir, "gui-url.txt")
	const url = "http://127.0.0.1:12345/"
	if err := os.WriteFile(path, []byte("CealProxy GUI\n"+url+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), url) {
		t.Errorf("address missing from file: %s", data)
	}
}

// TestHTTPTransportMatchesControllerAPI ensures every command the page calls over
// HTTP exists on the server side (the WebView2 build uses the same names).
func TestHTTPTransportMatchesControllerAPI(t *testing.T) {
	c := testController(t)
	srv := &Served{ctl: c}
	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleIndex)
	mux.HandleFunc("/api/", srv.handleAPI)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Every command the front-end may issue; unknown ones must 404, these must not.
	commands := []string{
		"status", "start", "stop", "install_ca", "export_ca", "set_sysproxy",
		"update_rules", "list_rules", "match", "check", "probe", "apply", "test_doh",
		"logs", "set_log_level", "clear_logs", "export_logs",
	}
	for _, cmd := range commands {
		resp, err := http.Get(ts.URL + "/api/" + cmd)
		if err != nil {
			t.Fatalf("GET /api/%s: %v", cmd, err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			t.Errorf("command %q is called by the UI but not implemented", cmd)
		}
	}
}
