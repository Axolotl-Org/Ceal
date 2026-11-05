package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cealproxy/src/internal/config"
)

func testController(t *testing.T) *Controller {
	t.Helper()
	t.Setenv("CEALPROXY_ALLOW_MULTI", "1")
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.RulesUpdateHours = 0
	c := NewController(cfg)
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
	c := testController(t)
	st, err := c.ApplyConfig("127.0.0.1:9001", "global", "strip", false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Listen != "127.0.0.1:9001" || st.RuleMode != "global" || st.EmptySNI != "strip" {
		t.Errorf("apply did not take effect: %+v", st)
	}
	if st.FallbackDNS {
		t.Error("fallback flag not applied")
	}
}

func TestApplyConfigRestartsRunningProxy(t *testing.T) {
	c := testController(t)
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	before := c.Status().ProxyURL
	st, err := c.ApplyConfig("127.0.0.1:0", "browser", "keep", true)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Running {
		t.Error("proxy should be running again after apply")
	}
	if st.ProxyURL == "" {
		t.Errorf("proxy url missing after restart (before=%s)", before)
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

func TestRingBufferKeepsTail(t *testing.T) {
	b := newRingBuffer(3)
	for _, s := range []string{"a\n", "b\n", "c\n", "d\n"} {
		_, _ = b.Write([]byte(s))
	}
	got := b.Lines()
	if len(got) != 3 || got[0] != "b" || got[2] != "d" {
		t.Errorf("ring buffer tail wrong: %v", got)
	}
}

func TestPortOf(t *testing.T) {
	if got := portOf("127.0.0.1:8899"); got != "8899" {
		t.Errorf("portOf = %q", got)
	}
}
