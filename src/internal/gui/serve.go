package gui

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Served exposes the controller over HTTP so the same page also works in a
// normal browser. This is the portable fallback: no WebView2 runtime needed and
// it works on every OS. The WebView2 host uses direct bindings instead, but the
// page code is identical (it detects which transport is available).
type Served struct {
	ctl     *Controller
	ln      net.Listener
	srv     *http.Server
	Addr    string
	done    chan struct{}
	doneOne sync.Once
}

// ServeHTTP starts the local UI server on 127.0.0.1 with a random port.
func ServeHTTP(ctl *Controller) (*Served, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("无法启动界面服务: %w", err)
	}
	s := &Served{ctl: ctl, ln: ln, Addr: ln.Addr().String(), done: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/", s.handleAPI)
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// URL is the address to open in a browser.
func (s *Served) URL() string { return "http://" + s.Addr + "/" }

// Done is closed when the page asks the app to quit.
func (s *Served) Done() <-chan struct{} { return s.done }

func (s *Served) signalDone() { s.doneOne.Do(func() { close(s.done) }) }

// Close stops the UI server.
func (s *Served) Close() error {
	s.signalDone()
	if s.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

func (s *Served) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(indexHTML))
}

// handleAPI maps /api/<command> onto the same controller methods the WebView2
// bindings call. Query/body arguments mirror the binding signatures.
func (s *Served) handleAPI(w http.ResponseWriter, r *http.Request) {
	cmd := strings.TrimPrefix(r.URL.Path, "/api/")
	q := r.URL.Query()
	get := func(k, def string) string {
		if v := q.Get(k); v != "" {
			return v
		}
		return def
	}
	writeJSON := func(v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(v)
	}

	switch cmd {
	case "status":
		writeJSON(s.ctl.Status())
	case "start":
		st, err := s.ctl.Start()
		writeJSON(result{OK: err == nil, Status: st, Error: errText(err)})
	case "stop":
		st, err := s.ctl.Stop()
		writeJSON(result{OK: err == nil, Status: st, Error: errText(err)})
	case "install_ca":
		st, err := s.ctl.InstallCA()
		writeJSON(result{OK: err == nil, Status: st, Error: errText(err)})
	case "export_ca":
		paths, err := s.ctl.ExportCA()
		writeJSON(result{OK: err == nil, Status: map[string]string{"paths": paths}, Error: errText(err)})
	case "set_sysproxy":
		st, err := s.ctl.SetSystemProxy(get("on", "false") == "true")
		writeJSON(result{OK: err == nil, Status: st, Error: errText(err)})
	case "update_rules":
		st, err := s.ctl.UpdateRules()
		writeJSON(result{OK: err == nil, Status: st, Error: errText(err)})
	case "list_rules":
		writeJSON(s.ctl.ListRules(get("filter", "")))
	case "logs":
		after, _ := strconv.ParseUint(get("after", "0"), 10, 64)
		limit, _ := strconv.Atoi(get("limit", "500"))
		writeJSON(s.ctl.Logs(LogQuery{
			After:  after,
			Level:  get("level", ""),
			Search: get("search", ""),
			Limit:  limit,
		}))
	case "set_log_level":
		page, err := s.ctl.SetLogLevel(get("level", "info"))
		writeJSON(result{OK: err == nil, Status: page, Error: errText(err)})
	case "clear_logs":
		page, err := s.ctl.ClearLogs()
		writeJSON(result{OK: err == nil, Status: page, Error: errText(err)})
	case "export_logs":
		path, err := s.ctl.ExportLogs(get("path", ""))
		writeJSON(result{OK: err == nil, Status: map[string]string{"path": path}, Error: errText(err)})
	case "match":
		writeJSON(s.ctl.Match(get("host", "")))
	case "check":
		writeJSON(s.ctl.Check())
	case "probe":
		writeJSON(map[string]string{"result": s.ctl.Probe(get("host", ""))})
	case "test_doh":
		out, err := s.ctl.TestDoH(get("host", ""))
		writeJSON(result{OK: err == nil, Status: map[string]string{"result": out}, Error: errText(err)})
	case "apply":
		st, err := s.ctl.ApplyConfig(
			get("listen", s.ctl.cfg.Listen),
			get("rule_mode", s.ctl.cfg.RuleMode),
			get("empty_sni", s.ctl.cfg.EmptySNI),
			get("fallback", "true") == "true",
			get("doh_url", s.ctl.cfg.DoHURL))
		writeJSON(result{OK: err == nil, Status: st, Error: errText(err)})
	case "quit":
		writeJSON(map[string]bool{"ok": true})
		go func() {
			time.Sleep(200 * time.Millisecond)
			s.ctl.Close()
			_ = s.Close()
		}()
	default:
		http.Error(w, "unknown command", http.StatusNotFound)
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// WriteURLFile writes the UI address next to the executable (falling back to the
// temp dir) so it can be recovered when the process owns no console.
// Returns the path used, or "" when no location was writable.
func WriteURLFile(url string) string {
	body := "CealProxy GUI\n" + url + "\n"
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "gui-url.txt"))
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), "cealproxy-gui-url.txt"))
	for _, p := range candidates {
		if err := os.WriteFile(p, []byte(body), 0o644); err == nil {
			return p
		}
	}
	return ""
}
