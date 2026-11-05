package rules

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cealproxy/src/internal/logging"
)

// Embedded is the rule snapshot compiled into the binary. It keeps the proxy
// usable offline and on a fresh machine with no cached file.
//
//go:embed Cealing-Host.json
var Embedded []byte

// Store owns the active rule set and refreshes it from the network.
type Store struct {
	cur     atomic.Pointer[RuleSet]
	mu      sync.Mutex
	url     string
	path    string
	httpCli *http.Client
	log     *slog.Logger
	etag    string
}

// NewStore builds a store. path is the cache/working copy or "" for memory only.
func NewStore(rawURL, path string, log *slog.Logger) *Store {
	if log == nil {
		log = logging.Discard().Logger
	}
	return &Store{
		url:     rawURL,
		path:    path,
		log:     log,
		httpCli: &http.Client{Timeout: 30 * time.Second},
	}
}

// Current returns the active rule set (nil only before Bootstrap succeeded).
func (s *Store) Current() *RuleSet { return s.cur.Load() }

// Path returns the cache path (may be empty).
func (s *Store) Path() string { return s.path }

// Bootstrap loads rules from, in order: the cached file, the file shipped next
// to the executable, then the embedded snapshot.
func (s *Store) Bootstrap(extraFiles ...string) error {
	type candidate struct {
		name string
		data []byte
	}
	var cands []candidate
	if s.path != "" {
		if b, err := os.ReadFile(s.path); err == nil {
			cands = append(cands, candidate{s.path, b})
		}
	}
	for _, f := range extraFiles {
		if b, err := os.ReadFile(f); err == nil {
			cands = append(cands, candidate{f, b})
		}
	}
	cands = append(cands, candidate{"<embedded>", Embedded})

	var firstErr error
	for _, c := range cands {
		set, err := Parse(c.data, c.name)
		if err != nil {
			s.log.Warn("规则文件不可用，跳过", "source", c.name, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		s.cur.Store(set)
		s.log.Info("已加载规则", "source", c.name, "rules", len(set.Rules))
		return nil
	}
	return fmt.Errorf("没有可用规则: %v", firstErr)
}

// Update downloads the rule file. Mirrors are tried in order; the first
// parseable payload wins. A failed update never breaks the running proxy.
func (s *Store) Update(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var lastErr error
	for _, u := range MirrorURLs(s.url) {
		data, err := s.download(ctx, u)
		if err != nil {
			lastErr = err
			s.log.Debug("规则源不可用", "url", u, "err", err)
			continue
		}
		set, err := Parse(data, u)
		if err != nil {
			lastErr = err
			s.log.Warn("规则源内容无效", "url", u, "err", err)
			continue
		}
		s.cur.Store(set)
		if s.path != "" {
			if err := writeFileAtomic(s.path, data); err != nil {
				s.log.Warn("规则缓存写入失败", "path", s.path, "err", err)
			}
		}
		s.log.Info("规则已更新", "source", u, "rules", len(set.Rules), "bytes", len(data))
		return nil
	}
	return fmt.Errorf("规则更新失败: %w", lastErr)
}

// StartAutoUpdate refreshes rules every interval until ctx is cancelled.
func (s *Store) StartAutoUpdate(ctx context.Context, interval time.Duration) {
	if interval < 5*time.Minute {
		interval = 5 * time.Minute
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				uctx, cancel := context.WithTimeout(ctx, 60*time.Second)
				if err := s.Update(uctx); err != nil {
					s.log.Warn("定时规则更新失败", "err", err)
				}
				cancel()
			}
		}
	}()
}

func (s *Store) download(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", logging.UserAgent)
	req.Header.Set("Accept", "application/json,*/*")
	if s.etag != "" {
		req.Header.Set("If-None-Match", s.etag)
	}
	resp, err := s.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, errors.New("规则未变化 (304)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if etag := resp.Header.Get("ETag"); etag != "" {
		s.etag = etag
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// MirrorURLs expands cdn.jsdelivr.net URLs into equivalent mirrors so a single
// blocked CDN does not stop rule updates.
func MirrorURLs(u string) []string {
	out := []string{u}
	if !strings.Contains(u, "cdn.jsdelivr.net") {
		return out
	}
	rest := strings.TrimPrefix(u, "https://cdn.jsdelivr.net")
	seen := map[string]bool{u: true}
	for _, host := range []string{"https://fastly.jsdelivr.net", "https://gcore.jsdelivr.net"} {
		alt := host + rest
		if !seen[alt] {
			seen[alt] = true
			out = append(out, alt)
		}
	}
	return out
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	var lastErr error
	for i := 0; i < 5; i++ {
		if err := os.Rename(name, path); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return lastErr
}
