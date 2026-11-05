package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed Cealing-Host.json
var embeddedRules []byte

// Rule is one Cealing-Host entry: [patterns, sni, target].
type Rule struct {
	Patterns []Pattern
	SNI      *string // nil => strip the whole SNI extension upstream
	Target   string  // IP literal, hostname, or "" (resolved through DNS)
	Raw      string
}

// Pattern is one domain matcher, e.g. "*wikipedia.org" or
// "*.yahoo.com^*.media.yahoo.com".
type Pattern struct {
	Include     string
	Excludes    []string
	GlobalOnly  bool // '$' prefix: ignored for browser-style spoofing
	BrowserOnly bool // '#' prefix: ignored for global redirection
	Source      string
}

type compiledRule struct {
	rule     *Rule
	patterns []Pattern
}

// RuleSet is the compiled rule list; index order matters because the first
// matching rule wins (same as Cealing-Host).
type RuleSet struct {
	Rules []*Rule
	Path  string
	// Updated is the last time the file content changed.
	Updated time.Time
}

type ruleStore struct {
	cur     atomic.Pointer[RuleSet]
	mu      sync.Mutex
	cfg     *Config
	path    string
	httpCli *http.Client
	log     *slog.Logger
	etag    string
}

func newRuleStore(cfg *Config, path string, log *slog.Logger) *ruleStore {
	s := &ruleStore{cfg: cfg, path: path, log: log}
	s.httpCli = &http.Client{Timeout: 30 * time.Second}
	return s
}

// Current returns the active rule set (never nil once bootstrap succeeded).
func (s *ruleStore) Current() *RuleSet { return s.cur.Load() }

// bootstrap loads rules from, in order: the cached local file, the file shipped
// next to the executable, then the rules embedded in the binary.
func (s *ruleStore) bootstrap() error {
	candidates := []struct {
		name string
		data []byte
	}{}
	if s.path != "" {
		if b, err := os.ReadFile(s.path); err == nil {
			candidates = append(candidates, struct {
				name string
				data []byte
			}{s.path, b})
		}
	}
	if exe, err := os.Executable(); err == nil {
		for _, name := range []string{"Cealing-Host.json", "cealing-host.json"} {
			p := filepath.Join(filepath.Dir(exe), name)
			if b, err := os.ReadFile(p); err == nil {
				candidates = append(candidates, struct {
					name string
					data []byte
				}{p, b})
			}
		}
	}
	candidates = append(candidates, struct {
		name string
		data []byte
	}{"<embedded>", embeddedRules})

	var firstErr error
	for _, c := range candidates {
		set, err := parseRules(c.data, c.name)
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

// update downloads the rule file. Mirrors are tried in order; the first
// parseable payload wins. A failed update never breaks the running proxy.
func (s *ruleStore) update(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	urls := mirrorURLs(s.cfg.RulesURL)
	var lastErr error
	for _, u := range urls {
		data, err := s.download(ctx, u)
		if err != nil {
			lastErr = err
			s.log.Debug("规则源不可用", "url", u, "err", err)
			continue
		}
		set, err := parseRules(data, u)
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
	return fmt.Errorf("规则更新失败: %v", lastErr)
}

func (s *ruleStore) download(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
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

// mirrorURLs expands cdn.jsdelivr.net URLs into equivalent mirrors so a single
// blocked CDN does not stop rule updates.
func mirrorURLs(u string) []string {
	out := []string{u}
	if !strings.Contains(u, "cdn.jsdelivr.net") {
		return out
	}
	rest := strings.TrimPrefix(u, "https://cdn.jsdelivr.net")
	alt := []string{
		"https://fastly.jsdelivr.net" + rest,
		"https://gcore.jsdelivr.net" + rest,
		"https://cdn.jsdelivr.net" + rest,
	}
	seen := map[string]bool{u: true}
	for _, a := range alt {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// parseRules accepts the Cealing-Host JSON layout: an array of
// [ [patterns...], sni, target ] triples. Comments, trailing commas and a
// base64-wrapped payload are tolerated.
func parseRules(data []byte, source string) (*RuleSet, error) {
	data = bytes.TrimSpace(data)
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if len(data) == 0 {
		return nil, errors.New("空文件")
	}
	if data[0] != '[' && data[0] != '{' {
		// Maybe base64 encoded, per the format docs.
		if dec, err := decodeBase64JSON(data); err == nil {
			data = dec
		}
	}
	clean := stripJSONComments(data)
	var raw []json.RawMessage
	if err := json.Unmarshal(clean, &raw); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	set := &RuleSet{Path: source, Updated: time.Now()}
	for _, item := range raw {
		var tuple []json.RawMessage
		if err := json.Unmarshal(item, &tuple); err != nil || len(tuple) < 2 {
			continue
		}
		var pats []string
		if err := json.Unmarshal(tuple[0], &pats); err != nil || len(pats) == 0 {
			continue
		}
		var sni *string
		if len(tuple) > 1 && string(bytes.TrimSpace(tuple[1])) != "null" {
			var s string
			if err := json.Unmarshal(tuple[1], &s); err != nil {
				continue
			}
			sni = &s
		}
		target := ""
		if len(tuple) > 2 && string(bytes.TrimSpace(tuple[2])) != "null" {
			if err := json.Unmarshal(tuple[2], &target); err != nil {
				continue
			}
		}
		rule := &Rule{SNI: sni, Target: strings.TrimSpace(target)}
		for _, p := range pats {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			rp, ok := compilePattern(p)
			if !ok {
				continue
			}
			rule.Patterns = append(rule.Patterns, rp)
		}
		if len(rule.Patterns) == 0 {
			continue
		}
		rule.Raw = truncate(string(item), 200)
		set.Rules = append(set.Rules, rule)
	}
	if len(set.Rules) == 0 {
		return nil, errors.New("没有解析出任何规则")
	}
	return set, nil
}

func compilePattern(p string) (Pattern, bool) {
	out := Pattern{Source: p}
	switch p[0] {
	case '^':
		return out, false // commented-out matcher
	case '#':
		out.BrowserOnly = true
		p = p[1:]
	case '$':
		out.GlobalOnly = true
		p = p[1:]
	}
	if p == "" {
		return out, false
	}
	parts := strings.Split(p, "^")
	out.Include = strings.ToLower(strings.TrimSpace(parts[0]))
	for _, ex := range parts[1:] {
		ex = strings.ToLower(strings.TrimSpace(ex))
		if ex != "" {
			out.Excludes = append(out.Excludes, ex)
		}
	}
	if out.Include == "" {
		return out, false
	}
	return out, true
}

// Match returns the first rule matching host (host:port already stripped).
// mode is "browser", "global" or "all".
func (rs *RuleSet) Match(host, mode string) *Rule {
	host = normalizeHost(host)
	if host == "" || rs == nil {
		return nil
	}
	for _, r := range rs.Rules {
		for _, p := range r.Patterns {
			if mode == "browser" && p.GlobalOnly {
				continue
			}
			if mode == "global" && p.BrowserOnly {
				continue
			}
			if p.matches(host) {
				return r
			}
		}
	}
	return nil
}

func (p Pattern) matches(host string) bool {
	if !wildcardMatch(p.Include, host) {
		return false
	}
	for _, ex := range p.Excludes {
		if wildcardMatch(ex, host) {
			return false
		}
	}
	return true
}

// wildcardMatch is a '*' glob match on lowercase ASCII, matching any number of
// any characters (including dots), as specified by Cealing-Host.
func wildcardMatch(pattern, s string) bool {
	if pattern == s {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return false
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(s, parts[i])
		if idx < 0 {
			return false
		}
		s = s[idx+len(parts[i]):]
	}
	last := parts[len(parts)-1]
	return strings.HasSuffix(s, last)
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end > 0 {
			return h[1:end]
		}
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.Count(h, ":") == 1 {
		if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[:i], ":") {
			if _, err := net.LookupPort("tcp", h[i+1:]); err == nil || isDigits(h[i+1:]) {
				h = h[:i]
			}
		}
	}
	return strings.TrimSuffix(h, ".")
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func stripJSONComments(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inStr := false
	esc := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out = append(out, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
			out = append(out, c)
		case '/':
			if i+1 < len(b) && b[i+1] == '/' {
				for i < len(b) && b[i] != '\n' {
					i++
				}
				out = append(out, '\n')
			} else if i+1 < len(b) && b[i+1] == '*' {
				i += 2
				for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
					i++
				}
				i++
			} else {
				out = append(out, c)
			}
		default:
			out = append(out, c)
		}
	}
	// Drop a trailing comma before ] or } (lenient parser).
	res := make([]byte, 0, len(out))
	inStr, esc = false, false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inStr {
			res = append(res, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			res = append(res, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n') {
				j++
			}
			if j < len(out) && (out[j] == ']' || out[j] == '}') {
				continue
			}
		}
		res = append(res, c)
	}
	return res
}

func decodeBase64JSON(b []byte) ([]byte, error) {
	compact := make([]byte, 0, len(b))
	for _, c := range b {
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		compact = append(compact, c)
	}
	dec, err := base64Std.DecodeString(string(compact))
	if err != nil {
		return nil, err
	}
	dec = bytes.TrimSpace(dec)
	if len(dec) == 0 || dec[0] != '[' {
		return nil, errors.New("不是 JSON")
	}
	return dec, nil
}

// resolver caches DNS lookups of rule targets (rules may point at a hostname
// instead of an IP).
type resolver struct {
	mu    sync.Mutex
	cache map[string]dnsEntry
	r     *net.Resolver
	ttl   time.Duration
	log   *slog.Logger
	// overrides lets callers (tests, offline setups) pin a hostname to IPs.
	overrides map[string][]net.IP
}

type dnsEntry struct {
	ips     []net.IP
	expires time.Time
}

func newResolver(log *slog.Logger, ttl time.Duration) *resolver {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &resolver{cache: map[string]dnsEntry{}, ttl: ttl, log: log, overrides: map[string][]net.IP{}}
}

func (r *resolver) lookup(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if ip := parseIPLiteral(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if ips, ok := r.overrides[host]; ok && len(ips) > 0 {
		return ips, nil
	}
	r.mu.Lock()
	e, ok := r.cache[host]
	r.mu.Unlock()
	if ok && time.Now().Before(e.expires) && len(e.ips) > 0 {
		return e.ips, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	addrs, err := r.r.LookupIPAddr(cctx, host)
	if err != nil {
		if ok && len(e.ips) > 0 { // stale cache beats a hard failure
			return e.ips, nil
		}
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("域名 %s 没有 A/AAAA 记录", host)
	}
	sort.SliceStable(ips, func(i, j int) bool { return ips[i].To4() != nil && ips[j].To4() == nil })
	r.mu.Lock()
	r.cache[host] = dnsEntry{ips: ips, expires: time.Now().Add(r.ttl)}
	r.mu.Unlock()
	return ips, nil
}

func parseIPLiteral(s string) net.IP {
	if s == "" {
		return nil
	}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		s = strings.Trim(s, "[]")
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip
	}
	return nil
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
	for i := 0; i < 5; i++ {
		if err := os.Rename(name, path); err == nil {
			return nil
		} else if !isWindowsSharingViolation(err) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return os.Rename(name, path)
}
