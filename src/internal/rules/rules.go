// Package rules implements the Cealing-Host rule format: parsing, matching and
// periodic download. The format is documented at
// https://github.com/SpaceTimee/Cealing-Host/wiki/Cealing-Host-Documentation
package rules

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"
)

// Rule is one Cealing-Host entry: [patterns, sni, target].
type Rule struct {
	Patterns []Pattern
	// SNI is the spoofed server name. nil means "remove the SNI extension",
	// "" means "apply the empty_sni policy".
	SNI    *string
	Target string // IP literal, hostname, or "" (resolved through system DNS)
	Raw    string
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

// Matching modes.
const (
	ModeBrowser = "browser" // honour '#' rules, skip '$' rules
	ModeGlobal  = "global"  // honour '$' rules, skip '#' rules
	ModeAll     = "all"     // ignore both flags
)

// RuleSet is the compiled rule list; index order matters because the first
// matching rule wins (same as Cealing-Host).
type RuleSet struct {
	Rules []*Rule
	Path  string
	// Updated is the time the payload was parsed.
	Updated time.Time
}

// SNIDescription renders the rule's SNI field for humans.
func (r *Rule) SNIDescription() string {
	switch {
	case r == nil:
		return "<原样>"
	case r.SNI == nil:
		return "<移除>"
	case *r.SNI == "":
		return "<空>"
	default:
		return *r.SNI
	}
}

// TargetDescription renders the rule's target field for humans.
func (r *Rule) TargetDescription() string {
	if r == nil || r.Target == "" {
		return "<DNS>"
	}
	return r.Target
}

// Match returns the first rule matching host (port already stripped).
func (rs *RuleSet) Match(host, mode string) *Rule {
	host = NormalizeHost(host)
	if host == "" || rs == nil {
		return nil
	}
	for _, r := range rs.Rules {
		for _, p := range r.Patterns {
			if mode == ModeBrowser && p.GlobalOnly {
				continue
			}
			if mode == ModeGlobal && p.BrowserOnly {
				continue
			}
			if p.Matches(host) {
				return r
			}
		}
	}
	return nil
}

// Matches reports whether the pattern accepts host.
func (p Pattern) Matches(host string) bool {
	if !WildcardMatch(p.Include, host) {
		return false
	}
	for _, ex := range p.Excludes {
		if WildcardMatch(ex, host) {
			return false
		}
	}
	return true
}

// WildcardMatch is a '*' glob match on lowercase ASCII, matching any number of
// any characters (including dots), as specified by Cealing-Host.
func WildcardMatch(pattern, s string) bool {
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
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// Parse accepts the Cealing-Host JSON layout: an array of
// [ [patterns...], sni, target ] triples. Comments, trailing commas and a
// base64-wrapped payload are tolerated.
func Parse(data []byte, source string) (*RuleSet, error) {
	data = bytes.TrimSpace(data)
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if len(data) == 0 {
		return nil, errors.New("空文件")
	}
	if data[0] != '[' && data[0] != '{' {
		if dec, err := decodeBase64JSON(data); err == nil {
			data = dec
		}
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(stripJSONComments(data), &raw); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	set := &RuleSet{Path: source, Updated: time.Now()}
	for _, item := range raw {
		if r := parseRule(item); r != nil {
			set.Rules = append(set.Rules, r)
		}
	}
	if len(set.Rules) == 0 {
		return nil, errors.New("没有解析出任何规则")
	}
	return set, nil
}

func parseRule(item json.RawMessage) *Rule {
	var tuple []json.RawMessage
	if err := json.Unmarshal(item, &tuple); err != nil || len(tuple) < 2 {
		return nil
	}
	var pats []string
	if err := json.Unmarshal(tuple[0], &pats); err != nil || len(pats) == 0 {
		return nil
	}
	var sni *string
	if string(bytes.TrimSpace(tuple[1])) != "null" {
		var s string
		if err := json.Unmarshal(tuple[1], &s); err != nil {
			return nil
		}
		sni = &s
	}
	target := ""
	if len(tuple) > 2 && string(bytes.TrimSpace(tuple[2])) != "null" {
		if err := json.Unmarshal(tuple[2], &target); err != nil {
			return nil
		}
	}
	rule := &Rule{SNI: sni, Target: strings.TrimSpace(target)}
	for _, p := range pats {
		if rp, ok := CompilePattern(p); ok {
			rule.Patterns = append(rule.Patterns, rp)
		}
	}
	if len(rule.Patterns) == 0 {
		return nil
	}
	rule.Raw = truncate(string(item), 200)
	return rule
}

// CompilePattern turns one matcher string into a Pattern. It returns false for
// '^'-prefixed (commented out) entries and empty matchers.
func CompilePattern(p string) (Pattern, bool) {
	out := Pattern{Source: strings.TrimSpace(p)}
	p = strings.TrimSpace(p)
	if p == "" {
		return out, false
	}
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
		if ex = strings.ToLower(strings.TrimSpace(ex)); ex != "" {
			out.Excludes = append(out.Excludes, ex)
		}
	}
	if out.Include == "" {
		return out, false
	}
	return out, true
}

// NormalizeHost lowercases a host and strips port, brackets and trailing dot.
func NormalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end > 0 {
			return h[1:end] // bracketed IPv6, optionally followed by :port
		}
	}
	// Bare IPv6 literal (two or more colons, no brackets) has no port part.
	if strings.Count(h, ":") > 1 && net.ParseIP(h) != nil {
		return strings.TrimSuffix(h, ".")
	}
	if i := strings.LastIndex(h, ":"); i > 0 {
		if suffix := h[i+1:]; suffix != "" && isDigits(suffix) {
			return strings.TrimSuffix(h[:i], ".")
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

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := s[:n]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "…"
}

func stripJSONComments(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inStr, esc := false, false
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
	// Drop a trailing comma before ] or } (lenient parsing).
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
	dec, err := base64.StdEncoding.DecodeString(string(compact))
	if err != nil {
		return nil, err
	}
	dec = bytes.TrimSpace(dec)
	if len(dec) == 0 || dec[0] != '[' {
		return nil, errors.New("不是 JSON")
	}
	return dec, nil
}
