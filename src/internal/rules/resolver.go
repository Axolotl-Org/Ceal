package rules

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Resolver caches DNS lookups for rule targets and for fallback dials.
type Resolver struct {
	mu        sync.Mutex
	cache     map[string]dnsEntry
	r         *net.Resolver
	doh       atomic.Pointer[dohClient]
	ttl       time.Duration
	log       *slog.Logger
	overrides map[string][]net.IP // test/offline pins
}

type dnsEntry struct {
	ips     []net.IP
	expires time.Time
}

// NewResolver builds a resolver with a lookup cache.
func NewResolver(log *slog.Logger, ttl time.Duration) *Resolver {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &Resolver{
		cache:     map[string]dnsEntry{},
		ttl:       ttl,
		log:       log,
		r:         net.DefaultResolver,
		overrides: map[string][]net.IP{},
	}
}

// Override pins host to ips (used by tests and offline setups).
func (r *Resolver) Override(host string, ips ...net.IP) {
	host = strings.ToLower(strings.TrimSpace(host))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.overrides[host] = ips
}

// SetDoH enables the DoH fallback with the given endpoint ("" selects the
// default resolver at https://1.0.0.1/dns-query, plus built-in alternatives
// such as AliDNS 223.5.5.5). Passing an endpoint whose scheme is not https
// disables the fallback.
func (r *Resolver) SetDoH(endpoint string) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		ep = DefaultDoHURL
	}
	if !strings.HasPrefix(strings.ToLower(ep), "https://") {
		if r.log != nil {
			r.log.Warn("DoH 地址必须以 https:// 开头，已忽略", "url", ep)
		}
		r.doh.Store(nil)
		return
	}
	r.doh.Store(newDoHClient(ep))
}

// LookupDoH resolves host through the configured DoH endpoint only (no system
// DNS), with a short-lived cache. It is the bootstrap path used when a rule
// pins no IP and the system resolver itself cannot be trusted. IPv6 (AAAA)
// answers are tried first, IPv4 (A) records follow as fallback candidates.
func (r *Resolver) LookupDoH(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if ip := ParseIPLiteral(host); ip != nil {
		return []net.IP{ip}, nil
	}
	client := r.doh.Load()
	if client == nil {
		client = newDoHClient(DefaultDoHURL)
	}
	r.mu.Lock()
	e, cached := r.cache["doh|"+host]
	r.mu.Unlock()
	if cached && time.Now().Before(e.expires) && len(e.ips) > 0 {
		return e.ips, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	ips, err := client.lookupIPs(cctx, host)
	if err != nil {
		if cached && len(e.ips) > 0 {
			return e.ips, nil // stale cache beats a hard failure
		}
		return nil, err
	}
	preferIPv6(ips) // dial candidates: AAAA before A
	if r.log != nil {
		r.log.Info("DoH 解析成功", "host", host, "ips", ipList(ips))
	}
	r.mu.Lock()
	r.cache["doh|"+host] = dnsEntry{ips: ips, expires: time.Now().Add(min(r.ttl, time.Minute))}
	r.mu.Unlock()
	return ips, nil
}

// DoHEnabled reports whether a DoH fallback endpoint is configured.
func (r *Resolver) DoHEnabled() bool { return r.doh.Load() != nil }

// Lookup resolves host to IPs, preferring IPv4 when both families exist.
func (r *Resolver) Lookup(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if ip := ParseIPLiteral(host); ip != nil {
		return []net.IP{ip}, nil
	}
	r.mu.Lock()
	e, cached := r.cache[host]
	override, hasOverride := r.overrides[host]
	r.mu.Unlock()
	if hasOverride && len(override) > 0 {
		return override, nil
	}
	if cached && time.Now().Before(e.expires) && len(e.ips) > 0 {
		return e.ips, nil
	}

	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	addrs, err := r.r.LookupIPAddr(cctx, host)
	if err != nil {
		if client := r.doh.Load(); client != nil {
			// Degradation path: system DNS broken (polluted/blocked) — retry
			// through the fixed DoH endpoint (1.0.0.1) before giving up.
			if dohIPs, dohErr := r.LookupDoH(ctx, host); dohErr == nil && len(dohIPs) > 0 {
				if r.log != nil {
					r.log.Warn("系统 DNS 解析失败，已通过 DoH 解析", "host", host, "err", err)
				}
				return dohIPs, nil
			}
		}
		if cached && len(e.ips) > 0 {
			return e.ips, nil // stale cache beats a hard failure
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

// ParseIPLiteral parses an IPv4/IPv6 literal, tolerating [] brackets.
func ParseIPLiteral(s string) net.IP {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "[") {
		s = strings.Trim(s, "[]")
	}
	return net.ParseIP(s)
}

// JoinHostPort formats addr for a dial, bracketing IPv6 correctly.
func JoinHostPort(ipOrHost, port string) string {
	return net.JoinHostPort(strings.Trim(ipOrHost, "[]"), port)
}

// IsDNSError reports whether err came from name resolution.
func IsDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

// ipList renders IPs as a compact comma-joined string for logs.
func ipList(ips []net.IP) string {
	if len(ips) == 0 {
		return "-"
	}
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return strings.Join(parts, ",")
}

// preferIPv6 reorders ips so IPv6 (AAAA) addresses come first, keeping the
// original relative order inside each family. Used for the DoH degradation
// path where IPv6 upstreams are tried before IPv4 ones.
func preferIPv6(ips []net.IP) []net.IP {
	sort.SliceStable(ips, func(i, j int) bool { return ips[i].To4() == nil && ips[j].To4() != nil })
	return ips
}
