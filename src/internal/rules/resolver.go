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
	"time"
)

// Resolver caches DNS lookups for rule targets and for fallback dials.
type Resolver struct {
	mu        sync.Mutex
	cache     map[string]dnsEntry
	r         *net.Resolver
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
