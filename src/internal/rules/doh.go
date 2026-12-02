package rules

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultDoHURL is the public resolver used as the DoH fallback.
// The primary endpoint is Cloudflare 1.0.0.1 (https://1.1.1.1 mirrors it);
// AlternativeDoHURLs are tried in order when the primary is unreachable
// (useful on networks that block foreign resolvers — e.g. AliDNS 223.5.5.5).
const DefaultDoHURL = "https://1.0.0.1/dns-query"

var AlternativeDoHURLs = []string{
	"https://223.5.5.5/dns-query",
	"https://1.1.1.1/dns-query",
}

// dohClient issues DNS wire-format queries over HTTPS (RFC 8484) against a
// list of resolver endpoints; the first one that answers wins.
type dohClient struct {
	urls []string
	http *http.Client
}

// dohHTTP is the shared client used for all DoH queries. A plain transport
// without proxies keeps the bootstrap lookup independent of the running proxy.
var dohHTTP = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	},
}

var dohID atomic.Uint32

func newDoHClient(endpoint string) *dohClient {
	urls := []string{}
	if ep := strings.TrimSpace(endpoint); ep != "" {
		urls = append(urls, ep)
	}
	for _, alt := range AlternativeDoHURLs {
		if alt != endpoint {
			urls = append(urls, alt)
		}
	}
	return &dohClient{urls: urls, http: dohHTTP}
}

// lookupIPs resolves host to IP addresses, preferring IPv6 (AAAA) records and
// falling back to IPv4 (A) when the host publishes no AAAA records. host must
// be a bare domain (already normalized).
func (d *dohClient) lookupIPs(ctx context.Context, host string) ([]net.IP, error) {
	if d == nil || host == "" {
		return nil, fmt.Errorf("DoH: 无效请求 %q", host)
	}
	ips, err := d.query(ctx, host, dnsTypeAAAA)
	if err != nil {
		return nil, err
	}
	if len(ips) > 0 {
		return ips, nil
	}
	// IPv4-only hosts still resolve through DoH.
	ips, err = d.query(ctx, host, dnsTypeA)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("DoH: %s 没有 A/AAAA 记录", host)
	}
	return ips, nil
}

// query runs one wire-format question against each endpoint in order and
// decodes the first successful answer.
func (d *dohClient) query(ctx context.Context, name string, qtype uint16) ([]net.IP, error) {
	wire, err := buildQuery(name, qtype)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, u := range d.urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(wire))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := d.http.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("DoH 请求失败 (%s): %w", u, err)
			continue
		}
		body, readErr := func() ([]byte, error) {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("DoH 服务器返回 HTTP %d (%s)", resp.StatusCode, u)
			}
			return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		}()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		ips, err := parseAnswer(body, qtype)
		if err != nil {
			lastErr = err
			continue
		}
		return ips, nil
	}
	if lastErr == nil {
		lastErr = errors.New("DoH: 没有可用的服务器")
	}
	return nil, lastErr
}

// buildQuery assembles a minimal DNS message: header + one question, RD set.
func buildQuery(name string, qtype uint16) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, fmt.Errorf("DoH: 空域名")
	}
	if len(name) > 253 {
		return nil, fmt.Errorf("DoH: 域名过长 %s", name)
	}
	labels := bytes.NewBuffer(nil)
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("DoH: 无效域名 %s", name)
		}
		labels.WriteByte(byte(len(label)))
		labels.WriteString(label)
	}
	labels.WriteByte(0)

	msg := make([]byte, 0, 12+len(labels.Bytes())+4)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(dohID.Add(1)&0xffff)) // id
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)              // flags: recursion desired
	binary.BigEndian.PutUint16(hdr[4:6], 1)                   // qdcount
	msg = append(msg, hdr[:]...)
	msg = append(msg, labels.Bytes()...)
	var q [4]byte
	binary.BigEndian.PutUint16(q[0:2], qtype)
	binary.BigEndian.PutUint16(q[2:4], dnsClassIN)
	msg = append(msg, q[:]...)
	return msg, nil
}

// parseAnswer extracts A/AAAA RDATA from a DNS response. The question and all
// other record types are skipped by name compression-aware length walking.
func parseAnswer(msg []byte, want uint16) ([]net.IP, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("DoH 响应过短 (%d 字节)", len(msg))
	}
	qdcount := binary.BigEndian.Uint16(msg[4:6])
	ancount := binary.BigEndian.Uint16(msg[6:8])
	rcode := msg[3] & 0x0f
	if rcode != 0 && rcode != 3 {
		return nil, fmt.Errorf("DoH 解析失败: rcode=%d", rcode)
	}

	off := 12
	skip := func(n int) error {
		if off+n > len(msg) {
			return fmt.Errorf("DoH 响应被截断")
		}
		off += n
		return nil
	}
	// skipName walks (possibly compressed) labels forward.
	skipName := func() error {
		for hops := 0; ; hops++ {
			if hops > 64 || off >= len(msg) {
				return fmt.Errorf("DoH 响应中的域名指针异常")
			}
			l := int(msg[off])
			if l == 0 {
				off++
				return nil
			}
			if l&0xc0 == 0xc0 {
				return skip(2)
			}
			if err := skip(1 + l); err != nil {
				return err
			}
		}
	}
	for i := uint16(0); i < qdcount; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		if err := skip(4); err != nil {
			return nil, err
		}
	}
	ips := make([]net.IP, 0, ancount)
	for i := uint16(0); i < ancount; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, fmt.Errorf("DoH 响应被截断")
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if rdlen < 0 || off+rdlen > len(msg) {
			return nil, fmt.Errorf("DoH 响应被截断")
		}
		switch {
		case typ == want && want == dnsTypeA && rdlen == 4:
			ip := make(net.IP, 4)
			copy(ip, msg[off:off+4])
			ips = append(ips, ip)
		case typ == want && want == dnsTypeAAAA && rdlen == 16:
			ip := make(net.IP, 16)
			copy(ip, msg[off:off+16])
			ips = append(ips, ip)
		}
		off += rdlen
	}
	return ips, nil
}

// DNS record types and the IN class.
const (
	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28
	dnsClassIN  uint16 = 1
)
