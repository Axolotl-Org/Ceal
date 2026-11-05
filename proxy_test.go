package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWildcardMatch(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"wikipedia.org", "wikipedia.org", true},
		{"wikipedia.org", "www.wikipedia.org", false},
		{"*wikipedia.org", "zh.wikipedia.org", true},
		{"*wikipedia.org", "wikipedia.org", true},
		{"*wikipedia.org", "wikinews.org", false},
		{"*google*", "www.google.com", true},
		{"*google*", "googleapis.com", true},
		{"*google*", "example.com", false},
		{"*.googlevideo.com", "r1.googlevideo.com", true},
		{"disney.*.edge.bamgrid.com", "disney.images.edge.bamgrid.com", true},
		{"*", "anything.example", true},
	}
	for _, c := range cases {
		if got := wildcardMatch(c.pattern, c.host); got != c.want {
			t.Errorf("wildcardMatch(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestPatternExclude(t *testing.T) {
	p, ok := compilePattern("*.yahoo.com^*.media.yahoo.com")
	if !ok {
		t.Fatal("pattern should compile")
	}
	if !p.matches("www.yahoo.com") {
		t.Error("www.yahoo.com should match")
	}
	if p.matches("a.media.yahoo.com") {
		t.Error("excluded host must not match")
	}
	if _, ok := compilePattern("^disabled.example"); ok {
		t.Error("^ prefixed pattern must be ignored")
	}
}

func TestRuleFlagsAndOrder(t *testing.T) {
	data := []byte(`[
	  [["#browser-only.test"],"a.example","1.1.1.1"],
	  [["$global-only.test"],"b.example","2.2.2.2"],
	  [["*.test"],"c.example","3.3.3.3"]
	]`)
	set, err := parseRules(data, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if r := set.Match("browser-only.test", "browser"); r == nil || *r.SNI != "a.example" {
		t.Errorf("browser mode should honour # rules, got %+v", r)
	}
	if r := set.Match("browser-only.test", "global"); r == nil || *r.SNI != "c.example" {
		t.Errorf("global mode must skip # rules and fall through, got %+v", r)
	}
	if r := set.Match("global-only.test", "global"); r == nil || *r.SNI != "b.example" {
		t.Errorf("global mode should honour $ rules, got %+v", r)
	}
	if r := set.Match("global-only.test", "browser"); r == nil || *r.SNI != "c.example" {
		t.Errorf("browser mode must skip $ rules and fall through, got %+v", r)
	}
	if r := set.Match("sub.test", "all"); r == nil || *r.SNI != "c.example" {
		t.Errorf("all mode should match the catch-all, got %+v", r)
	}
}

func TestParseRealRules(t *testing.T) {
	set, err := parseRules(embeddedRules, "embedded")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) < 100 {
		t.Fatalf("expected many rules, got %d", len(set.Rules))
	}
	if r := set.Match("www.google.com", "browser"); r == nil || r.SNI == nil || *r.SNI != "g.cn" {
		t.Errorf("www.google.com should spoof SNI to g.cn, got %+v", r)
	}
	if r := set.Match("images.prismic.io", "browser"); r == nil || *r.SNI != "imgix.net" || r.Target != "151.101.78.208" {
		t.Errorf("images.prismic.io rule mismatch: %+v", r)
	}
	if set.Match("example.com", "browser") != nil {
		t.Error("example.com should not match any rule")
	}
}

func TestParseLenient(t *testing.T) {
	data := []byte(`// comment
	[
	  [["a.test"],"x.test","1.1.1.1"], /* block */
	  [["b.test"],null,"2.2.2.2"],
	]`)
	set, err := parseRules(data, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) != 2 {
		t.Fatalf("want 2 rules, got %d", len(set.Rules))
	}
	if set.Rules[1].SNI != nil {
		t.Error("null SNI should stay nil (extension removed)")
	}
}

// ---------------------------------------------------------------- integration

type tlsProbe struct {
	addr string
	sni  chan string
}

// startProbeServer runs a TLS server that reports the ClientHello SNI.
func startProbeServer(t *testing.T) *tlsProbe {
	t.Helper()
	cert, err := selfSignedFor("probe.local")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tlsProbe{addr: ln.Addr().String(), sni: make(chan string, 8)}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		select {
		case p.sni <- hi.ServerName:
		default:
		}
		return nil, nil
	}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := tls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				br := bufio.NewReader(tc)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req
				body := fmt.Sprintf("sni=%s", "")
				resp := "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
				_, _ = tc.Write([]byte(resp))
				_ = body
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return p
}

// startTestProxy spins up a proxy using an isolated CA and rule file.
// Optional overrides pin hostnames to IPs (keeps tests off the real DNS).
func startTestProxy(t *testing.T, ruleJSON string, mitmPorts []int, overrides map[string][]net.IP) (*Proxy, *CA, string) {
	t.Helper()
	dir := t.TempDir()
	ca, err := loadOrCreateCA(filepath.Join(dir, "ca"), "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	rulePath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rulePath, []byte(ruleJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	cfg := defaultConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.MITMPorts = mitmPorts
	cfg.DialTimeoutSeconds = 5
	cfg.HandshakeTimeoutSecs = 5
	store := newRuleStore(cfg, rulePath, log)
	if err := store.bootstrap(); err != nil {
		t.Fatal(err)
	}
	res := newResolver(log, time.Minute)
	for h, ips := range overrides {
		res.overrides[h] = ips
	}
	p := newProxy(cfg, store, ca, res, log)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, ca, p.Addr()
}

// httpsThroughProxy performs CONNECT + TLS + GET through the proxy and returns
// the response body.
func httpsThroughProxy(t *testing.T, proxyAddr, host, port string, roots *CA) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n", host, port, host, port)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %s", resp.Status)
	}
	pool, err := roots.RootPool()
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{ServerName: host, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client handshake through MITM: %v", err)
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	r2, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Body.Close()
	b, _ := io.ReadAll(r2.Body)
	return string(b)
}

func TestSNIReplacementAndMITM(t *testing.T) {
	probe := startProbeServer(t)
	_, port, _ := net.SplitHostPort(probe.addr)
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)

	rules := fmt.Sprintf(`[
	  [["spoof.test"],"spoofed.example",%q],
	  [["keep.test"],"",%q],
	  [["strip.test"],null,%q]
	]`, "127.0.0.1", "127.0.0.1", "127.0.0.1")
	p, ca, addr := startTestProxy(t, rules, []int{portNum}, nil)

	body := httpsThroughProxy(t, addr, "spoof.test", port, ca)
	if body != "pong" {
		t.Fatalf("unexpected body %q", body)
	}
	select {
	case sni := <-probe.sni:
		if sni != "spoofed.example" {
			t.Errorf("upstream SNI = %q, want spoofed.example", sni)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("probe server saw no ClientHello")
	}
	if p.stats.SNIReplaced.Load() == 0 {
		t.Error("SNI replacement counter not incremented")
	}
	if p.stats.MITMTotal.Load() == 0 {
		t.Error("MITM counter not incremented")
	}
}

func TestEmptySNIKeepsOriginal(t *testing.T) {
	probe := startProbeServer(t)
	_, port, _ := net.SplitHostPort(probe.addr)
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)
	rules := fmt.Sprintf(`[[["keep.test"],"",%q]]`, "127.0.0.1")
	_, ca, addr := startTestProxy(t, rules, []int{portNum}, nil)
	httpsThroughProxy(t, addr, "keep.test", port, ca)
	select {
	case sni := <-probe.sni:
		if sni != "keep.test" {
			t.Errorf("empty rule SNI should keep original host, got %q", sni)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ClientHello observed")
	}
}

func TestNullSNIStripsExtension(t *testing.T) {
	probe := startProbeServer(t)
	_, port, _ := net.SplitHostPort(probe.addr)
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)
	rules := fmt.Sprintf(`[[["strip.test"],null,%q]]`, "127.0.0.1")
	_, ca, addr := startTestProxy(t, rules, []int{portNum}, nil)
	httpsThroughProxy(t, addr, "strip.test", port, ca)
	select {
	case sni := <-probe.sni:
		if sni != "" {
			t.Errorf("null rule should remove SNI, got %q", sni)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ClientHello observed")
	}
}

func TestUnruledHostGoesToDNS(t *testing.T) {
	p, _, _ := startTestProxy(t, `[[["only.test"],"x","1.1.1.1"]]`, []int{443}, map[string][]net.IP{
		"localhost": {net.ParseIP("127.0.0.1")},
	})
	ctx := context.Background()
	addr, err := p.resolveTarget(ctx, "localhost", "443", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(addr, "127.0.0.1:443") && !strings.HasPrefix(addr, "[::1]:443") {
		t.Errorf("localhost should resolve to loopback, got %s", addr)
	}
	rule := p.rules.Current().Match("only.test", "browser")
	addr, err = p.resolveTarget(ctx, "only.test", "443", rule)
	if err != nil || addr != "1.1.1.1:443" {
		t.Errorf("rule target not applied: %s %v", addr, err)
	}
}

func TestFallbackToDNSWhenRuleTargetDead(t *testing.T) {
	probe := startProbeServer(t)
	_, port, _ := net.SplitHostPort(probe.addr)
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)
	// 192.0.2.1 is TEST-NET-1: guaranteed unroutable, so the primary candidate
	// must fail and the resolver fallback (localhost) must take over.
	rules := fmt.Sprintf(`[[["fallback.test"],"",%q]]`, "192.0.2.1")
	_, ca, addr := startTestProxy(t, rules, []int{portNum}, map[string][]net.IP{
		"fallback.test": {net.ParseIP("127.0.0.1")},
	})
	body := httpsThroughProxy(t, addr, "fallback.test", port, ca)
	if body != "pong" {
		t.Fatalf("fallback did not succeed, body=%q", body)
	}
}

func TestBlindTunnelRelaysBytes(t *testing.T) {
	// A raw echo "TLS-like" listener; port 8443 is not in mitm_ports.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	rules := fmt.Sprintf(`[[["tunnel.test"],"",%q]]`, "127.0.0.1")
	_, _, addr := startTestProxy(t, rules, []int{443}, nil)

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT tunnel.test:%s HTTP/1.1\r\n\r\n", port)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT %s", resp.Status)
	}
	// Raw bytes (not TLS) must pass through untouched.
	if _, err := conn.Write([]byte("raw-bytes-123")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 13)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "raw-bytes-123" {
		t.Errorf("blind tunnel mangled data: %q", buf)
	}
}

// TestWebSocketUpgradeThroughMITM verifies that a 101 Switching Protocols
// response is bridged bidirectionally after decryption.
func TestWebSocketUpgradeThroughMITM(t *testing.T) {
	upstreamCert, err := selfSignedFor("ws.test")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{upstreamCert}})
				if err := tc.Handshake(); err != nil {
					return
				}
				br := bufio.NewReader(tc)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Header.Get("Upgrade") != "echo" {
					_, _ = tc.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				_, _ = tc.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n"))
				_, _ = io.Copy(tc, br) // echo the tunneled bytes back
			}(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)
	rules := fmt.Sprintf(`[[["ws.test"],"",%q]]`, "127.0.0.1")
	_, ca, addr := startTestProxy(t, rules, []int{portNum}, nil)

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT ws.test:%s HTTP/1.1\r\nHost: ws.test:%s\r\n\r\n", port, port)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v %v", err, resp)
	}
	pool, _ := ca.RootPool()
	tc := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{ServerName: "ws.test", RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: ws.test\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
	r2, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil || r2.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %v %v", err, r2)
	}
	if _, err := tc.Write([]byte("hello-ws")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(tc, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello-ws" {
		t.Errorf("echo mismatch: %q", buf)
	}
}
