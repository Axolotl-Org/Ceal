package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cealproxy/src/internal/cert"
	"cealproxy/src/internal/config"
	"cealproxy/src/internal/rules"
)

// ---------------------------------------------------------------- helpers

func selfSigned(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// probeServer is a TLS echo server that reports the ClientHello SNI.
type probeServer struct {
	addr string
	sni  chan string
}

func startProbe(t *testing.T) *probeServer {
	t.Helper()
	leaf := selfSigned(t, "probe.local")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &probeServer{addr: ln.Addr().String(), sni: make(chan string, 16)}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{leaf},
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case p.sni <- hi.ServerName:
			default:
			}
			return nil, nil
		},
	}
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
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"))
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return p
}

func (p *probeServer) port(t *testing.T) int {
	t.Helper()
	_, port, err := net.SplitHostPort(p.addr)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	fmt.Sscanf(port, "%d", &n)
	return n
}

// testServer wraps a started proxy plus its CA for client-side verification.
type testServer struct {
	*Server
	CA   *cert.CA
	Addr string
}

func startProxy(t *testing.T, ruleJSON string, mitmPorts []int, overrides map[string][]net.IP) *testServer {
	t.Helper()
	dir := t.TempDir()
	ca, err := cert.LoadOrCreate(filepath.Join(dir, "ca"), "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	rulePath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rulePath, []byte(ruleJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.MITMPorts = mitmPorts
	cfg.DialTimeoutSeconds = 5
	cfg.HandshakeTimeoutSecs = 5
	if mitmPorts == nil {
		cfg.MITMDisabled = true
	}
	store := rules.NewStore("http://127.0.0.1:1/none.json", rulePath, log)
	if err := store.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	res := rules.NewResolver(log, time.Minute)
	for h, ips := range overrides {
		res.Override(h, ips...)
	}
	srv := New(cfg, store, ca, res, log)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return &testServer{Server: srv, CA: ca, Addr: srv.Addr()}
}

// fetchThroughProxy performs CONNECT + TLS + GET through the proxy.
func fetchThroughProxy(t *testing.T, addr, host, port string, ca *cert.CA) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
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
	pool, err := ca.RootPool()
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
	body, _ := io.ReadAll(r2.Body)
	return string(body)
}

func waitSNI(t *testing.T, ch chan string) string {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("probe server saw no ClientHello")
		return ""
	}
}

// ---------------------------------------------------------------- tests

func TestMITMForgeAndSNIReplacement(t *testing.T) {
	probe := startProbe(t)
	port := probe.port(t)
	rulesJSON := fmt.Sprintf(`[[["spoof.test"],"spoofed.example",%q]]`, "127.0.0.1")
	ts := startProxy(t, rulesJSON, []int{port}, nil)

	if body := fetchThroughProxy(t, ts.Addr, "spoof.test", fmt.Sprint(port), ts.CA); body != "pong" {
		t.Fatalf("unexpected body %q", body)
	}
	if sni := waitSNI(t, probe.sni); sni != "spoofed.example" {
		t.Errorf("upstream SNI = %q, want spoofed.example", sni)
	}
	if ts.Stats().SNIReplaced.Load() == 0 {
		t.Error("SNI replacement counter not incremented")
	}
	if ts.Stats().MITMTotal.Load() == 0 {
		t.Error("MITM counter not incremented")
	}
}

func TestEmptyRuleSNIKeepsOriginal(t *testing.T) {
	probe := startProbe(t)
	port := probe.port(t)
	rulesJSON := fmt.Sprintf(`[[["keep.test"],"",%q]]`, "127.0.0.1")
	ts := startProxy(t, rulesJSON, []int{port}, nil)
	fetchThroughProxy(t, ts.Addr, "keep.test", fmt.Sprint(port), ts.CA)
	if sni := waitSNI(t, probe.sni); sni != "keep.test" {
		t.Errorf("empty rule SNI should keep original host, got %q", sni)
	}
}

func TestNullRuleSNIRemovesExtension(t *testing.T) {
	probe := startProbe(t)
	port := probe.port(t)
	rulesJSON := fmt.Sprintf(`[[["strip.test"],null,%q]]`, "127.0.0.1")
	ts := startProxy(t, rulesJSON, []int{port}, nil)
	fetchThroughProxy(t, ts.Addr, "strip.test", fmt.Sprint(port), ts.CA)
	if sni := waitSNI(t, probe.sni); sni != "" {
		t.Errorf("null rule should remove SNI, got %q", sni)
	}
}

func TestRandomEmptySNIPolicy(t *testing.T) {
	probe := startProbe(t)
	port := probe.port(t)
	rulesJSON := fmt.Sprintf(`[[["rand.test"],"",%q]]`, "127.0.0.1")
	ts := startProxy(t, rulesJSON, []int{port}, nil)
	ts.Server.cfg.EmptySNI = "random"
	fetchThroughProxy(t, ts.Addr, "rand.test", fmt.Sprint(port), ts.CA)
	sni := waitSNI(t, probe.sni)
	if sni == "" || sni == "rand.test" {
		t.Errorf("random policy should invent a distinct SNI, got %q", sni)
	}
}

func TestUnruledHostUsesDNS(t *testing.T) {
	ts := startProxy(t, `[[["only.test"],"x","1.1.1.1"]]`, []int{443}, map[string][]net.IP{
		"localhost": {net.ParseIP("127.0.0.1")},
	})
	addr, err := ts.resolveOne(context.Background(), "localhost", "443")
	if err != nil {
		t.Fatal(err)
	}
	if addr != "127.0.0.1:443" {
		t.Errorf("localhost should resolve to loopback, got %s", addr)
	}
}

func TestFallbackToDNSWhenRuleTargetDead(t *testing.T) {
	probe := startProbe(t)
	port := probe.port(t)
	// 192.0.2.1 is TEST-NET-1: guaranteed unroutable.
	rulesJSON := fmt.Sprintf(`[[["fallback.test"],"",%q]]`, "192.0.2.1")
	ts := startProxy(t, rulesJSON, []int{port}, map[string][]net.IP{
		"fallback.test": {net.ParseIP("127.0.0.1")},
	})
	if body := fetchThroughProxy(t, ts.Addr, "fallback.test", fmt.Sprint(port), ts.CA); body != "pong" {
		t.Fatalf("fallback did not succeed, body=%q", body)
	}
}

func TestFallbackDisabledFails(t *testing.T) {
	probe := startProbe(t)
	port := probe.port(t)
	rulesJSON := fmt.Sprintf(`[[["nofallback.test"],"",%q]]`, "192.0.2.1")
	ts := startProxy(t, rulesJSON, []int{port}, map[string][]net.IP{
		"nofallback.test": {net.ParseIP("127.0.0.1")},
	})
	ts.Server.cfg.FallbackToDNS = false
	if body := tryFetchThroughProxy(t, ts.Addr, "nofallback.test", fmt.Sprint(port), ts.CA); body == "pong" {
		t.Error("fallback disabled but the dead target still succeeded")
	}
}

// tryFetchThroughProxy returns "" when the tunnel/response fails.
func tryFetchThroughProxy(t *testing.T, addr, host, port string, ca *cert.CA) string {
	t.Helper()
	defer func() { _ = recover() }()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n", host, port, host, port)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		return ""
	}
	pool, err := ca.RootPool()
	if err != nil {
		return ""
	}
	tc := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{ServerName: host, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		return ""
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	r2, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return ""
	}
	defer r2.Body.Close()
	body, _ := io.ReadAll(r2.Body)
	return string(body)
}

func TestBlindTunnelRelaysBytes(t *testing.T) {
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
	rulesJSON := fmt.Sprintf(`[[["tunnel.test"],"",%q]]`, "127.0.0.1")
	ts := startProxy(t, rulesJSON, []int{443}, nil)

	conn, err := net.DialTimeout("tcp", ts.Addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT tunnel.test:%s HTTP/1.1\r\n\r\n", port)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v %v", err, resp)
	}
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

func TestWebSocketUpgradeThroughMITM(t *testing.T) {
	leaf := selfSigned(t, "ws.test")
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
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}})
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
				_, _ = io.Copy(tc, br)
			}(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)
	rulesJSON := fmt.Sprintf(`[[["ws.test"],"",%q]]`, "127.0.0.1")
	ts := startProxy(t, rulesJSON, []int{portNum}, nil)

	conn, err := net.DialTimeout("tcp", ts.Addr, 5*time.Second)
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
	pool, _ := ts.CA.RootPool()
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

func TestSplitHostPort(t *testing.T) {
	cases := []struct{ in, wantHost, wantPort string }{
		{"example.com:443", "example.com", "443"},
		{"example.com", "example.com", "443"},
		{"EXAMPLE.com:8443", "example.com", "8443"},
		{"[::1]:443", "::1", "443"},
	}
	for _, c := range cases {
		h, p, err := SplitHostPort(c.in, "443")
		if err != nil {
			t.Errorf("SplitHostPort(%q): %v", c.in, err)
			continue
		}
		if h != c.wantHost || p != c.wantPort {
			t.Errorf("SplitHostPort(%q) = %q/%q, want %q/%q", c.in, h, p, c.wantHost, c.wantPort)
		}
	}
	if _, _, err := SplitHostPort("", "443"); err == nil {
		t.Error("empty target should fail")
	}
}

func TestPickSNI(t *testing.T) {
	ts := startProxy(t, `[[["a.test"],"sni.test","1.1.1.1"]]`, []int{443}, nil)
	rule := ts.rules.Current().Match("a.test", rules.ModeBrowser)
	if got := ts.pickSNI("a.test", rule); got != "sni.test" {
		t.Errorf("pickSNI = %q", got)
	}
	if got := ts.pickSNI("a.test", nil); got != "a.test" {
		t.Errorf("unruled pickSNI = %q", got)
	}
	ts.Server.cfg.EmptySNI = "strip"
	empty := ""
	r := &rules.Rule{SNI: &empty}
	if got := ts.pickSNI("a.test", r); got != "" {
		t.Errorf("strip policy = %q", got)
	}
}
