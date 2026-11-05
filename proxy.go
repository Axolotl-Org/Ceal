package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Proxy is the HTTP/HTTPS forward proxy performing TLS interception.
type Proxy struct {
	cfg   *Config
	rules *ruleStore
	ca    *CA
	res   *resolver
	log   *slog.Logger
	srv   *http.Server
	ln    net.Listener
	done  chan struct{}
	tr    *http.Transport

	sniSeq atomic.Uint64
	stats  ProxyStats
}

// ProxyStats keeps lightweight counters for the status output.
type ProxyStats struct {
	ConnTotal   atomic.Int64
	TunnelTotal atomic.Int64
	MITMTotal   atomic.Int64
	RuleHit     atomic.Int64
	RuleMiss    atomic.Int64
	SNIReplaced atomic.Int64
	UpErrors    atomic.Int64
}

func newProxy(cfg *Config, rules *ruleStore, ca *CA, res *resolver, log *slog.Logger) *Proxy {
	p := &Proxy{cfg: cfg, rules: rules, ca: ca, res: res, log: log, done: make(chan struct{})}
	p.tr = &http.Transport{
		Proxy:                 nil,
		DialContext:           p.dialRaw,
		DialTLSContext:        p.dialTLS,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !cfg.VerifyUpstream, MinVersion: tls.VersionTLS12},
		DisableCompression:    true, // never rewrite bodies; the client asked for what it wants
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       time.Duration(cfg.UpstreamIdleSeconds) * time.Second,
		TLSHandshakeTimeout:   cfg.handshakeTimeout(),
		ExpectContinueTimeout: 2 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	return p
}

// Start binds the listener and serves until Close.
func (p *Proxy) Start() error {
	ln, err := net.Listen("tcp", p.cfg.Listen)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", p.cfg.Listen, err)
	}
	p.ln = ln
	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateNew {
				p.stats.ConnTotal.Add(1)
			}
		},
	}
	go func() {
		<-p.done
		_ = p.srv.Close()
	}()
	go func() {
		if err := p.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.log.Error("代理服务退出", "err", err)
		}
	}()
	return nil
}

func (p *Proxy) Addr() string {
	if p.ln == nil {
		return p.cfg.Listen
	}
	return p.ln.Addr().String()
}

func (p *Proxy) Close() error {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	if p.tr != nil {
		p.tr.CloseIdleConnections()
	}
	return nil
}

// ServeHTTP handles plain forwarding requests and CONNECT tunnels.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

// handleConnect implements CONNECT. Ports listed in mitm_ports are intercepted
// (a leaf certificate is forged for the requested host); other ports become a
// blind TCP tunnel that still honours the host rules.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPort(r.Host, "443")
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, rw, err := hj.Hijack()
	if err != nil {
		p.log.Warn("hijack 失败", "err", err)
		return
	}
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		clientConn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		clientConn.Close()
		return
	}
	p.stats.TunnelTotal.Add(1)

	if p.cfg.wantMITM(port) && parseIPLiteral(host) == nil {
		go p.mitm(clientConn, rw.Reader, host, port)
		return
	}
	go p.blindTunnel(clientConn, rw.Reader, host, port)
}

// mitm terminates TLS with a forged certificate and speaks HTTP/1.1 upstream.
func (p *Proxy) mitm(clientConn net.Conn, br io.Reader, host, port string) {
	defer clientConn.Close()
	p.stats.MITMTotal.Add(1)

	cert, err := p.ca.LeafCert(host)
	if err != nil {
		p.log.Warn("签发证书失败", "host", host, "err", err)
		return
	}
	tcfg := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	_ = clientConn.SetDeadline(time.Now().Add(p.cfg.handshakeTimeout()))
	tlsConn := tls.Server(&bufferedConn{Conn: clientConn, r: br}, tcfg)
	if err := tlsConn.Handshake(); err != nil {
		p.log.Debug("客户端 TLS 握手失败", "host", host, "err", err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	h := &mitmHandler{p: p, host: host, port: port}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	ln := newSingleConnListener(tlsConn)
	_ = srv.Serve(ln)
	_ = srv.Close()
}

// mitmHandler forwards decrypted requests for one intercepted host.
type mitmHandler struct {
	p    *Proxy
	host string
	port string
}

func (h *mitmHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if h.port == "80" {
		scheme = "http"
	}
	r.URL.Scheme = scheme
	r.URL.Host = net.JoinHostPort(h.host, h.port)
	r.RequestURI = ""
	h.p.forward(w, r)
}

// handlePlainHTTP forwards a non-CONNECT request (http://host/path).
func (p *Proxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() {
		http.Error(w, "this is a proxy endpoint; absolute URL required", http.StatusBadRequest)
		return
	}
	r.RequestURI = ""
	p.forward(w, r)
}

// forward relays one request/response pair through the upstream transport.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.URL.Hostname())
	if host == "" {
		http.Error(w, "bad target host", http.StatusBadRequest)
		return
	}
	if r.URL.Port() != "" && r.URL.Port() != "443" && r.URL.Port() != "80" {
		// Keep the explicit port so the transport dials the right place.
		r.URL.Host = net.JoinHostPort(host, r.URL.Port())
	}

	upgrade := isUpgradeRequest(r)
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.Host == "" {
		outReq.Host = r.URL.Host
	}
	// WebSocket / Upgrade needs the hop-by-hop headers preserved.
	if !upgrade {
		removeHopByHop(outReq.Header)
	} else {
		sanitizeProxyHeaders(outReq.Header)
	}

	resp, err := p.tr.RoundTrip(outReq)
	if err != nil {
		p.stats.UpErrors.Add(1)
		p.log.Warn("上游请求失败", "host", host, "err", err)
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusSwitchingProtocols {
		p.relayUpgrade(w, resp)
		return
	}

	dst := w.Header()
	for k, vs := range resp.Header {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
	if !upgrade {
		removeHopByHop(dst)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// relayUpgrade bridges a 101 Switching Protocols response (WebSocket) both ways.
func (p *Proxy) relayUpgrade(w http.ResponseWriter, resp *http.Response) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	dst := w.Header()
	for k, vs := range resp.Header {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
	w.WriteHeader(http.StatusSwitchingProtocols)
	clientConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	back, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		return
	}
	defer back.Close()

	_ = clientConn.SetDeadline(time.Time{})
	errc := make(chan error, 2)
	go func() {
		_, e := io.Copy(back, brw)
		errc <- e
	}()
	go func() {
		_, e := io.Copy(clientConn, back)
		errc <- e
	}()
	<-errc
}

// dialCandidate is one possible upstream endpoint. Fallback candidates are the
// rule's "failure path": the original host resolved through real DNS.
type dialCandidate struct {
	addr     string
	sni      string
	fallback bool
	useTLS   bool
}

// dialRaw is the transport's plain dialer: it resolves through the rule set.
func (p *Proxy) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	host = normalizeHost(host)
	rule := p.rules.Current().Match(host, p.cfg.RuleMode)
	cands, err := p.candidates(ctx, host, port, rule, false)
	if err != nil {
		p.stats.UpErrors.Add(1)
		return nil, err
	}
	return p.dialFirst(ctx, network, cands, rule, host)
}

// dialTLS is the transport's TLS dialer: rule-based target + SNI replacement.
func (p *Proxy) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	host = normalizeHost(host)
	rule := p.rules.Current().Match(host, p.cfg.RuleMode)
	if rule != nil {
		p.stats.RuleHit.Add(1)
	} else {
		p.stats.RuleMiss.Add(1)
	}
	cands, err := p.candidates(ctx, host, port, rule, true)
	if err != nil {
		p.stats.UpErrors.Add(1)
		return nil, err
	}
	conn, err := p.dialFirst(ctx, network, cands, rule, host)
	if err != nil {
		p.stats.UpErrors.Add(1)
		return nil, err
	}
	return conn, nil
}

// dialFirst walks the candidate list and returns the first usable connection.
// For TLS it also performs the handshake, so a wrong-route candidate that
// accepts TCP but fails the handshake still falls through to the next one.
func (p *Proxy) dialFirst(ctx context.Context, network string, cands []dialCandidate, rule *Rule, host string) (net.Conn, error) {
	d := &net.Dialer{Timeout: p.cfg.dialTimeout(), KeepAlive: 30 * time.Second}
	var lastErr error
	for i, c := range cands {
		raw, err := d.DialContext(ctx, network, c.addr)
		if err != nil {
			lastErr = fmt.Errorf("连接 %s 失败: %w", c.addr, err)
			continue
		}
		if !c.useTLS {
			return raw, nil
		}
		tcfg := &tls.Config{
			ServerName:         c.sni,
			InsecureSkipVerify: !p.cfg.VerifyUpstream,
			MinVersion:         tls.VersionTLS12,
		}
		conn := tls.Client(raw, tcfg)
		hctx, cancel := context.WithTimeout(ctx, p.cfg.handshakeTimeout())
		err = conn.HandshakeContext(hctx)
		cancel()
		if err != nil {
			raw.Close()
			lastErr = fmt.Errorf("TLS 握手失败 (SNI=%q, 目标=%s): %w", c.sni, c.addr, err)
			continue
		}
		if c.sni != host {
			p.stats.SNIReplaced.Add(1)
			p.log.Debug("上游 SNI 已替换", "host", host, "sni", c.sni, "addr", c.addr)
		}
		if c.fallback {
			p.log.Warn("规则目标不可达，已回退到真实 DNS", "host", host, "addr", c.addr, "rule", truncate(rule.Raw, 80))
		} else if i > 0 {
			p.log.Debug("使用备用地址", "host", host, "addr", c.addr)
		}
		return conn, nil
	}
	if lastErr == nil {
		lastErr = errors.New("没有可用的上游地址")
	}
	return nil, lastErr
}

// candidates builds the ordered list of upstream endpoints for host.
func (p *Proxy) candidates(ctx context.Context, host, port string, rule *Rule, useTLS bool) ([]dialCandidate, error) {
	var out []dialCandidate
	seen := map[string]bool{}
	add := func(addr, sni string, fallback bool) {
		if addr == "" || seen[addr+"|"+sni] {
			return
		}
		seen[addr+"|"+sni] = true
		out = append(out, dialCandidate{addr: addr, sni: sni, fallback: fallback, useTLS: useTLS})
	}

	target := host
	ruleSNI := host
	if rule != nil {
		if rule.Target != "" {
			target = rule.Target
		}
		ruleSNI = p.pickSNI(host, rule)
	}

	// Primary: the rule target (or the host itself when no rule matched).
	if ip := parseIPLiteral(target); ip != nil {
		add(net.JoinHostPort(ip.String(), port), ruleSNI, false)
	} else {
		ips, err := p.res.lookup(ctx, target)
		if err != nil {
			if rule == nil || !p.cfg.FallbackToDNS {
				return nil, fmt.Errorf("解析 %s 失败: %w", target, err)
			}
		}
		for _, ip := range ips {
			add(net.JoinHostPort(ip.String(), port), ruleSNI, false)
		}
	}

	if len(out) == 0 && (rule == nil || !p.cfg.FallbackToDNS) {
		return nil, fmt.Errorf("解析 %s 无结果", target)
	}

	// Fallback: real DNS for the original host, keeping the original SNI.
	if rule != nil && p.cfg.FallbackToDNS && target != host {
		if ips, err := p.res.lookup(ctx, host); err == nil {
			for _, ip := range ips {
				add(net.JoinHostPort(ip.String(), port), host, true)
			}
		}
	}
	return out, nil
}

// resolveTarget maps a rule target (IP literal, hostname or empty) to host:port.
func (p *Proxy) resolveTarget(ctx context.Context, host, port string, rule *Rule) (string, error) {
	target := host
	if rule != nil && rule.Target != "" {
		target = rule.Target
	}
	if ip := parseIPLiteral(target); ip != nil {
		return net.JoinHostPort(ip.String(), port), nil
	}
	ips, err := p.res.lookup(ctx, target)
	if err != nil {
		return "", fmt.Errorf("解析 %s 失败: %w", target, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("解析 %s 无结果", target)
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}

// pickSNI decides the upstream SNI for host given the matched rule.
// A nil rule keeps the original host; a rule with a null SNI field removes the
// extension entirely; an empty string follows the configured empty_sni policy.
func (p *Proxy) pickSNI(host string, rule *Rule) string {
	if rule == nil {
		return host
	}
	if rule.SNI == nil {
		return "" // remove the whole SNI extension
	}
	if *rule.SNI != "" {
		return *rule.SNI
	}
	switch p.cfg.EmptySNI {
	case "random":
		n := p.sniSeq.Add(1)
		return fmt.Sprintf("c%05d.%s", n, host)
	case "strip":
		return ""
	default:
		return host
	}
}

// blindTunnel relays raw bytes for CONNECT ports that are not intercepted.
func (p *Proxy) blindTunnel(clientConn net.Conn, br io.Reader, host, port string) {
	defer clientConn.Close()
	rule := p.rules.Current().Match(host, p.cfg.RuleMode)
	if rule != nil {
		p.stats.RuleHit.Add(1)
	} else {
		p.stats.RuleMiss.Add(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.dialTimeout())
	defer cancel()
	dialAddr, err := p.resolveTarget(ctx, host, port, rule)
	if err != nil {
		p.log.Warn("隧道解析失败", "host", host, "err", err)
		return
	}
	d := &net.Dialer{Timeout: p.cfg.dialTimeout(), KeepAlive: 30 * time.Second}
	upstream, err := d.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		p.log.Warn("隧道连接失败", "target", dialAddr, "err", err)
		return
	}
	defer upstream.Close()
	_ = clientConn.SetDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, br)
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstream)
		closeWrite(clientConn)
	}()
	wg.Wait()
}

func splitHostPort(hostport, defPort string) (string, string, error) {
	if hostport == "" {
		return "", "", errors.New("空主机")
	}
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return normalizeHost(h), p, nil
	}
	h := normalizeHost(hostport)
	if h == "" {
		return "", "", errors.New("主机名无效")
	}
	return h, defPort, nil
}

func isUpgradeRequest(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Connection"), "upgrade") {
		return false
	}
	return r.Header.Get("Upgrade") != ""
}

// sanitizeProxyHeaders drops only proxy-specific headers, keeping Connection /
// Upgrade so protocol upgrades still work.
func sanitizeProxyHeaders(h http.Header) {
	h.Del("Proxy-Connection")
	h.Del("Proxy-Authorization")
	h.Del("Proxy-Authenticate")
}

func removeHopByHop(h http.Header) {
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

func closeWrite(c net.Conn) {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.SetReadDeadline(time.Now())
}

// bufferedConn lets the TLS server see bytes already buffered by net/http's
// hijacked reader (e.g. a ClientHello that arrived with the CONNECT).
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// singleConnListener serves exactly one accepted connection to http.Server.
type singleConnListener struct {
	conn      net.Conn
	mu        sync.Mutex
	used      bool
	closed    chan struct{}
	closeOnce sync.Once
}

func newSingleConnListener(c net.Conn) *singleConnListener {
	return &singleConnListener{conn: c, closed: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.used {
		l.used = true
		c := l.conn
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()
	<-l.closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

var _ = context.Background
