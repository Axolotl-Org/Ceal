// Package proxy implements the local forward proxy: TLS interception with a
// local root CA, rule-driven upstream resolution and SNI replacement.
package proxy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"cealproxy/src/internal/cert"
	"cealproxy/src/internal/config"
	"cealproxy/src/internal/rules"
)

// Stats holds lightweight lifetime counters, safe for concurrent reads.
type Stats struct {
	ConnTotal   atomic.Int64
	TunnelTotal atomic.Int64
	MITMTotal   atomic.Int64
	RuleHit     atomic.Int64
	RuleMiss    atomic.Int64
	SNIReplaced atomic.Int64
	UpErrors    atomic.Int64
}

// Snapshot is a plain-value copy of Stats for UI/reporting.
type Snapshot struct {
	ConnTotal   int64 `json:"conn_total"`
	TunnelTotal int64 `json:"tunnel_total"`
	MITMTotal   int64 `json:"mitm_total"`
	RuleHit     int64 `json:"rule_hit"`
	RuleMiss    int64 `json:"rule_miss"`
	SNIReplaced int64 `json:"sni_replaced"`
	UpErrors    int64 `json:"up_errors"`
}

// Snapshot copies the counters.
func (s *Stats) Snapshot() Snapshot {
	return Snapshot{
		ConnTotal:   s.ConnTotal.Load(),
		TunnelTotal: s.TunnelTotal.Load(),
		MITMTotal:   s.MITMTotal.Load(),
		RuleHit:     s.RuleHit.Load(),
		RuleMiss:    s.RuleMiss.Load(),
		SNIReplaced: s.SNIReplaced.Load(),
		UpErrors:    s.UpErrors.Load(),
	}
}

// Server is the running proxy.
type Server struct {
	cfg   *config.Config
	rules *rules.Store
	ca    *cert.CA
	res   *rules.Resolver
	log   *slog.Logger
	srv   *http.Server
	ln    net.Listener
	done  chan struct{}
	tr    *http.Transport
	stats Stats
}

// New builds a proxy server. Call Start to bind the listener.
func New(cfg *config.Config, store *rules.Store, ca *cert.CA, res *rules.Resolver, log *slog.Logger) *Server {
	s := &Server{cfg: cfg, rules: store, ca: ca, res: res, log: log, done: make(chan struct{})}
	s.tr = &http.Transport{
		Proxy:               nil,
		DialContext:         s.dialRaw,
		DialTLSContext:      s.dialTLS,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: !cfg.VerifyUpstream, MinVersion: tls.VersionTLS12},
		DisableCompression:  true,
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     time.Duration(cfg.UpstreamIdleSeconds) * time.Second,
		TLSHandshakeTimeout: cfg.HandshakeTimeout(),
		ForceAttemptHTTP2:   false,
	}
	return s
}

// Stats exposes the counters.
func (s *Server) Stats() *Stats { return &s.stats }

// Start binds the listener and serves until Close.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", s.cfg.Listen, err)
	}
	s.ln = ln
	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnState: func(c net.Conn, st http.ConnState) {
			if st == http.StateNew {
				s.stats.ConnTotal.Add(1)
			}
		},
	}
	go func() {
		<-s.done
		_ = s.srv.Close()
	}()
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("代理服务退出", "err", err)
		}
	}()
	return nil
}

// Addr returns the bound address (host:port).
func (s *Server) Addr() string {
	if s.ln == nil {
		return s.cfg.Listen
	}
	return s.ln.Addr().String()
}

// Close stops accepting connections and drops idle upstream conns.
func (s *Server) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	if s.tr != nil {
		s.tr.CloseIdleConnections()
	}
	s.log.Debug("代理监听已关闭", "addr", s.Addr())
	return nil
}

// ServeHTTP dispatches CONNECT tunnels and plain forwarding requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer recoverToLog(s.log, "ServeHTTP", nil)
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handlePlainHTTP(w, r)
}

// handleConnect either intercepts TLS (mitm_ports) or relays raw bytes.
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := SplitHostPort(r.Host, "443")
	if err != nil {
		s.log.Warn("CONNECT 目标无效", "target", r.Host, "err", err)
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		s.log.Error("连接不支持 hijack")
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, rw, err := hj.Hijack()
	if err != nil {
		s.log.Warn("hijack 失败", "host", host, "err", err)
		return
	}
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		s.log.Debug("回写 CONNECT 响应失败", "host", host, "err", err)
		clientConn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		s.log.Debug("刷新 CONNECT 响应失败", "host", host, "err", err)
		clientConn.Close()
		return
	}
	s.stats.TunnelTotal.Add(1)

	mitm := s.cfg.WantMITM(port) && rules.ParseIPLiteral(host) == nil
	mode := "tunnel"
	if mitm {
		mode = "mitm"
	}
	tr := newTrace(s.log, host, port, mode)
	tr.logger().Info("CONNECT 建立隧道",
		"client", clientConn.RemoteAddr().String(),
		"mitm", mitm, "rule_mode", s.cfg.RuleMode)

	if mitm {
		go s.mitm(clientConn, rw.Reader, host, port, tr)
		return
	}
	go s.blindTunnel(clientConn, rw.Reader, host, port, tr)
}

// mitm terminates TLS with a forged certificate and speaks HTTP/1.1 upstream.
func (s *Server) mitm(clientConn net.Conn, br io.Reader, host, port string, tr *trace) {
	defer clientConn.Close()
	var connErr error
	defer func() {
		recoverToLog(tr.logger(), "mitm", nil)
		tr.done(connErr)
	}()
	s.stats.MITMTotal.Add(1)

	certForHost, err := s.ca.LeafCert(host)
	if err != nil {
		connErr = fmt.Errorf("签发证书失败: %w", err)
		tr.logger().Error("签发证书失败", "err", err)
		return
	}
	if leaf := certForHost.Leaf; leaf != nil {
		tr.logger().Debug("已签发叶证书",
			"cn", leaf.Subject.CommonName, "not_after", leaf.NotAfter.Format("2006-01-02"),
			"dns", leaf.DNSNames, "serial", leaf.SerialNumber.Text(16))
	}
	tcfg := &tls.Config{
		Certificates: []tls.Certificate{*certForHost},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	_ = clientConn.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout()))
	tlsConn := tls.Server(&bufferedConn{Conn: clientConn, r: br}, tcfg)
	if err := tlsConn.Handshake(); err != nil {
		connErr = fmt.Errorf("客户端 TLS 握手失败: %w", err)
		tr.logger().Warn("客户端 TLS 握手失败", "err", err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	state := tlsConn.ConnectionState()
	tr.logger().Debug("客户端 TLS 握手完成",
		"version", tlsVersionName(state.Version), "cipher", tls.CipherSuiteName(state.CipherSuite),
		"alpn", state.NegotiatedProtocol, "sni", state.ServerName)

	h := &mitmHandler{srv: s, host: host, port: port, tr: tr}
	inner := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       90 * time.Second,
		ErrorLog:          newServerErrorLog(tr.logger()),
	}
	_ = inner.Serve(newSingleConnListener(tlsConn))
	_ = inner.Close()
}

// mitmHandler forwards decrypted requests for one intercepted host.
type mitmHandler struct {
	srv  *Server
	host string
	port string
	tr   *trace
}

func (h *mitmHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if h.port == "80" {
		scheme = "http"
	}
	r.URL.Scheme = scheme
	r.URL.Host = net.JoinHostPort(h.host, h.port)
	r.RequestURI = ""
	h.srv.forward(w, r, h.tr)
}

// handlePlainHTTP forwards a non-CONNECT request (http://host/path).
func (s *Server) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() {
		s.log.Warn("非代理格式请求", "method", r.Method, "url", r.URL.String(),
			"remote", r.RemoteAddr)
		http.Error(w, "this is a proxy endpoint; absolute URL required", http.StatusBadRequest)
		return
	}
	r.RequestURI = ""
	host := rules.NormalizeHost(r.URL.Hostname())
	tr := newTrace(s.log, host, defaultPort(r.URL.Scheme), "http")
	s.forward(w, r, tr)
}

// forward relays one request/response pair through the upstream transport.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, tr *trace) {
	host := rules.NormalizeHost(r.URL.Hostname())
	if host == "" {
		http.Error(w, "bad target host", http.StatusBadRequest)
		return
	}
	upgrade := isUpgradeRequest(r)
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.Host == "" {
		outReq.Host = r.URL.Host
	}
	if upgrade {
		sanitizeProxyHeaders(outReq.Header)
	} else {
		removeHopByHop(outReq.Header)
	}
	tr.logger().Debug("转发请求",
		"method", r.Method, "url", truncateURL(r.URL.String()),
		"proto", r.Proto, "upgrade", upgrade, "content_length", r.ContentLength)

	start := time.Now()
	// Stash the trace on the request context so the transport dialers can fill
	// in the endpoint and rule they actually used.
	outReq = outReq.WithContext(withTrace(outReq.Context(), tr))
	resp, err := s.tr.RoundTrip(outReq)
	if err != nil {
		s.stats.UpErrors.Add(1)
		tr.logger().Warn("上游请求失败", "err", err, "elapsed", time.Since(start).Round(time.Millisecond))
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	tr.status = resp.StatusCode

	if resp.StatusCode == http.StatusSwitchingProtocols {
		tr.logger().Info("协议升级", "upgrade", resp.Header.Get("Upgrade"), "status", resp.StatusCode)
		s.relayUpgrade(w, resp, tr)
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
	buf := make([]byte, 32*1024)
	flusher, _ := w.(http.Flusher)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				tr.logger().Debug("回写客户端失败", "err", werr, "sent", tr.bytes)
				return
			}
			tr.bytes += int64(n)
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			if rerr != io.EOF {
				tr.logger().Debug("读取上游响应中断", "err", rerr, "sent", tr.bytes)
				return
			}
			break
		}
	}

	// One line per request: this is the most useful line when debugging a site,
	// and unlike the connection summary it appears as soon as the body is done
	// (connections are kept alive and outlive the request).
	tr.logger().Info("请求完成",
		"method", r.Method,
		"path", truncateURL(r.URL.Path),
		"status", resp.StatusCode,
		"bytes", tr.bytes,
		"elapsed", time.Since(start).Round(time.Millisecond),
		"upstream", firstNonEmptyStr(tr.dial, "-"),
		"rule", ruleName(tr.rule))
}
