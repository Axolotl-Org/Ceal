package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"cealproxy/src/internal/rules"
)

// dialCandidate is one possible upstream endpoint. Fallback candidates use the
// original host's real DNS resolution with the original SNI.
type dialCandidate struct {
	addr     string
	sni      string
	fallback bool
	useTLS   bool
}

// dialRaw is the transport's plain dialer: it resolves through the rule set.
func (s *Server) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	host = rules.NormalizeHost(host)
	rule := s.rules.Current().Match(host, s.cfg.RuleMode)
	cands, err := s.candidates(ctx, host, port, rule, false)
	if err != nil {
		s.stats.UpErrors.Add(1)
		s.log.Warn("上游地址解析失败", "host", host, "port", port, "err", err)
		return nil, err
	}
	return s.dialFirst(ctx, network, cands, rule, host)
}

// dialTLS is the transport's TLS dialer: rule target plus SNI replacement.
func (s *Server) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	host = rules.NormalizeHost(host)
	rule := s.rules.Current().Match(host, s.cfg.RuleMode)
	if rule != nil {
		s.stats.RuleHit.Add(1)
	} else {
		s.stats.RuleMiss.Add(1)
	}
	// Let the request log line report what actually happened.
	if tr := traceFrom(ctx); tr != nil {
		tr.rule = rule
	}
	cands, err := s.candidates(ctx, host, port, rule, true)
	if err != nil {
		s.stats.UpErrors.Add(1)
		s.log.Warn("上游地址解析失败", "host", host, "port", port, "err", err)
		return nil, err
	}
	conn, err := s.dialFirst(ctx, network, cands, rule, host)
	if err != nil {
		s.stats.UpErrors.Add(1)
		return nil, err
	}
	if tr := traceFrom(ctx); tr != nil && len(cands) > 0 {
		tr.setDial(conn.RemoteAddr().String())
	}
	return conn, nil
}

// dialFirst walks the candidate list and returns the first usable connection.
// For TLS the handshake is part of the attempt, so a candidate that accepts TCP
// but fails the handshake still falls through to the next one.
func (s *Server) dialFirst(ctx context.Context, network string, cands []dialCandidate, rule *rules.Rule, host string) (net.Conn, error) {
	d := &net.Dialer{Timeout: s.cfg.DialTimeout(), KeepAlive: 30 * time.Second}
	var lastErr error

	for i, c := range cands {
		start := time.Now()
		s.log.Debug("尝试连接上游",
			"host", host, "try", i+1, "of", len(cands),
			"addr", c.addr, "sni", displaySNI(c.sni), "fallback", c.fallback, "tls", c.useTLS)

		raw, err := d.DialContext(ctx, network, c.addr)
		if err != nil {
			lastErr = fmt.Errorf("连接 %s 失败: %w", c.addr, err)
			s.log.Warn("TCP 连接失败", "host", host, "addr", c.addr,
				"elapsed", time.Since(start).Round(time.Millisecond), "err", err)
			continue
		}
		if !c.useTLS {
			s.log.Debug("TCP 已连接", "host", host, "addr", c.addr,
				"elapsed", time.Since(start).Round(time.Millisecond))
			return raw, nil
		}

		conn := tls.Client(raw, &tls.Config{
			ServerName:         c.sni,
			InsecureSkipVerify: !s.cfg.VerifyUpstream,
			MinVersion:         tls.VersionTLS12,
		})
		hctx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout())
		err = conn.HandshakeContext(hctx)
		cancel()
		if err != nil {
			raw.Close()
			lastErr = fmt.Errorf("TLS 握手失败 (SNI=%q, 目标=%s): %w", displaySNI(c.sni), c.addr, err)
			s.log.Warn("上游 TLS 握手失败",
				"host", host, "addr", c.addr, "sni", displaySNI(c.sni),
				"elapsed", time.Since(start).Round(time.Millisecond), "err", err)
			continue
		}

		st := conn.ConnectionState()
		attrs := []any{
			"host", host,
			"addr", c.addr,
			"sni", displaySNI(st.ServerName),
			"version", tlsVersionName(st.Version),
			"cipher", tls.CipherSuiteName(st.CipherSuite),
			"alpn", st.NegotiatedProtocol,
			"replaced", st.ServerName != host,
			"elapsed", time.Since(start).Round(time.Millisecond),
		}
		if len(st.PeerCertificates) > 0 {
			attrs = append(attrs, "peer_cn", st.PeerCertificates[0].Subject.CommonName)
		}
		s.log.Debug("上游 TLS 握手完成", attrs...)

		if c.sni != host {
			s.stats.SNIReplaced.Add(1)
			s.log.Info("已替换上游 SNI", "host", host, "sni", displaySNI(c.sni), "addr", c.addr)
		}
		if c.fallback {
			s.log.Warn("规则目标不可达，已回退到真实 DNS",
				"host", host, "addr", c.addr, "rule", ruleDescription(rule))
		} else if i > 0 {
			s.log.Info("使用备用地址", "host", host, "addr", c.addr)
		}
		return conn, nil
	}

	if lastErr == nil {
		lastErr = errors.New("没有可用的上游地址")
	}
	return nil, lastErr
}

// candidates builds the ordered upstream endpoint list for host.
func (s *Server) candidates(ctx context.Context, host, port string, rule *rules.Rule, useTLS bool) ([]dialCandidate, error) {
	var out []dialCandidate
	seen := map[string]bool{}
	add := func(addr, sni string, fallback bool) {
		key := addr + "|" + sni
		if addr == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, dialCandidate{addr: addr, sni: sni, fallback: fallback, useTLS: useTLS})
	}

	target := host
	ruleSNI := host
	if rule != nil {
		if rule.Target != "" {
			target = rule.Target
		}
		ruleSNI = s.pickSNI(host, rule)
		s.log.Debug("规则决定上游参数",
			"host", host, "rule", truncateURL(rule.Raw),
			"target", target, "sni", displaySNI(ruleSNI), "empty_sni_policy", s.cfg.EmptySNI)
	}

	// Collect candidate IPs for the primary target.
	ips, err := s.resolveTarget(ctx, target, rule)
	if err != nil {
		if rule == nil || !s.cfg.FallbackToDNS {
			return nil, err
		}
	}
	for _, ip := range ips {
		add(rules.JoinHostPort(ip.String(), port), ruleSNI, false)
	}

	if len(out) == 0 && (rule == nil || !s.cfg.FallbackToDNS) {
		return nil, fmt.Errorf("解析 %s 无结果", target)
	}

	// Fallback: real DNS for the original host, keeping the original SNI.
	if rule != nil && s.cfg.FallbackToDNS && target != host {
		if fallbackIPs, fallbackErr := s.res.Lookup(ctx, host); fallbackErr == nil {
			s.log.Debug("准备回退地址", "host", host, "ips", ipStrings(fallbackIPs))
			for _, ip := range fallbackIPs {
				add(rules.JoinHostPort(ip.String(), port), host, true)
			}
		} else {
			s.log.Debug("回退地址解析失败", "host", host, "err", fallbackErr)
		}
	}
	return out, nil
}

// resolveTarget resolves a target (IP literal, hostname) to candidate IPs.
// When the rule pins no IP and DoH is enabled, both DoH and system DNS are
// tried so the caller gets a larger candidate pool.
func (s *Server) resolveTarget(ctx context.Context, target string, rule *rules.Rule) ([]net.IP, error) {
	if ip := rules.ParseIPLiteral(target); ip != nil {
		return []net.IP{ip}, nil
	}

	var allIPs []net.IP
	var lastErr error

	// Rule pins no IP and DoH is enabled → try DoH first.
	if rule != nil && rule.Target == "" && s.res.DoHEnabled() {
		if dohIPs, err := s.res.LookupDoH(ctx, target); err == nil {
			s.log.Debug("DoH 解析规则目标", "target", target, "ips", ipStrings(dohIPs))
			allIPs = append(allIPs, dohIPs...)
		} else {
			s.log.Warn("DoH 解析规则目标失败", "target", target, "err", err)
			lastErr = err
		}
	}

	// Always try system DNS as well (adds more candidates).
	if sysIPs, err := s.res.Lookup(ctx, target); err == nil {
		s.log.Debug("解析规则目标", "target", target, "ips", ipStrings(sysIPs))
		allIPs = append(allIPs, sysIPs...)
	} else {
		lastErr = err
	}

	if len(allIPs) == 0 {
		return nil, fmt.Errorf("解析 %s 失败: %w", target, lastErr)
	}
	return allIPs, nil
}

// pickSNI decides the upstream SNI for host given the matched rule.
// A nil rule keeps the original host; a rule with a null SNI field removes the
// extension entirely; an empty string follows the configured empty_sni policy.
func (s *Server) pickSNI(host string, rule *rules.Rule) string {
	if rule == nil {
		return host
	}
	if rule.SNI == nil {
		return ""
	}
	if *rule.SNI != "" {
		return *rule.SNI
	}
	switch s.cfg.EmptySNI {
	case "random":
		return fmt.Sprintf("c%05d.%s", randomSeq.Add(1), host)
	case "strip":
		return ""
	default:
		return host
	}
}

// blindTunnel relays raw bytes for CONNECT ports that are not intercepted.
func (s *Server) blindTunnel(clientConn net.Conn, br readerWithRead, host, port string, tr *trace) {
	defer clientConn.Close()
	var connErr error
	defer func() {
		recoverToLog(tr.logger(), "blindTunnel", nil)
		tr.done(connErr)
	}()

	rule := s.rules.Current().Match(host, s.cfg.RuleMode)
	if rule != nil {
		s.stats.RuleHit.Add(1)
	} else {
		s.stats.RuleMiss.Add(1)
	}
	tr.ruleHit(rule)

	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.DialTimeout())
	defer cancel()
	dialTarget := host
	if rule != nil && rule.Target != "" {
		dialTarget = rule.Target
	}
	addr, err := s.resolveOne(ctx, dialTarget, port)
	if err != nil {
		connErr = fmt.Errorf("隧道解析失败: %w", err)
		tr.logger().Warn("隧道解析失败", "target", dialTarget, "err", err)
		return
	}
	d := &net.Dialer{Timeout: s.cfg.DialTimeout(), KeepAlive: 30 * time.Second}
	upstream, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		connErr = fmt.Errorf("隧道连接失败: %w", err)
		tr.logger().Warn("隧道连接失败", "target", addr, "err", err)
		return
	}
	defer upstream.Close()
	_ = clientConn.SetDeadline(time.Time{})
	tr.setDial(addr)
	tr.logger().Debug("盲转发已连接", "upstream", addr, "note", "非 mitm 端口，不做 TLS 剥离/SNI 替换")

	var wg sync.WaitGroup
	var up, down int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, br)
		up = n
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientConn, upstream)
		down = n
		closeWrite(clientConn)
	}()
	wg.Wait()
	tr.bytes = up + down
	tr.logger().Debug("盲转发字节统计", "sent", up, "recv", down)
}

// resolveOne maps a target (IP literal or hostname) to a single host:port.
func (s *Server) resolveOne(ctx context.Context, target, port string) (string, error) {
	if ip := rules.ParseIPLiteral(target); ip != nil {
		return rules.JoinHostPort(ip.String(), port), nil
	}
	ips, err := s.res.Lookup(ctx, target)
	if err != nil {
		return "", fmt.Errorf("解析 %s 失败: %w", target, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("解析 %s 无结果", target)
	}
	return rules.JoinHostPort(ips[0].String(), port), nil
}

func ruleDescription(r *rules.Rule) string {
	if r == nil {
		return "-"
	}
	return truncateURL(r.Raw)
}

// displaySNI renders an SNI for logs, making the "removed" case obvious.
func displaySNI(sni string) string {
	if sni == "" {
		return "<removed>"
	}
	return sni
}

func ipStrings(ips []net.IP) string {
	if len(ips) == 0 {
		return "-"
	}
	out := ""
	for i, ip := range ips {
		if i > 0 {
			out += ","
		}
		out += ip.String()
	}
	return out
}

func closeWrite(c net.Conn) {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.SetReadDeadline(time.Now())
}
