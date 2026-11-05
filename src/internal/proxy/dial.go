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
	cands, err := s.candidates(ctx, host, port, rule, true)
	if err != nil {
		s.stats.UpErrors.Add(1)
		return nil, err
	}
	conn, err := s.dialFirst(ctx, network, cands, rule, host)
	if err != nil {
		s.stats.UpErrors.Add(1)
		return nil, err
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
		raw, err := d.DialContext(ctx, network, c.addr)
		if err != nil {
			lastErr = fmt.Errorf("连接 %s 失败: %w", c.addr, err)
			continue
		}
		if !c.useTLS {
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
			lastErr = fmt.Errorf("TLS 握手失败 (SNI=%q, 目标=%s): %w", c.sni, c.addr, err)
			continue
		}
		if c.sni != host {
			s.stats.SNIReplaced.Add(1)
			s.log.Debug("上游 SNI 已替换", "host", host, "sni", c.sni, "addr", c.addr)
		}
		if c.fallback {
			s.log.Warn("规则目标不可达，已回退到真实 DNS", "host", host, "addr", c.addr, "rule", ruleDescription(rule))
		} else if i > 0 {
			s.log.Debug("使用备用地址", "host", host, "addr", c.addr)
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
	}

	if ip := rules.ParseIPLiteral(target); ip != nil {
		add(rules.JoinHostPort(ip.String(), port), ruleSNI, false)
	} else {
		ips, err := s.res.Lookup(ctx, target)
		if err != nil && (rule == nil || !s.cfg.FallbackToDNS) {
			return nil, fmt.Errorf("解析 %s 失败: %w", target, err)
		}
		for _, ip := range ips {
			add(rules.JoinHostPort(ip.String(), port), ruleSNI, false)
		}
	}
	if len(out) == 0 && (rule == nil || !s.cfg.FallbackToDNS) {
		return nil, fmt.Errorf("解析 %s 无结果", target)
	}

	// Fallback: real DNS for the original host, keeping the original SNI.
	if rule != nil && s.cfg.FallbackToDNS && target != host {
		if ips, err := s.res.Lookup(ctx, host); err == nil {
			for _, ip := range ips {
				add(rules.JoinHostPort(ip.String(), port), host, true)
			}
		}
	}
	return out, nil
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
func (s *Server) blindTunnel(clientConn net.Conn, br readerWithRead, host, port string) {
	defer clientConn.Close()
	rule := s.rules.Current().Match(host, s.cfg.RuleMode)
	if rule != nil {
		s.stats.RuleHit.Add(1)
	} else {
		s.stats.RuleMiss.Add(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.DialTimeout())
	defer cancel()
	dialTarget := host
	if rule != nil && rule.Target != "" {
		dialTarget = rule.Target
	}
	addr, err := s.resolveOne(ctx, dialTarget, port)
	if err != nil {
		s.log.Warn("隧道解析失败", "host", host, "err", err)
		return
	}
	d := &net.Dialer{Timeout: s.cfg.DialTimeout(), KeepAlive: 30 * time.Second}
	upstream, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		s.log.Warn("隧道连接失败", "target", addr, "err", err)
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
	return r.Raw
}

func closeWrite(c net.Conn) {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.SetReadDeadline(time.Now())
}
