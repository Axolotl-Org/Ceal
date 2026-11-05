package proxy

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cealproxy/src/internal/rules"
)

var randomSeq atomic.Uint64

// readerWithRead is what net/http hands us after Hijack (bufio.ReadWriter).
type readerWithRead interface {
	Read(p []byte) (int, error)
}

// SplitHostPort normalizes a CONNECT target into host and port.
func SplitHostPort(hostport, defPort string) (string, string, error) {
	if hostport == "" {
		return "", "", errors.New("空主机")
	}
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host := rules.NormalizeHost(h)
		if host == "" {
			return "", "", errors.New("主机名无效")
		}
		return host, p, nil
	}
	host := rules.NormalizeHost(hostport)
	if host == "" {
		return "", "", errors.New("主机名无效")
	}
	return host, defPort, nil
}

func isUpgradeRequest(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Connection"), "upgrade") {
		return false
	}
	return r.Header.Get("Upgrade") != ""
}

// sanitizeProxyHeaders drops only proxy-specific headers so protocol upgrades
// (WebSocket) keep working.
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

// relayUpgrade bridges a 101 Switching Protocols response both ways.
func (s *Server) relayUpgrade(w http.ResponseWriter, resp *http.Response, tr *trace) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		tr.logger().Error("协议升级失败: 不支持 hijack")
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
		tr.logger().Warn("协议升级 hijack 失败", "err", err)
		return
	}
	defer clientConn.Close()

	back, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		tr.logger().Warn("协议升级失败: 上游不可双向读写")
		return
	}
	defer back.Close()

	_ = clientConn.SetDeadline(time.Time{})
	errc := make(chan error, 2)
	go func() {
		n, e := io.Copy(back, brw)
		tr.logger().Debug("协议升级: 客户端→上游结束", "bytes", n, "err", e)
		errc <- e
	}()
	go func() {
		n, e := io.Copy(clientConn, back)
		tr.logger().Debug("协议升级: 上游→客户端结束", "bytes", n, "err", e)
		errc <- e
	}()
	<-errc
}

// bufferedConn lets the TLS server see bytes already buffered by net/http's
// hijacked reader (a ClientHello can arrive together with the CONNECT).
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
