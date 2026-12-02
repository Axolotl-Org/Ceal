package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"sync/atomic"
	"time"

	"cealproxy/src/internal/rules"
)

// stackTrace captures the current goroutine stack for panic logs.
func stackTrace() string {
	buf := make([]byte, 16<<10)
	n := runtime.Stack(buf, false)
	return string(buf[:n])
}

// trace carries one request/connection's identity through the log lines so a
// single `grep id=<n>` shows the whole path of a request.
type trace struct {
	log    *slog.Logger
	id     uint64
	host   string
	port   string
	start  time.Time
	mode   string // "mitm" or "tunnel"
	rule   *rules.Rule
	sni    string
	dial   string
	status int
	bytes  int64
}

// nextTraceID hands out monotonically increasing connection ids.
var nextTraceID atomic.Uint64

func newTrace(log *slog.Logger, host, port, mode string) *trace {
	return &trace{
		log:   log,
		id:    nextTraceID.Add(1),
		host:  host,
		port:  port,
		mode:  mode,
		start: time.Now(),
	}
}

// logger returns a logger pre-tagged with the trace identity.
func (t *trace) logger() *slog.Logger {
	return t.log.With("id", t.id, "host", t.host, "mode", t.mode)
}

// ruleHit records which rule matched (or that none did).
func (t *trace) ruleHit(r *rules.Rule) {
	t.rule = r
	if r == nil {
		return
	}
	t.logger().Debug("命中规则", "rule", r.Raw, "sni", r.SNIDescription(), "target", r.TargetDescription())
}

// setSNI records the upstream server name actually sent.
func (t *trace) setSNI(sni string) { t.sni = sni }

// setDial records the upstream endpoint actually connected to.
func (t *trace) setDial(addr string) { t.dial = addr }

// ruleName renders the matched rule's first pattern, which is what a human
// usually wants when scanning logs.
func ruleName(r *rules.Rule) string {
	if r == nil || len(r.Patterns) == 0 {
		return "-"
	}
	return r.Patterns[0].Source
}

// firstNonEmptyStr returns the first non-empty value.
func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// done emits the summary line for this connection.
func (t *trace) done(err error) {
	elapsed := time.Since(t.start)
	attrs := []any{
		"id", t.id,
		"host", t.host,
		"mode", t.mode,
		"elapsed", elapsed.Round(time.Millisecond),
	}
	if t.dial != "" {
		attrs = append(attrs, "upstream", t.dial)
	}
	if t.sni != "" {
		attrs = append(attrs, "sni", t.sni)
	}
	if t.bytes > 0 {
		attrs = append(attrs, "bytes", t.bytes)
	}
	if t.status != 0 {
		attrs = append(attrs, "status", t.status)
	}
	if err != nil {
		attrs = append(attrs, "err", err.Error())
		t.logger().Warn("连接结束(异常)", attrs...)
		return
	}
	t.logger().Info("连接结束", attrs...)
}

// String is used by %v in ad-hoc debugging.
func (t *trace) String() string {
	return fmt.Sprintf("#%d %s:%s(%s)", t.id, t.host, t.port, t.mode)
}

// traceKey is the context key carrying the active trace to the dialers.
type traceKey struct{}

// withTrace attaches tr to ctx.
func withTrace(ctx context.Context, tr *trace) context.Context {
	return context.WithValue(ctx, traceKey{}, tr)
}

// traceFrom returns the trace stored in ctx, if any.
func traceFrom(ctx context.Context) *trace {
	if ctx == nil {
		return nil
	}
	tr, _ := ctx.Value(traceKey{}).(*trace)
	return tr
}

// recoverToLog converts a panic in a connection goroutine into a log entry with
// a stack trace instead of killing the process.
func recoverToLog(log *slog.Logger, where string, onPanic func()) {
	if r := recover(); r != nil {
		if onPanic != nil {
			onPanic()
		}
		log.Error("panic 已捕获", "where", where, "panic", fmt.Sprint(r), "stack", stackTrace())
	}
}
