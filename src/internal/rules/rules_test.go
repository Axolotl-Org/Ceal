package rules

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"sync/atomic"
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
		if got := WildcardMatch(c.pattern, c.host); got != c.want {
			t.Errorf("WildcardMatch(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestPatternExcludeAndComment(t *testing.T) {
	p, ok := CompilePattern("*.yahoo.com^*.media.yahoo.com")
	if !ok {
		t.Fatal("pattern should compile")
	}
	if !p.Matches("www.yahoo.com") {
		t.Error("www.yahoo.com should match")
	}
	if p.Matches("a.media.yahoo.com") {
		t.Error("excluded host must not match")
	}
	if _, ok := CompilePattern("^disabled.example"); ok {
		t.Error("^ prefixed pattern must be dropped")
	}
}

func TestRuleFlagsAndOrder(t *testing.T) {
	data := []byte(`[
	  [["#browser-only.test"],"a.example","1.1.1.1"],
	  [["$global-only.test"],"b.example","2.2.2.2"],
	  [["*.test"],"c.example","3.3.3.3"]
	]`)
	set, err := Parse(data, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if r := set.Match("browser-only.test", ModeBrowser); r == nil || *r.SNI != "a.example" {
		t.Errorf("browser mode should honour # rules, got %+v", r)
	}
	if r := set.Match("browser-only.test", ModeGlobal); r == nil || *r.SNI != "c.example" {
		t.Errorf("global mode must skip # rules and fall through, got %+v", r)
	}
	if r := set.Match("global-only.test", ModeGlobal); r == nil || *r.SNI != "b.example" {
		t.Errorf("global mode should honour $ rules, got %+v", r)
	}
	if r := set.Match("global-only.test", ModeBrowser); r == nil || *r.SNI != "c.example" {
		t.Errorf("browser mode must skip $ rules and fall through, got %+v", r)
	}
	if r := set.Match("sub.test", ModeAll); r == nil || *r.SNI != "c.example" {
		t.Errorf("all mode should match the catch-all, got %+v", r)
	}
}

func TestParseRealRules(t *testing.T) {
	set, err := Parse(Embedded, "embedded")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) < 100 {
		t.Fatalf("expected many rules, got %d", len(set.Rules))
	}
	if r := set.Match("www.google.com", ModeBrowser); r == nil || r.SNI == nil || *r.SNI != "g.cn" {
		t.Errorf("www.google.com should spoof SNI to g.cn, got %+v", r)
	}
	if r := set.Match("images.prismic.io", ModeBrowser); r == nil || *r.SNI != "imgix.net" || r.Target != "151.101.78.208" {
		t.Errorf("images.prismic.io rule mismatch: %+v", r)
	}
	if set.Match("example.com", ModeBrowser) != nil {
		t.Error("example.com should not match any rule")
	}
	if r := set.Match("lists.wikimedia.org", ModeBrowser); r != nil {
		t.Errorf("lists.wikimedia.org is excluded from the wikipedia rule, got %+v", r)
	}
}

func TestParseLenient(t *testing.T) {
	data := []byte(`// comment
	[
	  [["a.test"],"x.test","1.1.1.1"], /* block */
	  [["b.test"],null,"2.2.2.2"],
	]`)
	set, err := Parse(data, "inline")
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

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"Example.COM":       "example.com",
		"example.com:443":   "example.com",
		"example.com.":      "example.com",
		"[::1]:443":         "::1",
		"user@example.com":  "user@example.com", // not a host form we port-split
		"  spaced.example ": "spaced.example",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMirrorURLs(t *testing.T) {
	in := "https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json"
	got := MirrorURLs(in)
	if len(got) < 2 {
		t.Fatalf("expected mirrors, got %v", got)
	}
	if got[0] != in {
		t.Errorf("original URL must stay first, got %v", got)
	}
	if out := MirrorURLs("https://example.com/rules.json"); len(out) != 1 {
		t.Errorf("non-jsdelivr URL should not be mirrored, got %v", out)
	}
}

func TestStoreBootstrapFallsBackToEmbedded(t *testing.T) {
	dir := t.TempDir()
	s := NewStore("http://127.0.0.1:1/none.json", filepath.Join(dir, "missing.json"), nil)
	if err := s.Bootstrap(); err != nil {
		t.Fatalf("bootstrap should fall back to embedded rules: %v", err)
	}
	if s.Current() == nil || len(s.Current().Rules) < 100 {
		t.Fatal("embedded rules not loaded")
	}
	// A corrupt cache file must not poison startup.
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore("http://127.0.0.1:1/none.json", filepath.Join(dir, "broken.json"), nil)
	if err := s2.Bootstrap(); err != nil {
		t.Fatalf("bootstrap should survive a corrupt cache: %v", err)
	}
}

func TestDoHQueryBuildAndParse(t *testing.T) {
	wire, err := buildQuery("example.com", dnsTypeA)
	if err != nil {
		t.Fatalf("buildQuery: %v", err)
	}
	if len(wire) < 17 {
		t.Fatalf("query too short: %d bytes", len(wire))
	}
	// The wire query must end with class IN and type A.
	if wire[len(wire)-2] != 0 || wire[len(wire)-1] != byte(dnsTypeA) {
		t.Fatalf("query tail wrong: %v", wire[len(wire)-4:])
	}

	// A minimal valid answer: header, question (qname "example.com" is long
	// enough to avoid compression pointers), one A record 93.184.216.34.
	name := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	msg := []byte{
		0, 1, 0, 0, // id, flags
		0, 1, 0, 1, 0, 0, 0, 0, // qd=1, an=1
	}
	msg = append(msg, name...)
	msg = append(msg, 0, 1, 0, 1)        // type A, class IN
	msg = append(msg, 0xc0, 0x0c)        // answer name: pointer to qname (offset 12)
	msg = append(msg, 0, 1, 0, 1)        // type A, class IN
	msg = append(msg, 0, 0, 0, 60, 0, 4) // ttl, rdlen=4
	msg = append(msg, 93, 184, 216, 34)  // A record
	ips, err := parseAnswer(msg, dnsTypeA)
	if err != nil {
		t.Fatalf("parseAnswer: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("parsed %v, want [93.184.216.34]", ips)
	}
}

func TestDoHLookupUsesOverrideEndpoint(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		// Build a wire answer for whatever query arrived.
		qname, qtype, err := decodeQuestion(body)
		if err != nil {
			t.Errorf("decodeQuestion: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = qname
		wire := buildAnswer(qname, qtype, []byte{127, 0, 0, 1})
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(wire)
	}))
	defer srv.Close()

	res := NewResolver(nil, time.Minute)
	res.SetDoH(srv.URL)
	// Trust the test server's self-signed certificate.
	dohHTTP.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	defer func() { dohHTTP.Transport.(*http.Transport).TLSClientConfig = nil }()
	ips, err := res.LookupDoH(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("LookupDoH: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "127.0.0.1" {
		t.Fatalf("got %v, want [127.0.0.1]", ips)
	}
	// Cached second call must not hit the (now closed) server.
	srv.Close()
	ips2, err := res.LookupDoH(context.Background(), "example.test")
	if err != nil || len(ips2) != 1 {
		t.Fatalf("cached lookup failed: %v %v", ips2, err)
	}
}

// TestDoHPrefersAAAA checks the IPv6-first ordering: a host publishing both
// families must come back AAAA-first, an IPv4-only host must still resolve.
func TestDoHPrefersAAAA(t *testing.T) {
	var sawAAAA atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		qname, qtype, err := decodeQuestion(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		switch qtype {
		case dnsTypeAAAA:
			sawAAAA.Store(true)
			// Two AAAA records.
			hdr := []byte{0, 0, 0x80, 0, 0, 1, 0, 2, 0, 0, 0, 0}
			out := append(hdr, encodeName(qname)...)
			out = append(out, 0, 28, 0, 1) // question AAAA IN
			for _, ip := range [][]byte{
				{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
				{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
			} {
				out = append(out, 0xc0, 0x0c)                     // name pointer
				out = append(out, 0, 28, 0, 1)                    // AAAA IN
				out = append(out, 0, 0, 0, 60, 0, 16)             // TTL, rdlen
				out = append(out, ip...)
			}
			w.Write(out)
		case dnsTypeA:
			// No A records: the answer is authoritative-empty.
			hdr := []byte{0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0}
			out := append(hdr, encodeName(qname)...)
			out = append(out, 0, 1, 0, 1)
			w.Write(out)
		}
	}))
	defer srv.Close()

	res := NewResolver(nil, time.Minute)
	res.SetDoH(srv.URL)
	dohHTTP.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	defer func() { dohHTTP.Transport.(*http.Transport).TLSClientConfig = nil }()

	ips, err := res.LookupDoH(context.Background(), "v6only.test")
	if err != nil {
		t.Fatalf("LookupDoH: %v", err)
	}
	if !sawAAAA.Load() {
		t.Error("AAAA query never issued")
	}
	if len(ips) != 2 || ips[0].To4() != nil || ips[1].To4() != nil {
		t.Fatalf("expected two IPv6 addresses first, got %v", ips)
	}
	if v4 := ips[0].String(); v4 != "2001:db8::1" {
		t.Errorf("first address = %s, want 2001:db8::1", v4)
	}
}

func TestPreferIPv6OrdersFamilies(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("1.2.3.4"),
		net.ParseIP("2001:db8::1"),
		net.ParseIP("5.6.7.8"),
		net.ParseIP("2001:db8::2"),
	}
	preferIPv6(ips)
	want := []string{"2001:db8::1", "2001:db8::2", "1.2.3.4", "5.6.7.8"}
	for i, w := range want {
		if ips[i].String() != w {
			t.Fatalf("position %d = %s, want %s", i, ips[i], w)
		}
	}
}

func TestSetDoHValidation(t *testing.T) {
	res := NewResolver(nil, time.Minute)
	res.SetDoH("")
	if !res.DoHEnabled() {
		t.Error("empty endpoint should enable the default DoH resolver")
	}
	res.SetDoH("http://insecure.example/dns-query")
	if res.DoHEnabled() {
		t.Error("non-https endpoint must be rejected")
	}
	res.SetDoH("none")
	if res.DoHEnabled() {
		t.Error("'none' must disable DoH")
	}
}

// decodeQuestion extracts the qname and qtype from a wire query.
func decodeQuestion(msg []byte) (string, uint16, error) {
	if len(msg) < 13 {
		return "", 0, errors.New("too short")
	}
	off := 12
	var sb strings.Builder
	for {
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if off+1+l > len(msg) {
			return "", 0, errors.New("truncated name")
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[off+1 : off+1+l])
		off += 1 + l
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	return sb.String(), qtype, nil
}

// buildAnswer crafts a single-record DNS response for the given query.
func buildAnswer(qname string, qtype uint16, rdata []byte) []byte {
	// Header: id echoed, flags, qd=1, an=1.
	hdr := []byte{0, 0, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0}
	out := append(hdr, encodeName(qname)...)
	out = append(out, byte(qtype>>8), byte(qtype), 0, 1) // question
	out = append(out, 0xc0, 0x0c)                        // answer name: pointer to qname
	out = append(out, byte(qtype>>8), byte(qtype), 0, 1)
	out = append(out, 0, 0, 0, 60) // TTL
	out = append(out, byte(len(rdata)>>8), byte(len(rdata)))
	out = append(out, rdata...)
	return out
}

// encodeName encodes a dotted domain name into DNS label format.
func encodeName(name string) []byte {
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}
