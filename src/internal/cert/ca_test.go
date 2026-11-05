package cert

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func newTestCA(t *testing.T) *CA {
	t.Helper()
	ca, err := LoadOrCreate(t.TempDir(), "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestGenerateAndReload(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	fp := ca.Fingerprint()

	// Reloading must reuse the same root instead of minting a new one.
	again, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint() != fp {
		t.Error("reload generated a different root certificate")
	}
	if again.Cert.Subject.CommonName != "CealProxy Local Root CA" {
		t.Errorf("unexpected CN: %s", again.Cert.Subject.CommonName)
	}
	if !again.Cert.IsCA {
		t.Error("root certificate must have IsCA set")
	}
}

func TestCorruptRootIsRegenerated(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, KeyFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatalf("corrupt key should trigger regeneration: %v", err)
	}
	if err := ca.SelfTest(); err != nil {
		t.Errorf("regenerated CA should pass self test: %v", err)
	}
}

func TestLeafCertVerifiesAgainstRoot(t *testing.T) {
	ca := newTestCA(t)
	if err := ca.SelfTest(); err != nil {
		t.Fatalf("self test: %v", err)
	}
	leaf, err := ca.LeafCert("example.com")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.DNSNames) != 1 || parsed.DNSNames[0] != "example.com" {
		t.Errorf("leaf SAN mismatch: %v", parsed.DNSNames)
	}
	// Browsers reject leaf validity beyond 398 days.
	if parsed.NotAfter.Sub(parsed.NotBefore) > 398*24*60*60*1e9 {
		t.Error("leaf validity exceeds the browser-accepted maximum")
	}
}

func TestLeafCertCached(t *testing.T) {
	ca := newTestCA(t)
	a, err := ca.LeafCert("cache.example")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.LeafCert("cache.example")
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Error("expected the same cached leaf certificate instance")
	}
}

func TestLeafCertForIP(t *testing.T) {
	ca := newTestCA(t)
	leaf, err := ca.LeafCert("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(leaf.Certificate[0])
	if len(parsed.IPAddresses) != 1 || !parsed.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("IP SAN missing: %v", parsed.IPAddresses)
	}
}

func TestRejectBadHost(t *testing.T) {
	ca := newTestCA(t)
	for _, host := range []string{"", "bad host", "host/../x"} {
		if _, err := ca.LeafCert(host); err == nil {
			t.Errorf("expected error for host %q", host)
		}
	}
}

func TestTLSHandshakeWithForgedLeaf(t *testing.T) {
	ca := newTestCA(t)
	leaf, err := ca.LeafCert("handshake.example")
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &tls.Config{Certificates: []tls.Certificate{*leaf}}
	cliCfg := &tls.Config{ServerName: "handshake.example"}
	pool, err := ca.RootPool()
	if err != nil {
		t.Fatal(err)
	}
	cliCfg.RootCAs = pool

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_ = tls.Server(server, srvCfg).Handshake()
	}()
	if err := tls.Client(client, cliCfg).Handshake(); err != nil {
		t.Fatalf("client rejected the forged certificate: %v", err)
	}
}

func TestExport(t *testing.T) {
	ca := newTestCA(t)
	out := t.TempDir()
	pemPath, derPath, err := ca.Export(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{pemPath, derPath} {
		st, err := os.Stat(p)
		if err != nil || st.Size() == 0 {
			t.Errorf("exported file missing: %s", p)
		}
	}
}
