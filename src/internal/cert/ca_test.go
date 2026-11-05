package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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

func TestCAFileIsSinglePEMWithKey(t *testing.T) {
	ca := newTestCA(t)
	raw, err := os.ReadFile(ca.PEMPath)
	if err != nil {
		t.Fatal(err)
	}
	var sawCert, sawKey bool
	rest := raw
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			sawCert = true
		case "PRIVATE KEY", "EC PRIVATE KEY":
			sawKey = true
		}
	}
	if !sawCert || !sawKey {
		t.Errorf("CA PEM must contain certificate and key blocks, got cert=%v key=%v", sawCert, sawKey)
	}
}

func TestCAFilePermissionsArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 不提供 POSIX 权限位；0600 由 os.WriteFile 请求，实际隔离依赖用户 profile 的 ACL")
	}
	ca := newTestCA(t)
	st, err := os.Stat(ca.PEMPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("CA PEM permissions = %v, want 0600", st.Mode().Perm())
	}
}

func TestLegacyPairIsMigratedWithBackup(t *testing.T) {
	dir := t.TempDir()

	// Build an "old-style" CA pair.
	old, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	legacyFP := old.Fingerprint()

	// Simulate the old layout: separate .crt/.key, no .pem.
	certPEM, keyPEM := old.CertPEM, old.KeyPEM
	_ = os.Remove(filepath.Join(dir, CAFile))
	if err := os.WriteFile(filepath.Join(dir, legacyCertFile), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, legacyKeyFile), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	ca, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatalf("legacy pair should be migrated, not regenerated: %v", err)
	}
	if ca.Fingerprint() != legacyFP {
		t.Error("migration must keep the original root certificate")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, legacyCertFile+".bak-*"))
	if len(matches) != 1 {
		t.Errorf("legacy .crt should be kept as exactly one .bak-<ts> backup, found %v", matches)
	}
	matches, _ = filepath.Glob(filepath.Join(dir, legacyKeyFile+".bak-*"))
	if len(matches) != 1 {
		t.Errorf("legacy .key should be kept as exactly one .bak-<ts> backup, found %v", matches)
	}
}

func TestRegenerationBacksUpOldCA(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	oldFP := ca.Fingerprint()

	// Corrupt the CA file so the next load regenerates.
	if err := os.WriteFile(filepath.Join(dir, CAFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca2, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatalf("corrupt CA should trigger regeneration: %v", err)
	}
	if ca2.Fingerprint() == oldFP {
		t.Error("corrupt CA should have been replaced with a fresh root")
	}
	if err := ca2.SelfTest(); err != nil {
		t.Errorf("regenerated CA should pass self test: %v", err)
	}
	// Even a corrupt file is renamed to .bak-<ts>, never deleted outright.
	matches, _ := filepath.Glob(filepath.Join(dir, CAFile+".bak-*"))
	if len(matches) != 1 {
		t.Errorf("the replaced CA file must be kept as exactly one .bak-<ts> backup, found %v", matches)
	}
}

func TestOverwriteBacksUpUsableCA(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	oldFP := ca.Fingerprint()

	// A still-valid CA file present at generation time (e.g. the "generate
	// with force" flow) must be preserved as .bak-<ts>, never deleted: old
	// leaves signed by it may still live in browser caches.
	ca2, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if ca2.Fingerprint() != oldFP {
		t.Fatal("reloading must reuse the same root; test precondition broken")
	}
	// Drop the in-memory CA and regenerate over the existing file.
	fresh := &CA{
		Dir:      dir,
		PEMPath:  filepath.Join(dir, CAFile),
		CertPath: filepath.Join(dir, certOnlyFile),
		LeafType: "ecdsa",
	}
	if err := fresh.generate(); err != nil {
		t.Fatalf("regenerate over existing file: %v", err)
	}
	if fresh.Fingerprint() == oldFP {
		t.Error("generate must mint a new root, not silently reload")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, CAFile+".bak-*"))
	if len(matches) != 1 {
		t.Errorf("previous CA must be kept as exactly one .bak-<ts> backup, found %v", matches)
	}
	// The backup must be a loadable CA (that is the whole point of keeping it).
	bak, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bak), "PRIVATE KEY") {
		t.Errorf("backup should be the full CA PEM (cert + key): %s", matches[0])
	}
}

func TestFingerprint256(t *testing.T) {
	ca := newTestCA(t)
	fp := ca.Fingerprint256()
	parts := strings.Fields(fp)
	if len(parts) != 32 {
		t.Fatalf("SHA-256 fingerprint should have 32 bytes, got %d", len(parts))
	}
	for _, p := range parts {
		if len(p) != 2 {
			t.Fatalf("fingerprint byte %q is not two hex digits", p)
		}
	}
	if again := ca.Fingerprint256(); again != fp {
		t.Error("fingerprint is not stable")
	}
}

func TestExportOmitsPrivateKey(t *testing.T) {
	ca := newTestCA(t)
	out := t.TempDir()
	pemPath, derPath, err := ca.Export(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{pemPath, derPath} {
		st, err := os.Stat(p)
		if err != nil || st.Size() == 0 {
			t.Fatalf("exported file missing: %s", p)
		}
		raw, _ := os.ReadFile(p)
		if strings.Contains(string(raw), "PRIVATE KEY") {
			t.Errorf("exported file %s must not contain the private key", p)
		}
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
	// The served chain must include the root itself.
	if len(leaf.Certificate) != 2 {
		t.Errorf("leaf chain should be [leaf, root], got %d entries", len(leaf.Certificate))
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

// TestParseAcceptsSEC1Key keeps the SEC1 round-trip covered: the skill layout
// (EC PRIVATE KEY after the certificate block) must stay loadable even though
// fresh roots are written as PKCS#8.
func TestParseAcceptsSEC1Key(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := randomSerial()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "CealProxy Test Root CA",
			Organization: []string{"CealProxy"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, CAFile), []byte(buf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadOrCreate(dir, "ecdsa", func(string, ...any) {})
	if err != nil {
		t.Fatalf("SEC1 CA should load: %v", err)
	}
	if err := ca.SelfTest(); err != nil {
		t.Errorf("self test: %v", err)
	}
}

func TestMaxPathLenZero(t *testing.T) {
	ca := newTestCA(t)
	if !ca.Cert.MaxPathLenZero || ca.Cert.MaxPathLen != 0 {
		t.Errorf("root must forbid intermediate CAs: MaxPathLen=%d MaxPathLenZero=%v",
			ca.Cert.MaxPathLen, ca.Cert.MaxPathLenZero)
	}
}
