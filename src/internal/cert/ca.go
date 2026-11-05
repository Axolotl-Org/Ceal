// Package cert generates and manages the local root CA used for TLS
// interception, plus the per-host leaf certificates.
package cert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// File layout inside the data directory. The CA lives in a single PEM file
// (certificate block first, private key block second) so users can copy or
// double-click exactly one file, while the private key never ends up in a
// separate artifact that could be shipped or exported by accident.
const (
	CAFile         = "cealproxy-ca.pem"
	legacyCertFile = "cealproxy-ca.crt" // pre-merge layout, migrated on load
	legacyKeyFile  = "cealproxy-ca.key"
	certOnlyFile   = "cealproxy-ca.crt" // key-less export for distribution
)

// CA owns the root certificate plus a cache of per-host leaf certificates.
type CA struct {
	Dir string

	Cert    *x509.Certificate
	CertPEM []byte // certificate-only PEM (import / distribute this)
	KeyPEM  []byte
	Key     crypto.Signer // root key, signs forged leaves
	LeafKey crypto.Signer // key shared by all forged leaves
	LeafType string

	// PEMPath is the single .pem file (cert + key); CertPath points at the
	// key-less export that users may safely copy to other machines.
	PEMPath string
	CertPath string

	mu    sync.Mutex
	cache map[string]cachedCert
}

type cachedCert struct {
	cert    *tls.Certificate
	expires time.Time
}

// LoadOrCreate loads <dir>/cealproxy-ca.pem, creating a fresh root when the
// file is missing or unreadable. A CA directory from an older build (separate
// .crt/.key pair) is migrated in place, and the previous file is kept as
// <name>.bak-<timestamp> so existing leaf certificates stay recoverable.
// logf receives human-readable progress lines.
func LoadOrCreate(dir, leafType string, logf func(string, ...any)) (*CA, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	ca := &CA{
		Dir:      dir,
		PEMPath:  filepath.Join(dir, CAFile),
		CertPath: filepath.Join(dir, certOnlyFile),
		cache:    map[string]cachedCert{},
		LeafType: leafType,
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}

	if raw, err := os.ReadFile(ca.PEMPath); err == nil {
		if err := ca.parse(raw); err == nil {
			return ca, nil
		} else {
			logf("现有根证书不可用(%v)，将重新生成", err)
		}
	} else if pemPath, perr := migrateLegacyPair(dir, ca.PEMPath); perr == nil {
		// Old build left a separate .crt/.key pair: merge them into the single
		// PEM layout, keeping the old files untouched as backup.
		if raw, err := os.ReadFile(pemPath); err == nil {
			if err := ca.parse(raw); err == nil {
				logf("已从旧版证书对迁移到 %s", CAFile)
				return ca, nil
			} else {
				logf("旧版根证书不可用(%v)，将重新生成", err)
			}
		}
	}

	if err := ca.generate(); err != nil {
		return nil, err
	}
	logf("已生成新的根证书: %s", ca.PEMPath)
	return ca, nil
}

// migrateLegacyPair merges <dir>/cealproxy-ca.crt + .key into the single-file
// layout and returns the new path. The legacy pair is renamed to
// .bak-<timestamp> (not deleted: old leaves may still be in browser caches).
func migrateLegacyPair(dir, pemPath string) (string, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, legacyCertFile))
	if err != nil {
		return "", err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, legacyKeyFile))
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", errors.New("旧版证书 PEM 无效")
	}
	merged := append(append([]byte{}, certPEM...), keyPEM...)
	if err := os.WriteFile(pemPath, merged, 0o600); err != nil {
		return "", err
	}
	stamp := time.Now().Format("20060102-150405")
	_ = os.Rename(filepath.Join(dir, legacyCertFile), filepath.Join(dir, legacyCertFile+".bak-"+stamp))
	_ = os.Rename(filepath.Join(dir, legacyKeyFile), filepath.Join(dir, legacyKeyFile+".bak-"+stamp))
	return pemPath, nil
}

// parse decodes the single PEM file (loop, not "first block only": the private
// key block sits after the certificate block). Both SEC1 "EC PRIVATE KEY" and
// PKCS#8 "PRIVATE KEY" are accepted; the key must belong to the certificate.
func (ca *CA) parse(raw []byte) error {
	var certPEM, keyPEM []byte
	rest := raw
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			certPEM = pem.EncodeToMemory(blk)
		case "EC PRIVATE KEY", "PRIVATE KEY", "RSA PRIVATE KEY":
			keyPEM = pem.EncodeToMemory(blk)
		}
	}
	if certPEM == nil {
		return errors.New("CA 证书 PEM 缺失")
	}
	if keyPEM == nil {
		return errors.New("CA 私钥 PEM 缺失")
	}
	cblk, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return err
	}
	if !cert.IsCA {
		return errors.New("该证书不是 CA")
	}
	kb, _ := pem.Decode(keyPEM)
	var key crypto.Signer
	switch kb.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err != nil {
			return err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return errors.New("不支持的 CA 私钥类型")
		}
		key = s
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(kb.Bytes)
		if err != nil {
			return err
		}
		key = k
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(kb.Bytes)
		if err != nil {
			return err
		}
		key = k
	default:
		return fmt.Errorf("不支持的私钥 PEM 类型 %q", kb.Type)
	}
	// The private key must belong to the certificate, otherwise forged leaves
	// would be signed with the wrong key.
	certPub, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return err
	}
	keyPub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	if !bytes.Equal(certPub, keyPub) {
		return errors.New("CA 证书与私钥不匹配")
	}
	ca.Cert, ca.CertPEM, ca.KeyPEM, ca.Key = cert, certPEM, keyPEM, key
	return ca.initLeafKey()
}

// generate creates a brand new root certificate (ECDSA P-256, 10 years). If a
// previous CA file exists it is renamed to .bak-<timestamp> first, never
// deleted outright.
func (ca *CA) generate() error {
	if _, err := os.Stat(ca.PEMPath); err == nil {
		backup := ca.PEMPath + ".bak-" + time.Now().Format("20060102-150405")
		if err := os.Rename(ca.PEMPath, backup); err != nil {
			return fmt.Errorf("备份旧根证书失败: %w", err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	skid, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         "CealProxy Local Root CA",
			Organization:       []string{"CealProxy"},
			OrganizationalUnit: []string{"Local TLS Interception"},
		},
		NotBefore:             now.Add(-time.Hour), // clock-skew headroom
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true, // leaves only, no intermediate CAs
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign |
			x509.KeyUsageDigitalSignature,
		SubjectKeyId: skid,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	ca.Cert = parsed
	ca.CertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ca.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	ca.Key = key
	if err := ca.writePEM(); err != nil {
		return err
	}
	return ca.initLeafKey()
}

// writePEM persists the single PEM file (certificate block first, private key
// block second) atomically, with 0600 so other local users cannot read the key.
func (ca *CA) writePEM() error {
	buf := bytes.NewBuffer(ca.CertPEM)
	buf.Write(ca.KeyPEM)
	return writeFileAtomic(ca.PEMPath, buf.Bytes())
}

func (ca *CA) initLeafKey() error {
	if strings.EqualFold(ca.LeafType, "rsa") {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		ca.LeafKey, ca.LeafType = k, "rsa"
		return nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ca.LeafKey, ca.LeafType = k, "ecdsa"
	return nil
}

// LeafCert returns a cached (or freshly minted) certificate for host.
func (ca *CA) LeafCert(host string) (*tls.Certificate, error) {
	host, err := NormalizeHost(host)
	if err != nil {
		return nil, err
	}
	ca.mu.Lock()
	if c, ok := ca.cache[host]; ok && time.Now().Before(c.expires) {
		ca.mu.Unlock()
		return c.cert, nil
	}
	ca.mu.Unlock()

	cert, expires, err := ca.issue(host)
	if err != nil {
		return nil, err
	}
	ca.mu.Lock()
	if len(ca.cache) > 4096 {
		for k, v := range ca.cache {
			if time.Now().After(v.expires) {
				delete(ca.cache, k)
			}
		}
	}
	ca.cache[host] = cachedCert{cert: cert, expires: expires}
	ca.mu.Unlock()
	return cert, nil
}

// NormalizeHost validates and lowercases a host for certificate issuance.
func NormalizeHost(host string) (string, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return "", errors.New("空主机名")
	}
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end > 0 {
			host = host[1:end]
		}
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if len(host) > 253 {
		return "", errors.New("主机名过长")
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_', r == ':':
		default:
			return "", fmt.Errorf("主机名含非法字符: %q", host)
		}
	}
	return host, nil
}

func (ca *CA) issue(host string) (*tls.Certificate, time.Time, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	notBefore := time.Now().Add(-time.Hour)
	notAfter := notBefore.Add(397 * 24 * time.Hour) // browser-accepted maximum
	cn := host
	if len(cn) > 64 {
		cn = cn[:64]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"CealProxy"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
	}
	// SAN must match the host type (IP vs DNS) or Chrome rejects the leaf.
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, ca.LeafKey.Public(), ca.Key)
	if err != nil {
		return nil, time.Time{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, err
	}
	// The chain must carry the CA certificate itself.
	return &tls.Certificate{
		Certificate: [][]byte{der, ca.Cert.Raw},
		PrivateKey:  ca.LeafKey,
		Leaf:        leaf,
	}, notAfter, nil
}

// RootPool returns a pool trusting only this CA.
func (ca *CA) RootPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		return nil, errors.New("CA 证书池构建失败")
	}
	return pool, nil
}

// SelfTest issues a leaf and verifies it against the root.
func (ca *CA) SelfTest() error {
	leaf, err := ca.LeafCert("selftest.cealproxy.local")
	if err != nil {
		return err
	}
	pool, err := ca.RootPool()
	if err != nil {
		return err
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		return err
	}
	_, err = parsed.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "selftest.cealproxy.local",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

// Export writes the certificate-only PEM and a DER .cer for other devices.
// The private key is never part of these files, so both are safe to copy.
func (ca *CA) Export(dir string) (pemPath, derPath string, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	pemPath = filepath.Join(dir, certOnlyFile)
	derPath = filepath.Join(dir, "cealproxy-ca.cer")
	if err := os.WriteFile(pemPath, ca.CertPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(derPath, ca.Cert.Raw, 0o644); err != nil {
		return "", "", err
	}
	return pemPath, derPath, nil
}

// Fingerprint256 renders the SHA-256 fingerprint users should verify when
// importing the root elsewhere.
func (ca *CA) Fingerprint256() string {
	sum := sha256.Sum256(ca.Cert.Raw)
	return formatFingerprint(sum[:])
}

// Fingerprint renders the SHA-1 fingerprint, matching what certutil /
// certmgr.msc show for the same certificate.
func (ca *CA) Fingerprint() string {
	sum := sha1.Sum(ca.Cert.Raw)
	return formatFingerprint(sum[:])
}

func formatFingerprint(sum []byte) string {
	var b strings.Builder
	for i, v := range sum {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%02X", v)
	}
	return b.String()
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum(der)
	return sum[:], nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	var lastErr error
	for i := 0; i < 5; i++ {
		if err := os.Rename(name, path); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return lastErr
}
