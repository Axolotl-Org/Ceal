package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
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

const (
	caCertFile = "cealproxy-ca.crt"
	caKeyFile  = "cealproxy-ca.key"
)

// CA owns the root certificate used for TLS interception plus a cache of
// per-host leaf certificates.
type CA struct {
	Dir      string
	Cert     *x509.Certificate
	CertPEM  []byte
	KeyPEM   []byte
	Key      crypto.Signer // root private key, signs forged leaf certificates
	LeafKey  crypto.Signer // key shared by all forged leaves
	LeafType string

	certPath string
	keyPath  string

	mu    sync.Mutex
	cache map[string]*cachedCert
	pool  *x509.CertPool // client-trust bundle: leaf chain verification helper
}

type cachedCert struct {
	cert    *tls.Certificate
	expires time.Time
}

// loadOrCreateCA loads <dir>/cealproxy-ca.{crt,key}, creating a fresh root when
// missing or unreadable.
func loadOrCreateCA(dir, leafType string, logf func(string, ...any)) (*CA, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	ca := &CA{
		Dir:      dir,
		certPath: filepath.Join(dir, caCertFile),
		keyPath:  filepath.Join(dir, caKeyFile),
		cache:    map[string]*cachedCert{},
		LeafType: leafType,
	}
	certPEM, errC := os.ReadFile(ca.certPath)
	keyPEM, errK := os.ReadFile(ca.keyPath)
	if errC == nil && errK == nil {
		if err := ca.parse(certPEM, keyPEM); err == nil {
			return ca, nil
		} else {
			logf("现有根证书不可用(%v)，将重新生成", err)
		}
	}
	if err := ca.generate(); err != nil {
		return nil, err
	}
	logf("已生成新的根证书: %s", ca.certPath)
	return ca, nil
}

func (ca *CA) parse(certPEM, keyPEM []byte) error {
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return errors.New("CA 证书 PEM 无效")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	if !cert.IsCA {
		return errors.New("该证书不是 CA")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return errors.New("CA 私钥 PEM 无效")
	}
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
	ca.Cert = cert
	ca.CertPEM = certPEM
	ca.KeyPEM = keyPEM
	ca.Key = key
	if err := ca.initLeafKey(); err != nil {
		return err
	}
	return nil
}

// generate creates a brand new root certificate (ECDSA P-256, 10 years).
func (ca *CA) generate() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := time.Now()
	skid, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         "CealProxy Local Root CA",
			Organization:       []string{"CealProxy"},
			OrganizationalUnit: []string{"Local TLS Interception"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign |
			x509.KeyUsageDigitalSignature,
		SubjectKeyId: skid,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	ca.Cert = cert
	ca.CertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ca.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	ca.Key = key
	if err := writeFileAtomic(ca.certPath, ca.CertPEM); err != nil {
		return err
	}
	if err := os.WriteFile(ca.keyPath, ca.KeyPEM, 0o600); err != nil {
		return err
	}
	return ca.initLeafKey()
}

func (ca *CA) initLeafKey() error {
	switch strings.ToLower(ca.LeafType) {
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		ca.LeafKey = k
		ca.LeafType = "rsa"
	default:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		ca.LeafKey = k
		ca.LeafType = "ecdsa"
	}
	return nil
}

// LeafCert returns a cached (or freshly minted) certificate for host.
func (ca *CA) LeafCert(host string) (*tls.Certificate, error) {
	host = normalizeHost(host)
	if host == "" {
		return nil, errors.New("空主机名")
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
	if len(ca.cache) > 4096 { // bound memory on long-running sessions
		for k, v := range ca.cache {
			if time.Now().After(v.expires) {
				delete(ca.cache, k)
			}
		}
	}
	ca.cache[host] = &cachedCert{cert: cert, expires: expires}
	ca.mu.Unlock()
	return cert, nil
}

func (ca *CA) issue(host string) (*tls.Certificate, time.Time, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	notBefore := time.Now().Add(-1 * time.Hour)
	notAfter := notBefore.Add(397 * 24 * time.Hour)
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
	tc := &tls.Certificate{
		Certificate: [][]byte{der, ca.Cert.Raw},
		PrivateKey:  ca.LeafKey,
		Leaf:        leaf,
	}
	return tc, notAfter, nil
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

// RootPool returns a pool trusting only this CA (used by self tests).
func (ca *CA) RootPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		return nil, errors.New("CA 证书池构建失败")
	}
	return pool, nil
}

// Export writes a PEM bundle and a DER .cer next to dir for other devices.
func (ca *CA) Export(dir string) (pemPath, derPath string, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	pemPath = filepath.Join(dir, "cealproxy-ca.crt")
	derPath = filepath.Join(dir, "cealproxy-ca.cer")
	if err := os.WriteFile(pemPath, ca.CertPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(derPath, ca.Cert.Raw, 0o644); err != nil {
		return "", "", err
	}
	return pemPath, derPath, nil
}
