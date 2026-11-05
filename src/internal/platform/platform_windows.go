//go:build windows

package platform

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"cealproxy/src/internal/cert"
)

var (
	modCrypt32 = syscall.NewLazyDLL("crypt32.dll")
	modAdvapi  = syscall.NewLazyDLL("advapi32.dll")
	modWininet = syscall.NewLazyDLL("wininet.dll")
	modKernel  = syscall.NewLazyDLL("kernel32.dll")

	procCertOpenStore                    = modCrypt32.NewProc("CertOpenStore")
	procCertAddEncodedCertificateToStore = modCrypt32.NewProc("CertAddEncodedCertificateToStore")
	procCertCloseStore                   = modCrypt32.NewProc("CertCloseStore")
	procCertFindCertificateInStore       = modCrypt32.NewProc("CertFindCertificateInStore")
	procCertFreeCertificateContext       = modCrypt32.NewProc("CertFreeCertificateContext")
	procCertDeleteCertificateFromStore   = modCrypt32.NewProc("CertDeleteCertificateFromStore")

	procRegCreateKeyExW   = modAdvapi.NewProc("RegCreateKeyExW")
	procRegSetValueExW    = modAdvapi.NewProc("RegSetValueExW")
	procRegQueryValueExW  = modAdvapi.NewProc("RegQueryValueExW")
	procInternetSetOption = modWininet.NewProc("InternetSetOptionW")

	procCreateMutexW = modKernel.NewProc("CreateMutexW")
	procCloseHandle  = modKernel.NewProc("CloseHandle")
)

const (
	certStoreProvSystemW       = 10
	certSystemStoreCurrentUser = 0x00010000
	certStoreOpenExistingFlag  = 0x00008000
	certStoreReadWrite         = 0x00000002
	certEncodingX509Asn        = 1
	certFindSha1Hash           = 0x00010000
	certFindExisting           = 0x000d0000 // exact encoded-certificate match
	certStoreAddReplaceExisting = 3         // idempotent re-import

	hkeyCurrentUser = 0x80000001
	keyQueryValue   = 0x0001
	keySetValue     = 0x0002
	regSZ           = 1
	regDWORD        = 4

	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

const regPathInternetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var certStoreRootName, _ = syscall.UTF16PtrFromString("ROOT")

// ---------------------------------------------------------------- trust store

type defaultTrustStore struct{}

// Trusted reports whether the root certificate is in the user's Root store.
// "Not found" is a normal answer (false, nil), not an error.
func (defaultTrustStore) Trusted(ca *cert.CA) bool {
	h, err := openRootStore(false)
	if err != nil {
		// Store enumeration can be blocked by sandboxing; fall back to a
		// hidden certutil listing whose output is ASCII-safe to scan.
		return trustedViaCertutil(ca)
	}
	defer closeStore(h)
	return findCert(h, ca.Cert.Raw) != 0
}

// Install adds the root certificate to the **current user** Root store. No
// LocalMachine access is attempted, so the whole path stays admin-free.
// CryptoAPI is tried first (no console output to parse); the key-less export
// written via ca.Export doubles as both the certutil/PowerShell input and the
// file users can double-click for the manual route.
func (defaultTrustStore) Install(ca *cert.CA) error {
	if (defaultTrustStore{}).Trusted(ca) {
		return nil // already trusted: idempotent no-op
	}
	var errs []string

	// 1) Direct CryptoAPI write into the user's Root store.
	if h, err := openRootStore(true); err == nil {
		der := ca.Cert.Raw
		var added uintptr
		r, _, _ := procCertAddEncodedCertificateToStore.Call(
			uintptr(h), uintptr(certEncodingX509Asn),
			uintptr(unsafe.Pointer(&der[0])), uintptr(len(der)),
			uintptr(certStoreAddReplaceExisting),
			uintptr(unsafe.Pointer(&added)),
		)
		if added != 0 {
			_, _, _ = procCertFreeCertificateContext.Call(added)
		}
		closeStore(h)
		if r != 0 && waitForTrust(ca, 3*time.Second) {
			return nil
		}
		if r == 0 {
			errs = append(errs, "CryptoAPI 导入被拒绝")
		}
	} else {
		errs = append(errs, err.Error())
	}

	// 2) Hidden certutil against the current-user store.
	if _, derPath, err := ca.Export(ca.Dir); err == nil {
		out, cerr := runHidden("certutil", "-f", "-addstore", "-user", "Root", derPath)
		if cerr == nil && waitForTrust(ca, 3*time.Second) {
			return nil
		}
		errs = append(errs, "certutil: "+firstLine(out, cerr))
	} else {
		errs = append(errs, err.Error())
	}

	// 3) .NET X509Store, same user store, as the last automatic attempt.
	if _, derPath, err := ca.Export(ca.Dir); err == nil {
		script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('%s')
$s = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','CurrentUser')
$s.Open('ReadWrite')
try { $s.Add($c) } finally { $s.Close() }
`, strings.ReplaceAll(derPath, `'`, `''`))
		out, perr := runHidden("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
		if perr == nil && waitForTrust(ca, 3*time.Second) {
			return nil
		}
		errs = append(errs, "powershell: "+firstLine(out, perr))
	}

	return fmt.Errorf("无法安装根证书（可能是权限或安全策略限制）:\n    %s\n    请手动双击 %s 并选择「安装证书 → 当前用户 → 受信任的根证书颁发机构」，或执行:\n    certutil -addstore -user Root %s",
		strings.Join(errs, "\n    "), ca.CertPath, ca.CertPath)
}

// Uninstall removes the root certificate from the user's Root store.
func (defaultTrustStore) Uninstall(ca *cert.CA) error {
	if !(defaultTrustStore{}).Trusted(ca) {
		return nil // not installed: nothing to do
	}
	removed := false
	if h, err := openRootStore(true); err == nil {
		// CertDeleteCertificateFromStore frees the context on success, so the
		// loop re-finds the next matching certificate until none is left.
		for {
			ctx := findCertExisting(h, ca.Cert.Raw)
			if ctx == 0 {
				break
			}
			r, _, _ := procCertDeleteCertificateFromStore.Call(ctx)
			if r == 0 {
				// Deletion refused (e.g. read-only handle): free what we hold.
				_, _, _ = procCertFreeCertificateContext.Call(ctx)
				break
			}
			removed = true
		}
		closeStore(h)
	}
	if removed && !(defaultTrustStore{}).Trusted(ca) {
		return nil
	}
	// Fallback / verification path: hidden certutil with the SHA-1 thumbprint.
	thumb := strings.ReplaceAll(ca.Fingerprint(), " ", "")
	if out, err := runHidden("certutil", "-f", "-delstore", "-user", "Root", thumb); err != nil {
		return fmt.Errorf("移除根证书失败: %v\n%s\n请手动在 certmgr.msc → 受信任的根证书颁发机构 中删除",
			err, truncate(strings.TrimSpace(cleanConsole(out)), 300))
	}
	return nil
}

func openRootStore(write bool) (syscall.Handle, error) {
	flags := uintptr(certSystemStoreCurrentUser | certStoreOpenExistingFlag)
	if write {
		flags |= certStoreReadWrite
	}
	h, _, err := procCertOpenStore.Call(
		uintptr(certStoreProvSystemW), 0, 0, flags,
		uintptr(unsafe.Pointer(certStoreRootName)),
	)
	if h == 0 {
		return 0, fmt.Errorf("打开根证书存储失败: %v", err)
	}
	return syscall.Handle(h), nil
}

func closeStore(h syscall.Handle) {
	if h != 0 {
		_, _, _ = procCertCloseStore.Call(uintptr(h), 0)
	}
}

type cryptDataBlob struct {
	cbData uint32
	pbData *byte
}

// findCertExisting locates the exact encoded certificate (CERT_FIND_EXISTING),
// which is stricter than a SHA-1 hash lookup.
func findCertExisting(store syscall.Handle, der []byte) uintptr {
	if len(der) == 0 {
		return 0
	}
	blob := cryptDataBlob{cbData: uint32(len(der)), pbData: &der[0]}
	ctx, _, _ := procCertFindCertificateInStore.Call(
		uintptr(store), uintptr(certEncodingX509Asn), 0,
		uintptr(certFindExisting), uintptr(unsafe.Pointer(&blob)), 0,
	)
	return ctx
}

func findCert(store syscall.Handle, der []byte) uintptr {
	if len(der) == 0 {
		return 0
	}
	blob := cryptDataBlob{cbData: uint32(len(der)), pbData: &der[0]}
	ctx, _, _ := procCertFindCertificateInStore.Call(
		uintptr(store), uintptr(certEncodingX509Asn), 0,
		uintptr(certFindSha1Hash), uintptr(unsafe.Pointer(&blob)), 0,
	)
	return ctx
}

func trustedViaCertutil(ca *cert.CA) bool {
	out, err := runHidden("certutil", "-user", "-store", "Root")
	if err != nil {
		return false
	}
	needle := strings.ReplaceAll(ca.Fingerprint(), " ", "")
	norm := strings.ToUpper(string(out))
	for _, c := range []string{" ", "\r", "\n", "\t"} {
		norm = strings.ReplaceAll(norm, c, "")
	}
	return strings.Contains(norm, needle)
}

func waitForTrust(ca *cert.CA, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if (defaultTrustStore{}).Trusted(ca) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ---------------------------------------------------------------- system proxy

type defaultSystemProxy struct{}

func (defaultSystemProxy) Supported() bool { return true }

func (defaultSystemProxy) Current() (ProxySetting, error) {
	var out ProxySetting
	k, err := openRegKey(regPathInternetSettings)
	if err != nil {
		return out, err
	}
	defer k.close()
	if v, ok := k.getDWORD("ProxyEnable"); ok {
		out.Enabled = v != 0
	}
	out.Server, _ = k.getString("ProxyServer")
	out.Bypass, _ = k.getString("ProxyOverride")
	return out, nil
}

func (defaultSystemProxy) Enable(addr, bypass string) error {
	k, err := openRegKey(regPathInternetSettings)
	if err != nil {
		return err
	}
	defer k.close()
	if bypass == "" {
		bypass = "<local>;localhost;127.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*"
	}
	if err := k.setString("ProxyServer", addr); err != nil {
		return err
	}
	if err := k.setString("ProxyOverride", bypass); err != nil {
		return err
	}
	if err := k.setDWORD("ProxyEnable", 1); err != nil {
		return err
	}
	notifyProxyChanged()
	return nil
}

func (defaultSystemProxy) Disable() error {
	k, err := openRegKey(regPathInternetSettings)
	if err != nil {
		return err
	}
	defer k.close()
	if err := k.setDWORD("ProxyEnable", 0); err != nil {
		return err
	}
	notifyProxyChanged()
	return nil
}

func notifyProxyChanged() {
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}

// ---------------------------------------------------------------- registry

type regKey struct {
	h        syscall.Handle
	readOnly bool
}

func openRegKey(path string) (*regKey, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var h syscall.Handle
	r, _, _ := procRegCreateKeyExW.Call(
		uintptr(hkeyCurrentUser), uintptr(unsafe.Pointer(p)),
		0, 0, 0, uintptr(keyQueryValue|keySetValue), 0,
		uintptr(unsafe.Pointer(&h)), 0,
	)
	if r == 0 {
		return &regKey{h: h}, nil
	}
	if err := syscall.RegOpenKeyEx(syscall.Handle(hkeyCurrentUser), p, 0, keyQueryValue, &h); err != nil {
		return nil, fmt.Errorf("打开注册表失败 (code %d): %w", r, err)
	}
	return &regKey{h: h, readOnly: true}, nil
}

func (k *regKey) close() {
	if k.h != 0 {
		_ = syscall.RegCloseKey(k.h)
	}
}

func (k *regKey) getRaw(name string) (valueType uint32, data []byte, err error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, nil, err
	}
	var size uint32
	r, _, _ := procRegQueryValueExW.Call(
		uintptr(k.h), uintptr(unsafe.Pointer(p)), 0,
		uintptr(unsafe.Pointer(&valueType)), 0, uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return 0, nil, fmt.Errorf("读取注册表值 %s 失败 (code %d)", name, r)
	}
	if size == 0 {
		return valueType, nil, nil
	}
	buf := make([]byte, size)
	r, _, _ = procRegQueryValueExW.Call(
		uintptr(k.h), uintptr(unsafe.Pointer(p)), 0,
		uintptr(unsafe.Pointer(&valueType)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return 0, nil, fmt.Errorf("读取注册表值 %s 失败 (code %d)", name, r)
	}
	return valueType, buf[:size], nil
}

func (k *regKey) getDWORD(name string) (uint32, bool) {
	typ, data, err := k.getRaw(name)
	if err != nil || typ != regDWORD || len(data) < 4 {
		return 0, false
	}
	return uint32(data[0]) | uint32(data[1])<<8 | uint32(data[2])<<16 | uint32(data[3])<<24, true
}

func (k *regKey) getString(name string) (string, bool) {
	typ, data, err := k.getRaw(name)
	if err != nil || (typ != regSZ && typ != 2) || len(data) < 2 {
		return "", false
	}
	u := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		v := uint16(data[i]) | uint16(data[i+1])<<8
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u)), true
}

func (k *regKey) setRaw(name string, valueType uint32, data []byte) error {
	if k.readOnly {
		return errors.New("注册表句柄只读")
	}
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var ptr *byte
	if len(data) > 0 {
		ptr = &data[0]
	}
	r, _, _ := procRegSetValueExW.Call(
		uintptr(k.h), uintptr(unsafe.Pointer(p)), 0,
		uintptr(valueType), uintptr(unsafe.Pointer(ptr)), uintptr(len(data)),
	)
	if r != 0 {
		return fmt.Errorf("写入注册表值 %s 失败 (code %d)", name, r)
	}
	return nil
}

func (k *regKey) setString(name, value string) error {
	if err := k.setRaw(name, regSZ, utf16Bytes(value)); err == nil {
		return nil
	}
	return regExeAdd(name, "REG_SZ", value)
}

func (k *regKey) setDWORD(name string, value uint32) error {
	data := []byte{byte(value), byte(value >> 8), byte(value >> 16), byte(value >> 24)}
	if err := k.setRaw(name, regDWORD, data); err == nil {
		return nil
	}
	return regExeAdd(name, "REG_DWORD", fmt.Sprintf("%d", value))
}

func utf16Bytes(s string) []byte {
	u := append(utf16.Encode([]rune(s)), 0)
	buf := make([]byte, len(u)*2)
	for i, v := range u {
		buf[i*2] = byte(v)
		buf[i*2+1] = byte(v >> 8)
	}
	return buf
}

// regExeAdd is the fallback for tokens that cannot write the key directly.
func regExeAdd(name, valueType, value string) error {
	out, err := runHidden("reg", "add", `HKCU\`+regPathInternetSettings,
		"/v", name, "/t", valueType, "/d", value, "/f")
	if err != nil {
		return fmt.Errorf("reg add %s 失败: %v (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ---------------------------------------------------------------- helpers

func runHidden(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

// cleanConsole strips the C1 control bytes produced by viewing GBK output as
// UTF-8; the ASCII hints ("0x80070005") remain readable.
func cleanConsole(b []byte) string {
	var out strings.Builder
	for _, r := range string(b) {
		if r == '\r' || r == '\n' {
			out.WriteRune('\n')
			continue
		}
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			continue
		}
		out.WriteRune(r)
	}
	return strings.TrimSpace(out.String())
}

func firstLine(out []byte, err error) string {
	s := cleanConsole(out)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s == "" {
		if err == nil {
			return "未知错误"
		}
		return err.Error()
	}
	_ = bytes.MinRead
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// lockInstance uses a named mutex so two copies cannot fight over the port.
func lockInstance(name string) (func(), error) {
	if os.Getenv("CEALPROXY_ALLOW_MULTI") == "1" {
		return func() {}, nil
	}
	p, err := syscall.UTF16PtrFromString(`Local\` + name)
	if err != nil {
		return func() {}, nil
	}
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(p)))
	const errAlreadyExists = syscall.Errno(183)
	if h == 0 {
		return func() {}, nil
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == errAlreadyExists {
		_, _, _ = procCloseHandle.Call(h)
		return nil, errors.New("已有 CealProxy 实例在运行 (设置 CEALPROXY_ALLOW_MULTI=1 可跳过检查)")
	}
	return func() { _, _, _ = procCloseHandle.Call(h) }, nil
}
