package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	modCrypt32 = syscall.NewLazyDLL("crypt32.dll")
	modAdvapi2 = syscall.NewLazyDLL("advapi32.dll")

	procCertOpenStore                    = modCrypt32.NewProc("CertOpenStore")
	procCertAddEncodedCertificateToStore = modCrypt32.NewProc("CertAddEncodedCertificateToStore")
	procCertCloseStore                   = modCrypt32.NewProc("CertCloseStore")
	procCertFindCertificateInStore       = modCrypt32.NewProc("CertFindCertificateInStore")
	procCertFreeCertificateContext       = modCrypt32.NewProc("CertFreeCertificateContext")
)

const (
	certStoreProvSystemW       = 10
	certSystemStoreCurrentUser = 0x00010000
	certStoreOpenExistingFlag  = 0x00008000
	certStoreReadWrite         = 0x00000002
	certEncodingX509Asn        = 1
	certFindSha1Hash           = 0x00010000
	certCompareHash            = 0x00000004
)

var certStoreRootName, _ = syscall.UTF16PtrFromString("ROOT")

// openRootStore opens the current user's Root store for reading and writing.
func openRootStore() (syscall.Handle, error) {
	h, _, err := procCertOpenStore.Call(
		uintptr(certStoreProvSystemW),
		0,
		0,
		uintptr(certSystemStoreCurrentUser|certStoreOpenExistingFlag|certStoreReadWrite),
		uintptr(unsafe.Pointer(certStoreRootName)),
	)
	if h == 0 {
		return 0, fmt.Errorf("打开当前用户根证书存储失败: %v", err)
	}
	return syscall.Handle(h), nil
}

func closeRootStore(h syscall.Handle) {
	if h != 0 {
		_, _, _ = procCertCloseStore.Call(uintptr(h), 0)
	}
}

// isCATrusted reports whether the root certificate is already in the user's
// Root store. It walks the store with CryptoAPI, which needs no child process.
func isCATrusted(ca *CA) bool {
	h, err := openRootStoreReadOnly()
	if err != nil {
		return isCATrustedCertutil(ca)
	}
	defer closeRootStore(h)
	return findCertInStore(h, ca.Cert.Raw) != 0
}

func openRootStoreReadOnly() (syscall.Handle, error) {
	h, _, err := procCertOpenStore.Call(
		uintptr(certStoreProvSystemW),
		0,
		0,
		uintptr(certSystemStoreCurrentUser|certStoreOpenExistingFlag),
		uintptr(unsafe.Pointer(certStoreRootName)),
	)
	if h == 0 {
		return 0, fmt.Errorf("打开根证书存储失败: %v", err)
	}
	return syscall.Handle(h), nil
}

// findCertInStore returns a certificate context whose SHA-1 matches der, or 0.
func findCertInStore(store syscall.Handle, der []byte) uintptr {
	blob := cryptDataBlob{}
	blob.cbData = uint32(len(der))
	if len(der) > 0 {
		blob.pbData = &der[0]
	}
	ctx, _, _ := procCertFindCertificateInStore.Call(
		uintptr(store),
		uintptr(certEncodingX509Asn),
		0,
		uintptr(certFindSha1Hash),
		uintptr(unsafe.Pointer(&blob)),
		0,
	)
	return ctx
}

type cryptDataBlob struct {
	cbData uint32
	pbData *byte
}

// installCA adds the root certificate to the current user's Root store using
// CryptoAPI first, then certutil, then PowerShell as fall-backs.
func installCA(ca *CA) error {
	if isCATrusted(ca) {
		return nil
	}
	var errs []string

	// 1) CryptoAPI (no subprocess, works with restricted environments).
	if h, err := openRootStore(); err == nil {
		if der := ca.Cert.Raw; len(der) > 0 {
			var added uintptr
			r, _, _ := procCertAddEncodedCertificateToStore.Call(
				uintptr(h),
				uintptr(certEncodingX509Asn),
				uintptr(unsafe.Pointer(&der[0])),
				uintptr(len(der)),
				uintptr(3), // CERT_STORE_ADD_ALWAYS
				uintptr(unsafe.Pointer(&added)),
			)
			if added != 0 {
				_, _, _ = procCertFreeCertificateContext.Call(added)
			}
			if r != 0 && waitForTrust(ca, 3*time.Second) {
				closeRootStore(h)
				return nil
			}
			if r == 0 {
				errs = append(errs, "CryptoAPI 导入被拒绝")
			}
		}
		closeRootStore(h)
	} else {
		errs = append(errs, err.Error())
	}

	// 2) certutil (the classic route; needs no elevation for the user store).
	if _, derPath, err := ca.Export(ca.Dir); err == nil {
		out, cerr := runCertutil("-f", "-addstore", "-user", "Root", derPath)
		if cerr == nil && isCATrusted(ca) {
			return nil
		}
		errs = append(errs, "certutil: "+firstLine(out, cerr))
	} else {
		errs = append(errs, err.Error())
	}

	// 3) PowerShell + .NET X509Store (no Cert: drive, no elevation needed).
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

	return fmt.Errorf("无法安装根证书（可能是权限或安全策略限制）:\n    %s\n    请手动双击 %s 并选择「安装证书 → 当前用户 → 受信任的根证书颁发机构」",
		strings.Join(errs, "\n    "), ca.certPath)
}

func uninstallCA(ca *CA) error {
	if !isCATrusted(ca) {
		return nil
	}
	h, err := openRootStore()
	if err == nil {
		ctx := findCertInStore(h, ca.Cert.Raw)
		if ctx != 0 {
			// CertDeleteCertificateFromStore frees the context on success.
			del := modCrypt32.NewProc("CertDeleteCertificateFromStore")
			r, _, _ := del.Call(ctx)
			closeRootStore(h)
			if r != 0 && !isCATrusted(ca) {
				return nil
			}
		} else {
			closeRootStore(h)
		}
	}
	thumb := strings.ReplaceAll(fingerprint(ca.Cert), " ", "")
	if out, err := runCertutil("-f", "-delstore", "-user", "Root", thumb); err != nil {
		return fmt.Errorf("移除根证书失败: %v\n%s\n请手动在 certmgr.msc → 受信任的根证书颁发机构 中删除",
			err, truncate(strings.TrimSpace(decodeGBKish(out)), 300))
	}
	return nil
}

func isCATrustedCertutil(ca *CA) bool {
	out, err := runCertutil("-user", "-store", "Root")
	if err != nil {
		return false
	}
	needle := strings.ReplaceAll(fingerprint(ca.Cert), " ", "")
	norm := strings.ToUpper(string(out))
	for _, c := range []string{" ", "\r", "\n", "\t"} {
		norm = strings.ReplaceAll(norm, c, "")
	}
	return strings.Contains(norm, needle)
}

func firstLine(out []byte, err error) string {
	s := strings.TrimSpace(decodeGBKish(out))
	if s == "" {
		if err == nil {
			return "未知错误"
		}
		return err.Error()
	}
	if i := bytes.IndexAny(out, "\r\n"); i > 0 {
		s = strings.TrimSpace(decodeGBKish(out[:i]))
	}
	return s
}

var _ = errors.New
var _ = modAdvapi2
