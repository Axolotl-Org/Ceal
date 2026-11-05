package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	modWininet = syscall.NewLazyDLL("wininet.dll")
	modAdvapi  = syscall.NewLazyDLL("advapi32.dll")

	procInternetSetOptionW = modWininet.NewProc("InternetSetOptionW")
	procRegSetValueExW     = modAdvapi.NewProc("RegSetValueExW")
	procRegQueryValueExW   = modAdvapi.NewProc("RegQueryValueExW")
	procRegCreateKeyExW    = modAdvapi.NewProc("RegCreateKeyExW")
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37

	hkeyCurrentUser = 0x80000001
	keyQueryValue   = 0x0001
	keySetValue     = 0x0002

	regSZ         = 1
	regDWORD      = 4
	errorMoreData = 234
)

const regPathInternetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// systemProxy describes the current WinINET (system) proxy configuration.
type systemProxy struct {
	Enabled bool
	Server  string
	Bypass  string
}

func readSystemProxy() (systemProxy, error) {
	var out systemProxy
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

func enableSystemProxy(addr, bypass string) error {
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

func disableSystemProxy() error {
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
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func platformSupportsSystemProxy() bool { return true }

// ---------------------------------------------------------------- registry

type regKey struct {
	h syscall.Handle
	// readOnly is set when the token may only read the key; writes then go
	// through reg.exe, which works with restricted tokens too.
	readOnly bool
}

func openRegKey(path string) (*regKey, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var h syscall.Handle
	// CreateKeyEx opens an existing key when it already exists (and creates it
	// otherwise), which is the least surprising behaviour here.
	r, _, _ := procRegCreateKeyExW.Call(
		uintptr(hkeyCurrentUser),
		uintptr(unsafe.Pointer(p)),
		0, 0, 0,
		uintptr(keyQueryValue|keySetValue),
		0,
		uintptr(unsafe.Pointer(&h)),
		0,
	)
	if r == 0 {
		return &regKey{h: h}, nil
	}
	// Fall back to a read-only handle; writes are routed through reg.exe.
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
		uintptr(k.h),
		uintptr(unsafe.Pointer(p)),
		0, uintptr(unsafe.Pointer(&valueType)),
		0, uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return 0, nil, fmt.Errorf("读取注册表值 %s 失败 (code %d)", name, r)
	}
	if size == 0 {
		return valueType, nil, nil
	}
	buf := make([]byte, size)
	r, _, _ = procRegQueryValueExW.Call(
		uintptr(k.h),
		uintptr(unsafe.Pointer(p)),
		0, uintptr(unsafe.Pointer(&valueType)),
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
		return fmt.Errorf("注册表句柄只读")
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
		uintptr(k.h),
		uintptr(unsafe.Pointer(p)),
		0,
		uintptr(valueType),
		uintptr(unsafe.Pointer(ptr)),
		uintptr(len(data)),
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

// regExeAdd is the fallback used when the process token cannot write the key
// directly (restricted tokens, some security products).
func regExeAdd(name, valueType, value string) error {
	out, err := runHidden("reg", "add", `HKCU\`+regPathInternetSettings, "/v", name, "/t", valueType, "/d", value, "/f")
	if err != nil {
		return fmt.Errorf("reg add %s 失败: %v (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// acquireSingleInstance prevents two proxies from fighting over the same port
// and CA state. Set CEALPROXY_ALLOW_MULTI=1 to bypass (used by tests).
func acquireSingleInstance(name string) (func(), error) {
	if os.Getenv("CEALPROXY_ALLOW_MULTI") == "1" {
		return func() {}, nil
	}
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	createMutex := kernel32.NewProc("CreateMutexW")
	closeHandle := kernel32.NewProc("CloseHandle")
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return func() {}, nil
	}
	h, _, callErr := createMutex.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	const errAlreadyExists = syscall.Errno(183)
	if h == 0 {
		return func() {}, nil
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == errAlreadyExists {
		_, _, _ = closeHandle.Call(h)
		return nil, errors.New("已有 CealProxy 实例在运行 (设置 CEALPROXY_ALLOW_MULTI=1 可跳过检查)")
	}
	return func() { _, _, _ = closeHandle.Call(h) }, nil
}
