//go:build !windows

package platform

import (
	"errors"
	"os"
	"path/filepath"

	"cealproxy/src/internal/cert"
)

type defaultTrustStore struct{}

// Trusted checks the common OS trust anchors for the exported PEM.
func (defaultTrustStore) Trusted(ca *cert.CA) bool { return false }

func (defaultTrustStore) Install(ca *cert.CA) error {
	return errors.New("自动安装信任库仅支持 Windows；请使用 'cealproxy ca export' 导出后手动导入")
}

func (defaultTrustStore) Uninstall(ca *cert.CA) error {
	return errors.New("自动移除信任库仅支持 Windows；请手动从系统证书库移除")
}

type defaultSystemProxy struct{}

func (defaultSystemProxy) Supported() bool { return false }

func (defaultSystemProxy) Current() (ProxySetting, error) {
	return ProxySetting{}, errors.New("仅 Windows 支持自动读取系统代理")
}

func (defaultSystemProxy) Enable(addr, bypass string) error {
	return errors.New("自动设置系统代理仅支持 Windows；请手动把代理指向 " + addr)
}

func (defaultSystemProxy) Disable() error {
	return errors.New("自动设置系统代理仅支持 Windows")
}

// lockInstance uses an exclusive lock file next to the user cache dir.
func lockInstance(name string) (func(), error) {
	if os.Getenv("CEALPROXY_ALLOW_MULTI") == "1" {
		return func() {}, nil
	}
	dir := os.TempDir()
	if base := os.Getenv("XDG_RUNTIME_DIR"); base != "" {
		dir = base
	}
	path := filepath.Join(dir, name+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}, nil
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, errors.New("已有 CealProxy 实例在运行 (设置 CEALPROXY_ALLOW_MULTI=1 可跳过检查)")
	}
	return func() {
		unlockFile(f)
		f.Close()
	}, nil
}
