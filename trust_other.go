//go:build !windows

package main

import "errors"

func isCATrusted(ca *CA) bool { return false }

func installCA(ca *CA) error {
	return errors.New("自动安装仅支持 Windows；请使用 'cealproxy ca export' 导出后手动导入系统/浏览器信任库")
}

func uninstallCA(ca *CA) error {
	return errors.New("自动卸载仅支持 Windows；请手动从信任库移除根证书")
}
