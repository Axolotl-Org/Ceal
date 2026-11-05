//go:build !windows

package main

import (
	"errors"
	"io"
	"os"
)

type systemProxy struct {
	Enabled bool
	Server  string
	Bypass  string
}

func readSystemProxy() (systemProxy, error) {
	return systemProxy{}, errors.New("仅支持 Windows")
}

func enableSystemProxy(addr, bypass string) error {
	return errors.New("自动设置系统代理仅支持 Windows；请手动把代理指向 " + addr)
}

func disableSystemProxy() error {
	return errors.New("自动设置系统代理仅支持 Windows")
}

func notifyProxyChanged() {}

func platformSupportsSystemProxy() bool { return false }

func acquireSingleInstance(name string) (func(), error) { return func() {}, nil }

var _ = io.Discard
var _ = os.Getpid
