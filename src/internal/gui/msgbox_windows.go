//go:build windows

package gui

import (
	"syscall"
	"unsafe"
)

// ShowError displays a modal message box (windowed builds have no console).
func ShowError(title, msg string) error {
	user32 := syscall.NewLazyDLL("user32.dll")
	proc := user32.NewProc("MessageBoxW")
	const mbIconError = 0x00000010
	t, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return err
	}
	m, err := syscall.UTF16PtrFromString(msg)
	if err != nil {
		return err
	}
	_, _, _ = proc.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), mbIconError)
	return nil
}
