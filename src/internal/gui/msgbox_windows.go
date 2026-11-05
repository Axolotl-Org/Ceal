//go:build windows

package gui

import (
	"syscall"
	"unsafe"
)

// ShowError displays a modal message box (windowed builds have no console).
func ShowError(title, msg string) error {
	return messageBox(title, msg, 0x00000010) // MB_ICONERROR
}

// Notify displays an informational message box.
func Notify(title, msg string) error {
	return messageBox(title, msg, 0x00000040) // MB_ICONINFORMATION
}

func messageBox(title, msg string, flags uintptr) error {
	user32 := syscall.NewLazyDLL("user32.dll")
	proc := user32.NewProc("MessageBoxW")
	t, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return err
	}
	m, err := syscall.UTF16PtrFromString(msg)
	if err != nil {
		return err
	}
	_, _, _ = proc.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
	return nil
}
