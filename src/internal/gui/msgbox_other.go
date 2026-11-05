//go:build !windows

package gui

import "errors"

// ShowError is a no-op on platforms without the message box helper.
func ShowError(title, msg string) error { return errors.New(msg) }

// Notify is a no-op on platforms without the message box helper.
func Notify(title, msg string) error { return nil }
