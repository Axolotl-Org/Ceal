package main

import (
	"encoding/base64"
	"errors"
	"strings"
	"syscall"
	"unicode/utf8"
)

var base64Std = base64.StdEncoding

const userAgent = "CealProxy/1.0 (+https://github.com/SpaceTimee/Cealing-Host)"

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := s[:n]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "…"
}

// isWindowsSharingViolation reports whether the error is a transient
// "file is being used by another process" condition (rename retry).
func isWindowsSharingViolation(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case 5, 32, 33: // ACCESS_DENIED, SHARING_VIOLATION, LOCK_VIOLATION
			return true
		}
	}
	return false
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}
