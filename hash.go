package main

import "crypto/sha1"

// Uses the shared sha1 helper so the Windows and non-Windows builds stay in sync.
func sha1Sum(b []byte) []byte {
	s := sha1.Sum(b)
	return s[:]
}
