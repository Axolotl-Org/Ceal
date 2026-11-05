package gui

import (
	"encoding/json"
	"sync"
)

// result is the uniform envelope every command returns.
type result struct {
	OK     bool   `json:"ok"`
	Status any    `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
}

// resultJSON wraps a value into the result envelope.
func resultJSON(v any, err error) string {
	r := result{OK: err == nil, Status: v}
	if err != nil {
		r.Error = err.Error()
	}
	return mustJSON(r)
}

var jsonMu sync.Mutex

// mustJSON serialises v, falling back to a fixed error payload.
func mustJSON(v any) string {
	jsonMu.Lock()
	defer jsonMu.Unlock()
	b, err := json.Marshal(v)
	if err != nil {
		return `{"ok":false,"error":"encode failed"}`
	}
	return string(b)
}
