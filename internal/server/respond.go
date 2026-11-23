package server

import (
	"encoding/json"
	"net/http"
)

// jsonContentType is the single Content-Type every response carries. The
// charset is explicit so clients do not have to guess, and every route — the
// 404 and the 405 included — answers in JSON so a client can parse any
// response without sniffing.
const jsonContentType = "application/json; charset=utf-8"

// respondJSON writes payload as a JSON body with the given status.
//
// The payload is marshalled before any header is written, so a payload that
// cannot be encoded produces a plain 500 rather than a half-written response
// with a JSON Content-Type and a truncated body.
func respondJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "internal error")
		return
	}

	w.Header().Set("Content-Type", jsonContentType)
	w.WriteHeader(status)
	// The status line is already sent, so a failed write has no useful
	// response left to make; the client sees a short body and retries.
	_, _ = w.Write(body)
}

// errorBody is the shape of every error response: one "error" field holding a
// message safe to show a client.
type errorBody struct {
	// Error is a human-readable explanation of the failure.
	Error string `json:"error"`
}

// respondError answers a failure. The message must be a fixed string from this
// package or a deliberately client-safe error text — never a wrapped internal
// error, which can carry SQL, file paths or credentials.
func respondError(w http.ResponseWriter, status int, message string) {
	respondJSON(w, status, errorBody{Error: message})
}
