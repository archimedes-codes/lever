// Package web — the mint form: a signed-in human mints a one-time pairing code, and the plaintext code is shown exactly once.
//
// The mint form: a signed-in human mints a one-time pairing code, and the
// plaintext code is shown exactly once.
//
// This is the mint route's NEW HOME. internal/server's pairingCodeHandler is
// deleted and its route line removed from routePairing (the orchestrator's
// Resolution 1), so POST /v1/pairing/code now answers 404 there rather than 501;
// the route lives here, behind RequireHumanSession, calling through the Minter
// interface — not through *auth.PairingService directly. The composition root
// adapts the service onto Minter (Task 8), the same way it adapts the device
// lister.
//
// The code is a SECRET: it is rendered to the human exactly once, in a <code>
// block, and it is NEVER logged — not by this handler, not by the audit record,
// not by the minter. The audit record carries the human's id and the route, in
// the claim route's shape, written before the response.
//
// internal/web does NOT re-implement the name bounds: auth.sanitizeDeviceName
// is unexported, so it is reached only through Minter, and MintForUser
// sanitises before storing.
package web

import (
	"net/http"
)

// The mint form's client-visible messages. Every one is a fixed literal and
// NEVER a wrapped error's text: a wrapped error can carry SQL, a file path or a
// connection string, and these responses go to a browser.
const (
	// mintUnavailableMessage answers a nil Minter. ONE constant, the taxonomy's
	// 503 case: the handler is real and the collaborator is missing.
	mintUnavailableMessage = "minting is unavailable: lever cannot mint a pairing code right now"
	// mintInternalMessage is the catch-all on a minter failure. The underlying
	// error is logged, never sent: a driver error can name a host, a constraint
	// or a statement.
	mintInternalMessage = "the pairing code could not be minted"
)

// mintHandler answers GET /mint with the mint form and POST /mint with a freshly
// minted code, rendered exactly once.
//
// The nil-Minter check is the FIRST statement, before the body is read — the
// repo's 503 case, and TestNilMinterIs503 pins it with a malformed body so the
// order is observable. The user id comes from HumanFrom, never from the form: a
// minted code's owner is the signed-in human, and a form-named owner would be an
// owner any caller could name.
func mintHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before any body is read: a deployment with no minter
		// must not spend a request's worth of parsing to answer 503.
		if cfg.Minter == nil {
			respondHTML(w, http.StatusServiceUnavailable, mintUnavailableMessage)
			return
		}

		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		if r.Method == http.MethodGet {
			data := pageData{Human: human, BaseURL: baseURLOf(r, cfg.BaseURL)}
			if err := renderPageResponse(w, "mint.html", data); err != nil {
				cfg.LoggerOr(defaultLogger).Error("web: render mint form", "error", err)
				respondHTML(w, http.StatusInternalServerError, mintInternalMessage)
			}
			return
		}

		if err := r.ParseForm(); err != nil {
			cfg.LoggerOr(defaultLogger).Warn("web: unreadable mint form")
			respondHTML(w, http.StatusBadRequest, mintInternalMessage)
			return
		}
		deviceName := r.FormValue("device_name")
		if deviceName == "" {
			respondHTML(w, http.StatusBadRequest, mintInternalMessage)
			return
		}

		// The name is NOT sanitised here: auth.sanitizeDeviceName is unexported
		// and reached only through Minter, which sanitises before storing.
		code, err := cfg.Minter.MintForUser(r.Context(), human.ID, deviceName)
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: mint pairing code failed", "error", err)
			respondHTML(w, http.StatusInternalServerError, mintInternalMessage)
			return
		}

		// The audit record BEFORE the response, in the claim route's shape:
		// fixed vocabulary, Warn, and NO code and no hash of one — the code is
		// a secret and the record is a log line.
		cfg.LoggerOr(defaultLogger).Warn("pairing code minted",
			"user_id", human.ID,
			"route", mintPath,
			"remote", r.RemoteAddr,
		)

		// The code is rendered ONCE, in a <code> block, and never persisted.
		data := pageData{Human: human, Code: code, BaseURL: baseURLOf(r, cfg.BaseURL)}
		if err := renderPageResponse(w, "mint.html", data); err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: render minted code", "error", err)
			respondHTML(w, http.StatusInternalServerError, mintInternalMessage)
		}
	}
}
