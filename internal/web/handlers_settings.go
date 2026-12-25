// Package web — the settings view: a signed-in human's last-synced metadata, and a reset.
//
// The settings view: a signed-in human's last-synced metadata, and a reset.
//
// TWO ROUTES, ONE OF WHICH CHANGES NOTHING BUT DELETES A ROW. GET /settings
// answers settings.html with the last push timestamp and the current version,
// and POST /settings/reset deletes the caller's user_settings row and redirects
// back (PRG), the shape revokeDeviceHandler already sets for the revoke.
//
// THE SCOPING IS THE SAME RULE THE DEVICES PAGE STATES, and the user id comes
// from HumanFrom rather than from the body: the reset is keyed on the caller's id
// in the store's SQL (deleteSQL, `WHERE user_id = $1`, no second predicate), so
// a caller can never reset a row that is not theirs. The store's answer for
// "there was nothing to delete" is nil — the enumeration defence — so a reset of
// a row that never existed and a reset of a row that did answer the SAME
// redirect, which is the property
// TestResettingAnUnknownUserIsTheSameAsResettingAnotherUsersUser pins.
//
// THIS IS NOT A REVOKE, in CONTEXT.md's sense, and the distinction is deliberate
// rather than sloppy: CONTEXT.md defines Revoke as "stamping a device's
// revoked_at" and bans "delete" because those words "imply the row goes away". A
// settings reset DOES make a row go away. Rather than add a second term to
// CONTEXT.md for one handler — the design already spent its one term on
// Machine-local settings — the act is named "reset" here and in the UI, and this
// file is where a reader who is looking for the Revoke entry learns that the two
// are not the same act.
//
// NO DOCUMENT CONTENT APPEARS IN THIS FILE, AND NO LOG LINE CARRIES ANY: the
// audit record below carries the human's id, the route and the peer address, and
// the two 500 arms log the error's TYPE through errLogSettingsFailed rather than
// its text. A settings document is user data and is sealed at rest, so it is not
// something a log line gets to know.
package web

import (
	"fmt"
	"net/http"
)

// The settings view's client-visible messages. Every one is a fixed literal and
// NEVER a wrapped error's text: a wrapped error can carry SQL, a file path or a
// connection string, and these responses go to a browser.
const (
	// settingsUnavailableMessage answers a nil SettingsReader on BOTH the page
	// and the reset. ONE constant for both is deliberate, in the shape
	// devicesUnavailableMessage uses: it is the same fact — the deployment has
	// no settings collaborator — reported by two handlers, and it is the
	// taxonomy's 503 case.
	//
	// It covers both of the deployment states cmd/lever's buildSettingsService
	// answers nil for, "no database" and "no LEVER_SETTINGS_MASTER_KEY", and
	// they are deliberately NOT told apart here: this page has no way to say
	// which, and inventing a second message would put a hint about the
	// deployment's key configuration in front of a browser.
	settingsUnavailableMessage = "settings are unavailable: lever cannot read your settings right now"
	// settingsInternalMessage is the catch-all on a read or a reset failure, and
	// on a render failure. The underlying error is logged, never sent: a driver
	// error can name a host, a constraint or a statement, and
	// settings.ErrUndecryptable is a server-side fact rather than a client one.
	settingsInternalMessage = "your settings could not be read"
)

// errLogSettingsFailed is the one thing between a settings collaborator's error
// and the two 500 log lines in this file: the error's TYPE and nothing of its
// text.
//
// WHY IT EXISTS, in the API side's terms rather than a third answer.
// internal/server's errLogSettingsFailed is the reason: a driver error from a
// settings query can carry a ROW VALUE, and on this table the payload column IS
// the sealed document — so a pgx error shape that echoed a bound parameter would
// put ciphertext in the journal, and the presence of a document's bytes in a log
// line means the at-rest boundary was crossed for a read of the storage layer.
// cmd/lever's settingsAdapter is where these two errors come from and its wraps
// are "lever: read settings status: %w" and "lever: open settings document: %w",
// both of which carry whatever the wrapped error carries.
//
// So the boundary logs the CLASS: %T still says "the database refused", "the row
// could not be opened" or "the collaborator is nil", which is what makes the
// record actionable, while no text of any error reaches the journal.
//
// IT TAKES ONLY AN error, and that is not carelessness about the shape of the
// rule. This package's imports are internal/config and internal/oidc plus the
// standard library, per AGENTS.md's dependency direction, so it cannot name
// store.SettingsView, *store.PG or *settings.Service to branch on a type; a
// helper that did would invert that direction to save one line. %T is what the
// rule needs anyway — the class, not the message — so the narrower signature
// costs nothing.
//
// WHAT IS NOT LOST. The human's id and the route are already on the success and
// audit lines (settings reset below, and the page's own render), so a record that
// says WHICH class failed is enough to join to them. gosec is NOT enabled in
// .golangci.yml, so no linter checks this either: internal/web's
// TestSettingsFailureLogsTheErrorClassAndNotItsText is the enforcement.
func errLogSettingsFailed(err error) error {
	return fmt.Errorf("web: settings failure (%T)", err)
}

// settingsHandler answers GET /settings with the signed-in human's last-synced
// metadata.
//
// The user id comes from HumanFrom, never from the request: the page is
// self-scoped by construction, the rule the devices page follows and the one
// internal/server's settings routes follow. The nil-collaborator check is the
// FIRST statement, before anything is read, per the repo's 503 case.
//
// What is rendered is a TIMESTAMP, A VERSION and A RESET BUTTON — never the
// document. See settings_view.go's header for why the document is absent.
func settingsHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before anything else: a deployment with no settings
		// collaborator must not spend a request's worth of work to answer 503.
		if cfg.Settings == nil {
			respondHTML(w, http.StatusServiceUnavailable, settingsUnavailableMessage)
			return
		}

		// Defensive, mirroring devicesHandler's branch: the route sits behind
		// RequireHumanSession, but a zero Human would ask about the empty user
		// id and answer a question about a user that does not exist.
		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		status, err := cfg.Settings.SettingsStatusFor(r.Context(), human.ID)
		if err != nil {
			// The error is logged AS A TYPE and NOT sent. It can wrap a store
			// error or settings.ErrUndecryptable; neither belongs in a page, and
			// neither is a client fact. errLogSettingsFailed is why the log line
			// carries the class and no text: the wrapped error is cmd/lever's
			// adapter's, and a settings error can carry a row value.
			cfg.LoggerOr(defaultLogger).Error("web: read settings status failed",
				"error", errLogSettingsFailed(err))
			respondHTML(w, http.StatusInternalServerError, settingsInternalMessage)
			return
		}

		data := pageData{
			Human:    human,
			Settings: status,
			BaseURL:  baseURLOf(r, cfg.BaseURL),
		}
		if err := renderPageResponse(w, "settings.html", data); err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: render settings page", "error", err)
			respondHTML(w, http.StatusInternalServerError, settingsInternalMessage)
		}
	}
}

// resetSettingsHandler answers POST /settings/reset with the CSRF protection
// mounted: it deletes the caller's user_settings row and redirects back to the
// settings page (PRG).
//
// THE USER ID COMES FROM THE CONTEXT AND NOTHING COMES FROM THE BODY, so there
// is no form field to scope by: the form on settings.html carries none, and a
// reset reaches the store keyed on the caller alone. A malformed form or a
// missing field is answered with the SAME redirect the revoke gives it, for the
// revoke's stated reason — there is nothing to reset, and telling the browser
// "your form was invalid" would be a second answer to a question that has one.
//
// A RESET IS NOT A REVOKE in CONTEXT.md's sense: Revoke stamps revoked_at and
// keeps the row, while this deletes it. The name is "reset" precisely so the two
// are not confused, and CONTEXT.md is deliberately not extended for it — see the
// file header.
func resetSettingsHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before the body is read: the collaborator check is
		// the taxonomy's 503 case and runs before any parsing, so a request with
		// a malformed body still answers 503 rather than 400.
		if cfg.Settings == nil {
			respondHTML(w, http.StatusServiceUnavailable, settingsUnavailableMessage)
			return
		}

		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		if err := r.ParseForm(); err != nil {
			// The revoke's stated reason, verbatim in intent: one answer for one
			// question. Nothing in the body decides WHAT is reset, so an
			// unreadable body cannot change the outcome.
			cfg.LoggerOr(defaultLogger).Warn("web: unreadable settings reset form")
			http.Redirect(w, r, settingsPath, http.StatusSeeOther)
			return
		}
		// THE CONFIRMATION FIELD, and it is a guard against an ACCIDENT rather
		// than a defence: a bookmarked form, a client that replayed a POST, or a
		// human who clicked through a stale page must not delete a document by
		// arriving at a URL. The field is a hidden input on settings.html and it
		// carries no secret — CSRF is the middleware's job — so what it proves is
		// only that the POST came from the page that renders it.
		//
		// A form posted WITHOUT it is answered with the SAME redirect the
		// malformed branch above gives, which keeps the two indistinguishable:
		// "your form was invalid" would be a second answer to a question that has
		// one, and a reset that changes nothing must not read differently from one
		// that did.
		if r.FormValue("confirm") != "reset" {
			http.Redirect(w, r, settingsPath, http.StatusSeeOther)
			return
		}

		err := cfg.Settings.ResetSettings(r.Context(), human.ID)
		if err != nil {
			// The same boundary as the read arm's: the class, not the text.
			cfg.LoggerOr(defaultLogger).Error("web: reset settings failed",
				"error", errLogSettingsFailed(err))
			respondHTML(w, http.StatusInternalServerError, settingsInternalMessage)
			return
		}

		// The audit record, in the revoke's shape: fixed vocabulary, Warn,
		// written BEFORE the response. It carries the human's id and the route —
		// identity, not a credential — and NO DOCUMENT, no version and no byte
		// of content: a settings document is user data and a log line does not
		// get to know it.
		cfg.LoggerOr(defaultLogger).Warn("settings reset",
			"user_id", human.ID,
			"route", settingsPath+"/reset",
			"remote", r.RemoteAddr,
		)
		http.Redirect(w, r, settingsPath, http.StatusSeeOther)
	}
}
