// Package web — the notification-preferences page: a signed-in human manages their
// own per-channel credentials without ever seeing them.
//
// TWO ROUTES. GET /settings/notifications renders notification_preferences.html
// with one row per channel — configured, enabled, usable, version, updated — and a
// form per channel. POST /settings/notifications, behind session THEN CSRF, applies
// one action: save, disable or clear. Every mutation is a PRG 303 back to the page.
//
// THE SECRETS NEVER CROSS THIS PACKAGE'S EDGE AS A VALUE IT RETURNS. The form
// submits the credential fields (a webhook URL, or a Pushover token and user); the
// handler passes them to the adapter, which validates, seals and writes. The page
// renders METADATA ONLY — ChannelStatus has no field a secret could live in — and
// every response, redirect and log line in this file is fixed or metadata. The
// submitted secret appears in no body, no Location header and no log record; the
// tests assert the sentinel's absence from all three.
//
// THE SCOPING IS THE SAME RULE THE DEVICES AND SETTINGS PAGES STATE: the user id
// comes from HumanFrom, never from the body, and every store statement carries the
// owner predicate in its SQL. A caller can never save, disable or clear a row that
// is not theirs.
//
// THE ACTION MATRIX, AND THE REASONS FOR ITS SHAPE:
//
//   - save requires valid nonempty credential fields, an (instance_id, version) snapshot and a
//     writable row. Discord and Slack require one valid pinned-host webhook; Pushover requires
//     both token and user. The adapter validates before it seals, so an invalid
//     credential is never written. A missing row at the empty-id/version-zero create snapshot
//     creates; a stale or mismatched snapshot is a conflict. A successful save sets enabled=true
//     and returns the new version via PRG metadata.
//   - disable requires an existing row and a valid (instance_id, version) snapshot. It NEVER requires or
//     accepts replacement secret material: it flips only enabled=false, preserving
//     the sealed bytes. A missing row is a fixed not-found/no-op response; a stale or mismatched
//     snapshot is a conflict; an already-disabled row at the current snapshot is an
//     idempotent success.
//   - clear requires an existing row and a valid (instance_id, version) snapshot, and deletes with
//     ownership and snapshot checks. A missing row is an idempotent no-op; a stale or mismatched
//     snapshot is a conflict.
//
// An existing undecryptable or malformed row can be DISABLED or CLEARED with its
// current snapshot — the row can be removed without ever being opened — but it cannot
// be ENABLED by save without replacing the credential, because save always writes
// fresh sealed bytes.
//
// NO SECRET APPEARS IN A LOG LINE. The audit record carries the human's id, the
// channel and the route — identity, not a credential — and the failure arms log the
// error's TYPE through errLogPreferencesFailed, never its text: a wrapped store or
// cipher error can carry a row value, and on this table the row value IS the sealed
// credential.
package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// The notification-preferences page's client-visible messages. Every one is a fixed
// literal and NEVER a wrapped error's text: a wrapped error can carry SQL, a file
// path, a host or a row value, and these responses go to a browser.
const (
	// preferencesUnavailableMessage answers a nil NotificationPreferences on the
	// page and on the POST. ONE constant for both is deliberate, in the shape
	// settingsUnavailableMessage uses: the fact is the same — the deployment has
	// no preferences collaborator — and the taxonomy's 503 case is one fact.
	//
	// It covers the deployment states cmd/lever's preferencesViewFor answers nil
	// for — no database, no settings service, or no notification cipher — and they
	// are deliberately NOT told apart here: this page has no way to say which, and
	// inventing a second message would put a hint about the deployment's key
	// configuration in front of a browser.
	preferencesUnavailableMessage = "notification preferences are unavailable: lever cannot manage your notification channels right now"
	// preferencesInternalMessage is the catch-all on a read, a write or a render
	// failure. The underlying error is logged by type, never sent: a driver error
	// can name a host, a constraint or a statement, and a cipher error is a
	// server-side fact rather than a client one.
	preferencesInternalMessage = "your notification preferences could not be updated"
	// preferencesConflictMessage answers a stale or mismatched (instance_id, version) snapshot. It is a FIXED response
	// rather than the re-read snapshot: telling the browser which snapshot the row is
	// at would be a second answer to a question that has one, and the human re-reads
	// the page to get the current snapshot.
	preferencesConflictMessage = "your notification preferences changed elsewhere; reload the page and try again"
	// preferencesInvalidMessage answers an unknown channel or action, a malformed
	// form, an empty or invalid credential, and a version that is not a number. ONE
	// response for all of them: each is "your form was invalid", and distinguishing
	// them would be a second answer to a question that has one — and an invalid
	// credential is never written, so the response cannot say what was rejected.
	preferencesInvalidMessage = "your notification preferences form was invalid"
	// preferencesMissingMessage answers disable or clear against a row that does not
	// exist. It is the fixed not-found/no-op response: a missing row needs no
	// action, and telling the browser "there was nothing to disable" differently
	// from "there was nothing to clear" would be a second answer to a question that
	// has one.
	preferencesMissingMessage = "there is no notification credential to update"
)

// The form field names. They are constants because the template, the handler and
// the tests all have to agree on them, and a literal repeated in three files is
// three places to get one wrong.
const (
	// preferencesFormChannel is the channel the action names.
	preferencesFormChannel = "channel"
	// preferencesFormAction is the action: save, disable or clear.
	preferencesFormAction = "action"
	// preferencesFormVersion is the version half of the (instance_id, version) snapshot the page last showed.
	preferencesFormVersion = "version"
	// preferencesFormInstanceID is the row incarnation the page last showed.
	preferencesFormInstanceID = "instance_id"
	// preferencesFormURL is the webhook URL field, for discord and slack.
	preferencesFormURL = "url"
	// preferencesFormToken is the Pushover token field.
	preferencesFormToken = "token"
	// preferencesFormUser is the Pushover user-key field.
	preferencesFormUser = "user"
)

// The action vocabulary the form uses. Unknown values are refused with
// preferencesInvalidMessage — there is no action a caller can invent.
const (
	// preferencesActionSave seals and writes a credential, enabling the channel.
	preferencesActionSave = "save"
	// preferencesActionDisable flips enabled=false, preserving the sealed bytes.
	preferencesActionDisable = "disable"
	// preferencesActionClear deletes the row.
	preferencesActionClear = "clear"
)

// The pinned webhook hosts, for the save action's credential validation.
//
// IT IS A SECOND COPY OF internal/notify's pins, and the reason it exists here
// rather than being reached for is the dependency rule: internal/web may import
// only internal/config and internal/oidc, so it cannot call notify's unexported
// hostAllowed. The alternative — validating in the cmd/lever adapter — would put
// the rejection one hop away from the form and split the rule across two packages.
// The copy is held to internal/notify's own by a test that reads notify's source
// and asserts these literals are what the channels pin, so a vendor host change is
// a test failure in one place rather than a silent drift in two.
const (
	// preferencesDiscordHost is the only host a Discord webhook URL may name.
	preferencesDiscordHost = "discord.com"
	// preferencesSlackHost is the only host a Slack webhook URL may name.
	preferencesSlackHost = "hooks.slack.com"
)

// maxPreferencesFormBytes bounds the POST body at 16 KiB.
//
// A credential field is a URL or a token pair — a few hundred bytes at most — so
// the bound is generous rather than tight, and its job is to refuse an unbounded
// body rather than to measure a legitimate one. http.MaxBytesReader's first
// argument is deliberately NIL: the writer argument ties the bound to the
// connection by asking it to CLOSE it on overflow, and this route answers WITH A
// BODY (a fixed message), which a closed connection would make undeliverable — the
// reason handlers_control_decisions.go gives for its own decode.
const maxPreferencesFormBytes = 16 * 1024

// errLogPreferencesFailed is the one thing between a preferences collaborator's
// error and the failure log lines in this file: the error's TYPE and nothing of its
// text.
//
// WHY IT EXISTS, in the API side's terms rather than a third answer.
// internal/server's errLogSettingsFailed is the reason, restated here for this
// table: a driver error from a notification-credentials query can carry a ROW
// VALUE, and on this table the credential column IS the sealed secret — so an error
// shape that echoed a bound parameter would put ciphertext in the journal. The
// boundary logs the CLASS: %T still says "the database refused", "the row could not
// be opened" or "the snapshot conflicted", which is what makes the record actionable,
// while no text of any error reaches the journal.
//
// It takes only an error, and that is not carelessness about the shape of the rule:
// this package's imports are internal/config and internal/oidc plus the standard
// library, so it cannot name store.NotificationCredentialRow or *notifycred.Service
// to branch on a type; a helper that did would invert that direction to save one
// line. %T is what the rule needs anyway — the class, not the message — so the
// narrower signature costs nothing.
func errLogPreferencesFailed(err error) error {
	return fmt.Errorf("web: preferences failure (%T)", err)
}

// preferencesHandler answers GET /settings/notifications with the signed-in human's
// per-channel metadata.
//
// The user id comes from HumanFrom, never from the request: the page is
// self-scoped by construction, the rule the devices and settings pages follow. The
// nil-collaborator check is the FIRST statement, before anything is read, per the
// repo's 503 case.
//
// What is rendered is METADATA — one row per channel with its configured, enabled,
// usable, version and updated facts, plus the form — never a credential. See
// notification_preferences.go's header for why no secret can reach the page.
func preferencesHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before anything else: a deployment with no preferences
		// collaborator must not spend a request's worth of work to answer 503.
		if cfg.Preferences == nil {
			respondHTML(w, http.StatusServiceUnavailable, preferencesUnavailableMessage)
			return
		}

		// Defensive, mirroring settingsHandler's branch: the route sits behind
		// RequireHumanSession, but a zero Human would ask about the empty user id
		// and answer a question about a user that does not exist.
		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		channels, err := cfg.Preferences.PreferencesFor(r.Context(), human.ID)
		if err != nil {
			// The error is logged AS A TYPE and NOT sent. It can wrap a store error
			// or a cipher error; neither belongs in a page, and neither is a client
			// fact. errLogPreferencesFailed is why the log line carries the class
			// and no text: the wrapped error is cmd/lever's adapter's, and a
			// preferences error can carry a row value.
			cfg.LoggerOr(defaultLogger).Error("web: read notification preferences failed",
				"error", errLogPreferencesFailed(err))
			respondHTML(w, http.StatusInternalServerError, preferencesInternalMessage)
			return
		}

		data := pageData{
			Human:       human,
			Preferences: channels,
			BaseURL:     baseURLOf(r, cfg.BaseURL),
		}
		if err := renderPageResponse(w, "notification_preferences.html", data); err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: render notification preferences page", "error", err)
			respondHTML(w, http.StatusInternalServerError, preferencesInternalMessage)
		}
	}
}

// preferencesWriteHandler answers POST /settings/notifications with the CSRF
// protection mounted: it applies one action — save, disable or clear — to the
// caller's own row and redirects back to the page (PRG 303).
//
// THE ORDER OF THE CHECKS IS THE CONTRACT, and each one is the repo's stated case:
//
//  1. The nil-collaborator check is the FIRST statement, before the body is read,
//     so a request with a malformed body still answers 503 rather than 400 — the
//     503-versus-400 ordering TestNilSettingsReaderIs503 pins for the reset.
//  2. HumanFrom: the route sits behind RequireHumanSession, and a zero Human would
//     ask about the empty user id.
//  3. The body is bounded at 16 KiB and parsed as a form. A body over the bound or
//     an unreadable form is preferencesInvalidMessage — one answer for one
//     question, and nothing in an unreadable body can decide what was requested.
//  4. The channel and action are validated against the fixed vocabulary. An unknown
//     channel or action is preferencesInvalidMessage: the handler never passes a
//     value it does not recognise down to the adapter, because the store's CHECK
//     constraint would refuse it anyway and the response would be a 500 for a
//     client fact.
//  5. The version is parsed as a non-negative integer, then the instance id is
//     validated against it to form the (instance_id, version) snapshot. A missing or malformed version, a missing id at a
//     nonzero version, an id at version zero, or malformed UUID text is
//     preferencesInvalidMessage. Identity is read from the POST body alone.
//  6. The action runs. A snapshot conflict is preferencesConflictMessage; a missing
//     row on disable or clear is preferencesMissingMessage; every other failure is
//     preferencesInternalMessage with the error logged by type.
//
// THE SECRET HANDLING IS THE POINT OF THIS HANDLER. The submitted credential fields
// are passed to SavePreference and nothing else: they are never logged, never
// rendered and never placed in a redirect. The audit record carries the human's id,
// the channel and the route — identity, not a credential — and is written BEFORE the
// response, in the revoke's shape.
func preferencesWriteHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before the body is read: the collaborator check is the
		// taxonomy's 503 case and runs before any parsing, so a request with a
		// malformed body still answers 503 rather than 400.
		if cfg.Preferences == nil {
			respondHTML(w, http.StatusServiceUnavailable, preferencesUnavailableMessage)
			return
		}

		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		// The body is bounded BEFORE it is parsed: an unbounded form would let a
		// caller spend memory the route has no business holding. MaxBytesReader's
		// nil writer is deliberate — the route answers with a body, and a closed
		// connection would make it undeliverable.
		r.Body = http.MaxBytesReader(nil, r.Body, maxPreferencesFormBytes)
		if err := r.ParseForm(); err != nil {
			cfg.LoggerOr(defaultLogger).Warn("web: unreadable notification preferences form")
			respondHTML(w, http.StatusBadRequest, preferencesInvalidMessage)
			return
		}

		// EVERY PREFERENCE FIELD IS READ FROM THE POST BODY ALONE. r.ParseForm
		// merges the URL query into r.Form, and r.FormValue reads BOTH — so a
		// FormValue-based handler would accept a credential that arrived in the
		// query string, where infrastructure logs it, instead of refusing the
		// form. The approved requirement is a secret-bearing POST form with the
		// credentials accepted ONLY from the body: r.PostForm holds exactly the
		// parsed body, and r.PostFormValue reads from it alone. A field that is
		// missing from the body is therefore empty here even when the query
		// string carries one — channel, action, version and the credential
		// fields alike — and the fixed invalid response follows.
		channel := r.PostFormValue(preferencesFormChannel)
		action := r.PostFormValue(preferencesFormAction)
		if !knownPreferenceChannel(channel) || !knownPreferenceAction(action) {
			// One answer for one question: an unknown channel or action is "your
			// form was invalid", and the handler never forwards a value it does not
			// recognise to the adapter.
			respondHTML(w, http.StatusBadRequest, preferencesInvalidMessage)
			return
		}

		version, err := parsePreferenceVersion(r.PostFormValue(preferencesFormVersion))
		if err != nil {
			respondHTML(w, http.StatusBadRequest, preferencesInvalidMessage)
			return
		}
		instanceID, err := parsePreferenceInstanceID(r.PostFormValue(preferencesFormInstanceID), version)
		if err != nil {
			respondHTML(w, http.StatusBadRequest, preferencesInvalidMessage)
			return
		}

		switch action {
		case preferencesActionSave:
			preferencesSave(w, r, cfg, human.ID, channel, instanceID, version)
		case preferencesActionDisable:
			preferencesDisable(w, r, cfg, human.ID, channel, instanceID, version)
		case preferencesActionClear:
			preferencesClear(w, r, cfg, human.ID, channel, instanceID, version)
		}
	}
}

// preferencesSave applies the save action: validate the credential fields, seal and
// write at the submitted (instance_id, version) snapshot, and PRG back to the page.
//
// THE VALIDATION IS THE GATE, and it runs BEFORE anything is written: an empty or
// invalid credential is rejected and never written, so a typo in a webhook URL
// cannot silently replace a working credential with a broken one. Discord and Slack
// require one valid pinned-host HTTPS webhook; Pushover requires both token and
// user. The validation is web-owned (see the pinned-host constants' doc) because
// this package cannot import internal/notify.
//
// A successful save sets enabled=true and the adapter returns the new version and instance id;
// the PRG carries no secret and no instance identity — the redirect is the page path plus the new
// version, and the re-rendered page supplies the next full snapshot from the row the adapter wrote.
func preferencesSave(w http.ResponseWriter, r *http.Request, cfg WebsiteConfig, userID, channel, instanceID string, version int64) {
	// THE CREDENTIAL FIELDS COME FROM THE POST BODY ALONE, like channel, action
	// and version in preferencesWriteHandler: r.PostFormValue reads r.PostForm,
	// which ParseForm fills from the body only. A credential waiting in the URL
	// query string is never seen here — it cannot reach SavePreference, and it
	// appears in no response, redirect or log line.
	urlField := r.PostFormValue(preferencesFormURL)
	tokenField := r.PostFormValue(preferencesFormToken)
	userField := r.PostFormValue(preferencesFormUser)
	if !validPreferenceCredential(channel, urlField, tokenField, userField) {
		// The credential is invalid, so it is NEVER WRITTEN. The response is the
		// fixed invalid message: it cannot say which field was wrong, because that
		// would be a second answer to a question that has one — and a rejected
		// credential leaves the row exactly as it was.
		respondHTML(w, http.StatusBadRequest, preferencesInvalidMessage)
		return
	}

	_, version, _, err := cfg.Preferences.SavePreference(r.Context(), userID, channel, instanceID, version, urlField, tokenField, userField)
	if err != nil {
		preferencesWriteFailed(w, cfg, "web: save notification preference failed", err)
		return
	}

	// The audit record, in the revoke's shape: fixed vocabulary, Warn, written
	// BEFORE the response. It carries the human's id, the channel and the route —
	// identity, not a credential — and NOT THE SUBMITTED FIELDS, not the sealed
	// value. The new version is metadata the page re-renders anyway; it is carried
	// on the PRG redirect below, not in the log.
	cfg.LoggerOr(defaultLogger).Warn("notification preference saved",
		"user_id", userID,
		"channel", channel,
		"route", notificationPreferencesPath,
		"remote", r.RemoteAddr,
	)
	// The PRG carries only the new version as metadata: the adapter returned it from the
	// write, and the redirect hands it to the browser for the re-rendered page. Instance
	// identity is deliberately not carried in the redirect; the next snapshot is read from
	// the page. It is METADATA, not a secret — the submitted credential fields never appear
	// in the redirect.
	http.Redirect(w, r, notificationPreferencesPath+"?version="+strconv.FormatInt(version, 10), http.StatusSeeOther)
}

// preferencesDisable applies the disable action: flip enabled=false at the expected
// (instance_id, version) snapshot, preserving the sealed bytes.
//
// DISABLE NEVER REQUIRES OR ACCEPTS REPLACEMENT SECRET MATERIAL, and that is
// deliberate rather than an omission: a human who wants to turn a channel off must
// not have to re-enter its credential, and a form that asked for one would put a
// secret in a request for no reason. The handler reads no credential field on this
// arm — the submitted url, token and user values, if any, are IGNORED, so a disable
// can never overwrite a credential with replacement material.
//
// A missing row is the fixed not-found/no-op response; a stale or mismatched snapshot is the
// conflict; an already-disabled row at the current snapshot is an idempotent success
// — the write is a no-op the store answers nil for, and the redirect is the same.
func preferencesDisable(w http.ResponseWriter, r *http.Request, cfg WebsiteConfig, userID, channel, instanceID string, version int64) {
	if err := cfg.Preferences.DisablePreference(r.Context(), userID, channel, instanceID, version); err != nil {
		preferencesWriteFailed(w, cfg, "web: disable notification preference failed", err)
		return
	}

	cfg.LoggerOr(defaultLogger).Warn("notification preference disabled",
		"user_id", userID,
		"channel", channel,
		"route", notificationPreferencesPath,
		"remote", r.RemoteAddr,
	)
	http.Redirect(w, r, notificationPreferencesPath, http.StatusSeeOther)
}

// preferencesClear applies the clear action: delete the row at the expected
// (instance_id, version) snapshot.
//
// A missing row is an idempotent no-op — the fixed not-found/no-op response, which
// is the enumeration defence in this matrix's shape: clearing a row that never
// existed and clearing one that did answer the SAME response, so a caller cannot
// probe which channels a user has configured by watching the answers. A stale or mismatched
// snapshot is the conflict: the row moved under the reader, and the delete must not
// land on somebody else's newer write.
func preferencesClear(w http.ResponseWriter, r *http.Request, cfg WebsiteConfig, userID, channel, instanceID string, version int64) {
	deleted, err := cfg.Preferences.ClearPreference(r.Context(), userID, channel, instanceID, version)
	if err != nil {
		preferencesWriteFailed(w, cfg, "web: clear notification preference failed", err)
		return
	}
	if !deleted {
		// The row was not there: an idempotent no-op, answered with the fixed
		// not-found message rather than a redirect. The two states — "nothing to
		// clear" and "cleared" — are deliberately told apart here, because clear is
		// the action whose whole point is removing a row, and a browser that posted
		// clear against a channel it never configured deserves to know nothing was
		// there. The message names no channel and no version, so it reveals nothing
		// about any other row.
		respondHTML(w, http.StatusNotFound, preferencesMissingMessage)
		return
	}

	cfg.LoggerOr(defaultLogger).Warn("notification preference cleared",
		"user_id", userID,
		"channel", channel,
		"route", notificationPreferencesPath,
		"remote", r.RemoteAddr,
	)
	http.Redirect(w, r, notificationPreferencesPath, http.StatusSeeOther)
}

// preferencesWriteFailed maps a write failure onto the matrix's fixed responses and
// logs the error's TYPE.
//
// THE BRANCH ORDER IS THE CONTRACT: a snapshot conflict and a missing row are CLIENT
// facts with their own fixed responses; every other failure — a store blink, a
// cipher failure, a disabled store — is a server fact and answers 500 with the error
// logged by type and never by text. errors.Is is how the sentinels are told apart,
// never a string comparison, because the adapter wraps the store's sentinels with
// %w and errors.Is stays transparent through every layer.
func preferencesWriteFailed(w http.ResponseWriter, cfg WebsiteConfig, logMessage string, err error) {
	switch {
	case errors.Is(err, ErrPreferenceConflict):
		respondHTML(w, http.StatusConflict, preferencesConflictMessage)
	case errors.Is(err, ErrPreferenceNotFound):
		respondHTML(w, http.StatusNotFound, preferencesMissingMessage)
	default:
		cfg.LoggerOr(defaultLogger).Error(logMessage, "error", errLogPreferencesFailed(err))
		respondHTML(w, http.StatusInternalServerError, preferencesInternalMessage)
	}
}

// The sentinels the seam's error contract is built on, declared HERE in the
// package that consumes them so internal/web never imports internal/store to name
// store.ErrNotificationCredentialConflict — the cmd/lever adapter maps the store's
// sentinel onto ErrPreferenceConflict and a missing row onto ErrPreferenceNotFound,
// wrapping with %w so errors.Is stays transparent through every layer. They are
// EXPORTED because the adapter in cmd/lever is the one implementation and it has to
// be able to return them; the handler branches on them with errors.Is, never on a
// string.
var (
	// ErrPreferenceConflict means the compare-and-swap on the expected (instance_id, version)
	// snapshot lost: the row moved to a newer snapshot between the page's read and this write, or
	// the submitted pair did not match it. The handler answers the fixed conflict response.
	ErrPreferenceConflict = errors.New("web: notification preference snapshot conflict")
	// ErrPreferenceNotFound means the row the action named does not exist. Disable
	// against a missing row answers the fixed not-found response; clear against a
	// missing row is an idempotent no-op and does NOT return this sentinel — the
	// store's DeleteNotificationCredential answers (false, nil) for it, and the
	// website answers that with a fixed no-op response rather than an error.
	ErrPreferenceNotFound = errors.New("web: notification preference not found")
)

// knownPreferenceChannel reports whether channel is one the form and the store both
// know. The set is the three notification channels; an unknown channel is refused
// here rather than passed down, because the store's CHECK constraint would refuse it
// anyway and the response would be a 500 for a client fact.
func knownPreferenceChannel(channel string) bool {
	switch channel {
	case "discord", "slack", "pushover":
		return true
	}
	return false
}

// knownPreferenceAction reports whether action is one the matrix defines.
func knownPreferenceAction(action string) bool {
	switch action {
	case preferencesActionSave, preferencesActionDisable, preferencesActionClear:
		return true
	}
	return false
}

// parsePreferenceVersion parses the version half of the form's (instance_id, version) snapshot. A missing, malformed or
// negative value is an error: the snapshot needs a non-negative integer, and version 0
// means "no row" everywhere in this package and in the store.
func parsePreferenceVersion(raw string) (int64, error) {
	if raw == "" {
		return 0, fmt.Errorf("web: preferences version is empty")
	}
	version, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || version < 0 {
		return 0, fmt.Errorf("web: preferences version %q is not a non-negative integer", raw)
	}
	return version, nil
}

// validPreferenceCredential reports whether the submitted fields form a complete,
// valid credential for the channel.
//
// Discord and Slack require ONE valid pinned-host HTTPS webhook: the URL must parse,
// its scheme must be https and its host must be exactly the channel's pinned host.
// The host check is exact equality on hostname — never a suffix match — for the
// reason internal/notify's http.go states: "discord.com.evil.tld" passes HasSuffix
// and would hand lever's webhook token to an attacker's server. The port is stripped
// by Hostname() rather than rejected, because an explicit :443 is the same host.
//
// Pushover requires BOTH token and user: either alone is an incomplete credential,
// and the deployment channel set refuses the same half-configured pair, so the two
// rules cannot disagree.
//
// The fields are validated and then passed to the adapter, which seals them; they
// are never logged or rendered here.
func validPreferenceCredential(channel, urlField, tokenField, userField string) bool {
	switch channel {
	case "discord":
		return pinnedWebhookURL(urlField, preferencesDiscordHost)
	case "slack":
		return pinnedWebhookURL(urlField, preferencesSlackHost)
	case "pushover":
		return tokenField != "" && userField != ""
	}
	return false
}

// pinnedWebhookURL reports whether rawURL is a valid HTTPS URL whose host is exactly
// wantHost.
//
// THE SCHEME IS HTTPS AND NOTHING ELSE, for the reason internal/notify's http.go
// states: all three vendors serve HTTPS, and an http URL would post a LIVE WEBHOOK
// TOKEN IN CLEARTEXT — a bearer credential on the wire. url.Parse accepts both HTTP
// schemes, so the scheme is refused here rather than left to the parser.
//
// The host is u.Hostname(), which drops the port AND the userinfo: a URL like
// "https://evil.tld@discord.com/…" passes the pin and posts to discord.com — the
// userinfo is ignored by the dialer rather than treated as a host, which is safe
// precisely because Hostname() discards it.
func pinnedWebhookURL(rawURL, wantHost string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	return host == wantHost
}
