// Package web — the devices page: the signed-in human's devices, and a revoke form per row.
//
// The devices page: the signed-in human's devices, and a revoke form per row.
//
// THE OWNERSHIP PREDICATE IS THE SECURITY BOUNDARY and it lives in the SQL,
// already written in internal/store: UPDATE devices SET revoked_at = now()
// WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL. This file's half is to
// never let the request name an owner: the user id comes from the Human on the
// context, the device id comes from the form, and the lister proves the pair.
// "Not yours" and "already revoked" are ONE answer — the enumeration defence —
// and because the store method returns nil for both, the handler has nothing to
// branch on: the response is the same PRG redirect either way, which is the
// property TestRevokingAnUnknownDeviceIsTheSameAsRevokingAnotherUsersDevice pins.
//
// internal/web does NOT re-implement the name bounds: auth.sanitizeDeviceName
// is unexported, so it is reached only through Minter, and MintForUser
// sanitises before storing.
package web

import (
	"log/slog"
	"net/http"
)

// The devices page's client-visible messages. Every one is a fixed literal and
// NEVER a wrapped error's text: a wrapped error can carry SQL, a file path or a
// connection string, and these responses go to a browser.
const (
	// devicesUnavailableMessage answers a nil DeviceLister on both the page and
	// the revoke. ONE constant for both is deliberate: it is the same fact — no
	// database is configured — reported by two handlers, and the taxonomy's
	// 503 case.
	devicesUnavailableMessage = "device management is unavailable: lever cannot read your devices right now"
	// devicesInternalMessage is the catch-all. The underlying error is logged,
	// never sent: a driver error can name a host, a constraint or a statement.
	devicesInternalMessage = "the device list could not be read"
)

// devicesHandler answers GET /devices (and the home landing page) with the
// signed-in human's devices.
//
// The user id comes from HumanFrom, never from the request: the page is
// self-scoped by construction, the same rule internal/server's device routes
// follow. The nil-listener check is the FIRST statement, before anything is
// read, per the repo's 503 case.
func devicesHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before anything else: a deployment with no database
		// must not spend a request's worth of work to answer 503.
		if cfg.Devices == nil {
			respondHTML(w, http.StatusServiceUnavailable, devicesUnavailableMessage)
			return
		}

		// Defensive, mirroring internal/server/handlers_devices.go's branch: the
		// route sits behind RequireHumanSession, but a zero Human would query
		// for the empty user id and answer a question about a user that does not
		// exist.
		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		devices, err := cfg.Devices.DevicesForUser(r.Context(), human.ID)
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: list devices failed", "error", err)
			respondHTML(w, http.StatusInternalServerError, devicesInternalMessage)
			return
		}

		data := pageData{Human: human, Devices: devices, BaseURL: baseURLOf(r)}
		if err := renderPageResponse(w, "devices.html", data); err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: render devices page", "error", err)
			respondHTML(w, http.StatusInternalServerError, devicesInternalMessage)
		}
	}
}

// revokeDeviceHandler answers POST /devices/revoke with the CSRF protection
// mounted: it stamps revoked_at on the device ONLY IF it belongs to the caller,
// then redirects back to the devices page (PRG).
//
// The device id comes from the form and the user id from the context, so a
// caller can never revoke a device that is not theirs — the ownership predicate
// is in the store's SQL, and this handler's job is to never hand it an owner
// the request named. A revoke that changes nothing (not yours, already revoked)
// is NOT an error and answers the same redirect as one that does, which is the
// enumeration defence on this route.
func revokeDeviceHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before the body is read: the collaborator check is
		// the taxonomy's 503 case and runs before any parsing.
		if cfg.Devices == nil {
			respondHTML(w, http.StatusServiceUnavailable, devicesUnavailableMessage)
			return
		}

		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		if err := r.ParseForm(); err != nil {
			// A malformed form is a client fact, answered with the same PRG
			// redirect: there is nothing to revoke, and telling the browser
			// "your form was invalid" would be a second answer to a question
			// that has one.
			cfg.LoggerOr(defaultLogger).Warn("web: unreadable revoke form")
			http.Redirect(w, r, devicesPath, http.StatusSeeOther)
			return
		}

		deviceID := r.FormValue("device_id")
		if deviceID == "" {
			http.Redirect(w, r, devicesPath, http.StatusSeeOther)
			return
		}

		err := cfg.Devices.RevokeOwnedDevice(r.Context(), human.ID, deviceID)
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: revoke device failed", "error", err)
			respondHTML(w, http.StatusInternalServerError, devicesInternalMessage)
			return
		}

		// The audit record, in the claim route's shape: fixed vocabulary, Warn,
		// written BEFORE the response. It carries the human and the device id —
		// identity, not a credential — and nothing else.
		cfg.LoggerOr(defaultLogger).Warn("device revoked",
			"user_id", human.ID,
			"device_id", deviceID,
			"route", devicesPath+"/revoke",
			"remote", r.RemoteAddr,
		)
		http.Redirect(w, r, devicesPath, http.StatusSeeOther)
	}
}

// unusedSlogGuard keeps slog imported for the logger type above.
var _ = slog.Default
