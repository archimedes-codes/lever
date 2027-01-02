// The dedicated current-data overview for GET /.
//
// Task 2 of the management-console plan binds GET / to its own handler instead
// of sharing devicesHandler with GET /devices. The two pages answer different
// questions: /devices is about installations and their revocation, while / is
// the personal console's landing view — named installations, current settings
// metadata and current sync metadata, composed from the existing seams.
//
// THE DEGRADATION RULE IS THE FILE'S WHOLE SUBJECT. cfg.Devices == nil is the
// existing whole-page unavailable response, kept verbatim. Every OTHER
// collaborator — Presence, Settings, Sync — and every per-section read error
// degrades to an explicit "unavailable" card without failing the whole page.
// A page that renders the installations it could read and says plainly what it
// could not is the honest answer; a whole-page 503 for a missing settings
// reader would throw away real data.
//
// NO STATE CLAIMS. The page never says a device is online or offline, never
// claims a backup succeeded, and never infers client application from a server
// version. Presence is recent evidence of reachability only; the settings and
// sync sections carry metadata timestamps, not backup history.
package web

import (
	"net/http"
	"time"
)

// The overview's client-visible messages. Fixed literals, never a wrapped
// error's text.
const (
	// overviewUnavailableMessage answers a nil DeviceLister: the same fact as
	// devicesUnavailableMessage, reported by the overview's own route.
	overviewUnavailableMessage = "device management is unavailable: lever cannot read your devices right now"
	// overviewInternalMessage is the catch-all on a device-list read failure.
	overviewInternalMessage = "the device list could not be read"
	// overviewSectionUnavailable is the card text for a section whose
	// collaborator is nil or whose read failed.
	overviewSectionUnavailable = "Unavailable right now."
)

// overviewHandler answers GET / with the signed-in human's current data.
//
// The user id comes from HumanFrom, never from the request. The nil-Devices
// check is the FIRST statement, per the repo's 503 case; every other
// collaborator degrades per section.
func overviewHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg.Devices == nil {
			respondHTML(w, http.StatusServiceUnavailable, overviewUnavailableMessage)
			return
		}

		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		devices, err := cfg.Devices.DevicesForUser(r.Context(), human.ID)
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: list devices failed", "error", err)
			respondHTML(w, http.StatusInternalServerError, overviewInternalMessage)
			return
		}

		data := pageData{
			Human:   human,
			Devices: devices,
			BaseURL: baseURLOf(r),
			Now:     time.Now(),
		}

		// Presence degrades to an unavailable card, never a whole-page failure.
		if cfg.Presence != nil {
			presence, err := cfg.Presence.LiveForUser(r.Context(), human.ID)
			if err != nil {
				cfg.LoggerOr(defaultLogger).Error("web: read presence failed",
					"error", err, "user_id", human.ID)
				data.OverviewPresenceUnavailable = true
			} else {
				data.Presence = presence
			}
		} else {
			data.OverviewPresenceUnavailable = true
		}

		// Settings degrades per section.
		if cfg.Settings != nil {
			status, err := cfg.Settings.SettingsStatusFor(r.Context(), human.ID)
			if err != nil {
				cfg.LoggerOr(defaultLogger).Error("web: read settings status failed",
					"error", errLogSettingsFailed(err))
				data.OverviewSettingsUnavailable = true
			} else {
				data.Settings = status
			}
		} else {
			data.OverviewSettingsUnavailable = true
		}

		// Sync degrades per section.
		if cfg.Sync != nil {
			manifest, err := cfg.Sync.SyncManifestFor(r.Context(), human.ID)
			if err != nil {
				cfg.LoggerOr(defaultLogger).Error("web: read sync manifest failed",
					"error", errLogSyncFailed(err))
				data.OverviewSyncUnavailable = true
			} else {
				data.Sync = &manifest
			}
		} else {
			data.OverviewSyncUnavailable = true
		}

		if err := renderPageResponse(w, "overview.html", data); err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: render overview page", "error", err)
			respondHTML(w, http.StatusInternalServerError, overviewInternalMessage)
		}
	}
}
