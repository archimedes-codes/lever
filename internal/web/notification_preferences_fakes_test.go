// The notification-preferences fake: an in-memory NotificationPreferences
// keyed by owner and channel, plus the call-record types its methods fill.
//
// It lives in its own file because fakes_test.go crossed the 600-line
// tripwire in the same commit that added this fake — AGENTS.md's rule is
// that the split happens in the commit that grows the file. The fake is
// shared by handlers_notification_preferences_test.go and its siblings;
// it records every call because several acceptance criteria are about the
// ARGUMENTS the handler passes down, and the leak assertions read the
// recorded credential fields rather than the request.
package web

import (
	"context"
	"sync"
	"time"
)

// preferencesTestInstanceID is the canonical UUID used by existing-row fixtures.
// Create fixtures deliberately leave InstanceID empty and use version zero.
const preferencesTestInstanceID = "123e4567-e89b-42d3-a456-426614174000"

// preferencesSavedInstanceID is deliberately different from the submitted
// incarnation. The handler must not copy a SavePreference result into its PRG
// redirect, even when the collaborator returns a new instance id.
const preferencesSavedInstanceID = "saved-instance-id"

// fakeNotificationPreferences is an in-memory NotificationPreferences. It is keyed
// by owner and channel, because that is the shape of the real ownership predicate:
// every statement carries `WHERE user_id = $1 AND channel = $2`, and a fake that
// ignored the id would let a handler that scoped wrong pass unnoticed.
//
// The fake records every call it receives, because several acceptance criteria are
// about the ARGUMENTS the handler passes down: the save is scoped to the caller's id,
// the disable and clear carry the (instance_id, version) snapshot the page showed, and a disable never
// carries credential fields — the fake's disable call has no field for one, so a
// handler that tried to pass replacement material could not even express it.
type fakeNotificationPreferences struct {
	mu sync.Mutex
	// rows holds one ChannelStatus per (owner, channel).
	rows map[string]ChannelStatus
	// saves records every SavePreference call.
	saves []preferenceSaveCall
	// disables records every DisablePreference call.
	disables []preferenceVersionCall
	// clears records every ClearPreference call.
	clears []preferenceVersionCall
	// deleted is the answer ClearPreference gives; false models a missing row.
	deleted bool
	// newVersion is the version SavePreference returns on success.
	newVersion int64
	// savedInstanceID is the distinct incarnation SavePreference returns on success.
	savedInstanceID string
	// statusErr, saveErr, disableErr and clearErr, when set, are returned instead.
	statusErr  error
	saveErr    error
	disableErr error
	clearErr   error
}

// preferenceSaveCall is one SavePreference request as the fake recorded it. It
// carries the credential FIELDS because the handler passes them verbatim — the fake
// is where a test can see what the handler submitted, and the leak assertions read
// the recorded values rather than the request.
type preferenceSaveCall struct {
	userID          string
	channel         string
	instanceID      string
	expectedVersion int64
	url             string
	token           string
	user            string
}

// preferenceVersionCall is one DisablePreference or ClearPreference request as the
// fake recorded it. It carries NO credential field, on purpose: the disable and clear
// arms never accept replacement secret material, and the fake's shape is the pin.
type preferenceVersionCall struct {
	userID          string
	channel         string
	instanceID      string
	expectedVersion int64
}

// newFakeNotificationPreferences builds an empty fake: no owner has a row.
func newFakeNotificationPreferences() *fakeNotificationPreferences {
	return &fakeNotificationPreferences{rows: map[string]ChannelStatus{}}
}

// set seeds one owner's status for one channel, keyed by the status's Channel.
func (f *fakeNotificationPreferences) set(userID string, status ChannelStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[userID+"/"+status.Channel] = status
}

// PreferencesFor returns the owner's rows as one entry per known channel, in the
// fixed order discord, slack, pushover. A user with no rows gets three
// Configured-false entries and no error, which is the contract the real adapter
// documents.
func (f *fakeNotificationPreferences) PreferencesFor(_ context.Context, userID string) ([]ChannelStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	out := make([]ChannelStatus, 0, 3)
	for _, channel := range []string{"discord", "slack", "pushover"} {
		if status, ok := f.rows[userID+"/"+channel]; ok {
			out = append(out, status)
			continue
		}
		out = append(out, ChannelStatus{Channel: channel})
	}
	return out, nil
}

// SavePreference records the request and returns a distinct saved incarnation and
// the configured version. A create has an empty submitted instance id; an existing-row
// fixture supplies the canonical UUID alongside its nonzero version.
func (f *fakeNotificationPreferences) SavePreference(_ context.Context, userID, channel, instanceID string, expectedVersion int64, url, token, user string) (string, int64, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.saveErr != nil {
		return "", 0, time.Time{}, f.saveErr
	}
	f.saves = append(f.saves, preferenceSaveCall{
		userID: userID, channel: channel, instanceID: instanceID, expectedVersion: expectedVersion,
		url: url, token: token, user: user,
	})
	version := f.newVersion
	if version == 0 {
		version = expectedVersion + 1
	}
	return f.savedInstanceID, version, preferencesTime(), nil
}

// DisablePreference records the (instance_id, version) snapshot and answers the configured error.
// It answers nil for EVERY request the way the real store does for an already-disabled row at the
// same snapshot, so a handler that branched on the answer could not tell the states apart even in
// principle.
func (f *fakeNotificationPreferences) DisablePreference(_ context.Context, userID, channel, instanceID string, expectedVersion int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disableErr != nil {
		return f.disableErr
	}
	f.disables = append(f.disables, preferenceVersionCall{userID: userID, channel: channel, instanceID: instanceID, expectedVersion: expectedVersion})
	return nil
}

// ClearPreference records the request and answers the configured deleted flag and
// error. A missing row is (false, nil) — the store's idempotent no-op — and the fake
// answers it the same way.
func (f *fakeNotificationPreferences) ClearPreference(_ context.Context, userID, channel, instanceID string, expectedVersion int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clearErr != nil {
		return false, f.clearErr
	}
	f.clears = append(f.clears, preferenceVersionCall{userID: userID, channel: channel, instanceID: instanceID, expectedVersion: expectedVersion})
	return f.deleted, nil
}
