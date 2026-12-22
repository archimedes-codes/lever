// The website's seams and their in-memory test doubles.
//
// It is its own file because four test files need the same fakes —
// oidc_handlers_test.go, handlers_devices_test.go, handlers_mint_test.go and
// render_test.go — and AGENTS.md splits a test file the way it splits a
// production file: the fakes are shared infrastructure, not one subject's
// apparatus.
//
// The fakes record every query they receive, because several acceptance
// criteria are about the ARGUMENTS the handlers pass down: the minted code's
// owner is the signed-in human's id, a revoke is scoped to the caller's user id,
// a device list is read for the caller's user id and nobody else's.
package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// logBuffer is an slog.Handler that appends every record's full rendering to a
// buffer, so a test can assert what a handler logged — and, more importantly,
// what it did NOT: a secret that reached a log line fails the assertion that
// reads the buffer.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// newLogBuffer builds an empty buffer.
func newLogBuffer() *logBuffer {
	return &logBuffer{}
}

// Handle appends the record and all its attributes to the buffer.
func (l *logBuffer) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.buf, "%s %s", r.Level, r.Message)
	r.Attrs(func(a slog.Attr) bool {
		fmt.Fprintf(&l.buf, " %s=%v", a.Key, a.Value)
		return true
	})
	l.buf.WriteByte('\n')
	return nil
}

// Enabled reports every level: the tests want the whole record, not a sample.
func (l *logBuffer) Enabled(context.Context, slog.Level) bool { return true }

// WithAttrs is the no-op the interface requires; the buffer holds every record.
func (l *logBuffer) WithAttrs([]slog.Attr) slog.Handler { return l }

// WithGroup is the no-op the interface requires.
func (l *logBuffer) WithGroup(string) slog.Handler { return l }

// Logger returns an slog.Logger writing into this buffer.
func (l *logBuffer) Logger() *slog.Logger {
	return slog.New(l)
}

// String renders everything logged so far.
func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// fakeDeviceLister is an in-memory DeviceLister. It is deliberately a map keyed
// by owner, because that is the shape of the real ownership predicate: a list
// reads only one owner's devices and a revoke stamps revoked_at only where the
// (id, owner) pair matches.
type fakeDeviceLister struct {
	mu      sync.Mutex
	devices map[string][]Device // owner user id -> devices, as listed
	// revoked records the (userID, deviceID) pairs the handler asked to revoke.
	revoked []revokeCall
	// listErr, when set, is returned by DevicesForUser.
	listErr error
	// revokeErr, when set, is returned by RevokeOwnedDevice.
	revokeErr error
}

// revokeCall is one RevokeOwnedDevice request as the fake recorded it.
type revokeCall struct {
	userID   string
	deviceID string
}

// newFakeDeviceLister seeds the fake with one owner's devices.
func newFakeDeviceLister(owner string, devices ...Device) *fakeDeviceLister {
	f := &fakeDeviceLister{devices: map[string][]Device{}}
	if len(devices) > 0 {
		f.devices[owner] = append([]Device{}, devices...)
	}
	return f
}

// DevicesForUser returns the owner's devices. A user with nothing gets an empty
// slice and no error, which is a state rather than a failure — the same contract
// *store.PG.DevicesForUser documents.
func (f *fakeDeviceLister) DevicesForUser(_ context.Context, userID string) ([]Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	return append([]Device{}, f.devices[userID]...), nil
}

// RevokeOwnedDevice records the request. It does not mutate the fake's map:
// whether "not yours" and "already revoked" collapse is the HANDLER's property
// to prove, and the fake answers nil for every request the way the real store
// does, so a handler that branched on the answer could not tell the states apart
// even in principle.
func (f *fakeDeviceLister) RevokeOwnedDevice(_ context.Context, userID, deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, revokeCall{userID: userID, deviceID: deviceID})
	return f.revokeErr
}

// fakePresenceReader is an in-memory PresenceReader. It is keyed by owner for the
// reason fakeDeviceLister is: the acceptance criterion "the Reachable column shows
// the CALLER's leases" is about the ARGUMENT the handler passes, and a device page
// that rendered another human's leases would be invisible to a fake that ignored
// the id.
//
// THE LEASES IT HANDS BACK ARE NOT FILTERED BY EXPIRY, and that is deliberate rather
// than lazy. internal/web has no clock of its own to hand a lease — LiveForUser takes
// no `now` (presence_reader.go's header says why) — so filtering here would mean the
// fake reaching for time.Now() and the test sleeping, which is exactly the thing
// presence.Registry's `now` parameter exists to avoid. What the fake guarantees
// instead is that every lease it returns is a LIVE one at the instant the test asks
// for it, which is the contract LiveForUser documents; whether an expired lease
// renders as blank is the TEMPLATE's property and
// TestReachableColumnShowsNothingForADeviceWithNoLiveLease is where it is proven.
type fakePresenceReader struct {
	mu      sync.Mutex
	leases  map[string][]Presence // owner user id -> leases, newest first
	queried []string              // the user ids LiveForUser was asked about
	listErr error
}

// newFakePresenceReader builds an empty fake: no human has a live lease.
func newFakePresenceReader() *fakePresenceReader {
	return &fakePresenceReader{leases: map[string][]Presence{}}
}

// set seeds one owner's leases, in the order given, which is the order the handler
// will render them in.
func (f *fakePresenceReader) set(userID string, leases ...Presence) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leases[userID] = append([]Presence{}, leases...)
}

// LiveForUser returns the owner's leases. A user with no lease gets an EMPTY SLICE
// and no error, which is a state rather than a failure: it is what a human whose
// laptop is closed looks like, and the Reachable column's blank cell is its
// rendering.
func (f *fakePresenceReader) LiveForUser(_ context.Context, userID string) ([]Presence, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queried = append(f.queried, userID)
	if f.listErr != nil {
		return nil, f.listErr
	}
	return append([]Presence{}, f.leases[userID]...), nil
}

// fakeDecisionRelay is an in-memory DecisionRelayer. It records every answer the
// handler relayed, because the acceptance criteria on this route are about the
// ARGUMENTS: the target the body named, the key the body named, the decision as one
// of the two members, and — the field no device-token route could supply — the human
// who answered.
//
// delivered and err are settable per test rather than derived, because the two
// answers the seam owes are NOT INTERCHANGEABLE and a handler that collapsed them
// would pass any fake that only ever answered one.
type fakeDecisionRelay struct {
	mu        sync.Mutex
	relayed   []relayDecisionCall
	delivered bool
	err       error
}

// relayDecisionCall is one RelayDecision request as the fake recorded it.
type relayDecisionCall struct {
	targetID  string
	requestID string
	decision  string
	humanID   string
}

// newFakeDecisionRelay builds a relay that delivers.
func newFakeDecisionRelay() *fakeDecisionRelay {
	return &fakeDecisionRelay{delivered: true}
}

// RelayDecision records the request and answers the configured pair.
func (f *fakeDecisionRelay) RelayDecision(_ context.Context, targetID, requestID, decision, humanID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.relayed = append(f.relayed, relayDecisionCall{
		targetID:  targetID,
		requestID: requestID,
		decision:  decision,
		humanID:   humanID,
	})
	return f.delivered, f.err
}

// calls returns what was relayed so far.
func (f *fakeDecisionRelay) calls() []relayDecisionCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]relayDecisionCall{}, f.relayed...)
}

// fakeControlOwnership is an in-memory ControlOwnership. It records every question
// the handler asked, because the acceptance criterion on the decision route's
// ownership gate is about ORDER: a miss must stop the answer before the relay is
// reached, and a fake that only ever answered yes cannot show that.
//
// owned is the answer every (userID, deviceID) pair gets, which is deliberately
// coarser than a per-device table: the seam's contract is one bool, and a fake that
// modelled ownership per pair would be modelling the store's SQL rather than the
// handler's gate. err is settable so the 500 arm — a read that FAILED, which is a
// different fact from a miss — is reachable.
type fakeControlOwnership struct {
	mu    sync.Mutex
	owned bool
	err   error
	asked []ownershipCall
	// afterRelay, when true, records that the relay had ALREADY been called by the
	// time this question arrived. It is how a test asserts the gate ran FIRST
	// without depending on goroutine timing.
	afterRelay func()
}

// ownershipCall is one OwnsDevice question as the fake recorded it.
type ownershipCall struct {
	userID   string
	deviceID string
}

// newFakeControlOwnership builds an ownership seam that says every device is the
// caller's, which is the happy-path configuration.
func newFakeControlOwnership() *fakeControlOwnership {
	return &fakeControlOwnership{owned: true}
}

// OwnsDevice records the question and answers the configured pair.
func (f *fakeControlOwnership) OwnsDevice(_ context.Context, userID, deviceID string) (bool, error) {
	f.mu.Lock()
	observed := f.afterRelay
	f.asked = append(f.asked, ownershipCall{userID: userID, deviceID: deviceID})
	owned, err := f.owned, f.err
	f.mu.Unlock()
	if observed != nil {
		observed()
	}
	return owned, err
}

// calls returns the questions asked so far.
func (f *fakeControlOwnership) calls() []ownershipCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ownershipCall{}, f.asked...)
}

// notOwned makes every question answer false, which is the "not yours" configuration.
func (f *fakeControlOwnership) notOwned() *fakeControlOwnership {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.owned = false
	return f
}

// fakeMinter is an in-memory Minter. Every mint records the owner the handler
// passed, because the acceptance criterion "the minted code's user_id is the
// signed-in human's id" is about exactly that argument.
type fakeMinter struct {
	mu sync.Mutex
	// minted records the (userID, deviceName) pairs the handler asked to mint.
	minted []mintCall
	// code is the plaintext code every mint returns. It is a fixed value so a
	// test can assert where it appears in the response and that it appears
	// nowhere in the log.
	code string
	// err, when set, is returned instead of a code.
	err error
}

// mintCall is one MintForUser request as the fake recorded it.
type mintCall struct {
	userID     string
	deviceName string
}

// newFakeMinter builds a minter that hands out the given code.
func newFakeMinter(code string) *fakeMinter {
	return &fakeMinter{code: code}
}

// MintForUser records the request and returns the configured code.
func (m *fakeMinter) MintForUser(_ context.Context, userID, deviceName string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return "", m.err
	}
	m.minted = append(m.minted, mintCall{userID: userID, deviceName: deviceName})
	return m.code, nil
}

// errFakeStoreDown stands in for a store failure a handler must answer as a
// server failure rather than as a client fact.
var errFakeStoreDown = errors.New("fake: the store is down")

// fakeUserStore is an in-memory stand-in for auth.UserService's Provision.
//
// WHY A FAKE RATHER THAN *auth.UserService: internal/web must not import
// internal/auth (the dependency rule is web -> {oidc, config}), so the website
// consumes a Provisioner seam declared here, and this fake is that seam's test
// double. The REAL provisioning behaviour — upsert semantics, the second login
// not creating a second row — is internal/auth's own tested territory; what
// this fake proves is that the website calls Provision with the verified
// identity's label and subject, exactly once per successful callback.
type fakeUserStore struct {
	mu    sync.Mutex
	users map[string]fakeUserRow // subject -> row
	order []string
}

// fakeUserRow is one provisioned user as the fake recorded it.
//
// The address and its verification flag are recorded because the callback is the
// only production path from a verified identity to the writer, and a fake that
// dropped them would let the seam widen while every production login kept passing
// nil — which is the failure mode ADR 0008's criterion exists to catch.
type fakeUserRow struct {
	id            string
	issuerLabel   string
	subject       string
	email         *string
	emailVerified bool
}

// newFakeUserStore builds an empty fake.
func newFakeUserStore() *fakeUserStore {
	return &fakeUserStore{users: map[string]fakeUserRow{}}
}

// Provision returns the user for (issuerLabel, subject), creating it on first
// sight — the same contract auth.UserService.Provision documents, including
// that a repeat call returns the SAME id rather than a second row.
//
// The address is recorded on the row it creates and is NOT refreshed on a repeat
// call, which matches the real store's behaviour only in part: store_users.go's
// upsertUserSQL DOES refresh it under the DO UPDATE arm. The difference is
// deliberate and recorded rather than accidental — this fake's subject is "what
// did the callback hand over", and a callback test that needs the refresh
// assertion reads the recorded row rather than a second call's return value.
func (f *fakeUserStore) Provision(_ context.Context, issuerLabel, subject string, email *string, emailVerified bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := issuerLabel + "/" + subject
	if row, ok := f.users[key]; ok {
		return row.id, nil
	}
	id := fmt.Sprintf("user-%d", len(f.users)+1)
	f.users[key] = fakeUserRow{
		id:            id,
		issuerLabel:   issuerLabel,
		subject:       subject,
		email:         email,
		emailVerified: emailVerified,
	}
	f.order = append(f.order, key)
	return id, nil
}

// count reports how many users exist.
func (f *fakeUserStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.users)
}

// bySubject returns the row provisioned under the given subject.
func (f *fakeUserStore) bySubject(subject string) (fakeUserRow, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, row := range f.users {
		if row.subject == subject {
			return row, true
		}
	}
	return fakeUserRow{}, false
}

// lastIssuerLabel returns the label of the most recent provision.
func (f *fakeUserStore) lastIssuerLabel() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.order) == 0 {
		return ""
	}
	return f.users[f.order[len(f.order)-1]].issuerLabel
}

// fakeNotificationPreferences is an in-memory NotificationPreferences. It is keyed
// by owner and channel, because that is the shape of the real ownership predicate:
// every statement carries `WHERE user_id = $1 AND channel = $2`, and a fake that
// ignored the id would let a handler that scoped wrong pass unnoticed.
//
// The fake records every call it receives, because several acceptance criteria are
// about the ARGUMENTS the handler passes down: the save is scoped to the caller's id,
// the disable and clear carry the CAS version the page showed, and a disable never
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

// SavePreference records the request and answers the configured result. It does not
// mutate the fake's map: whether the write landed is the adapter's and the store's
// property, and the fake answers the way a successful store write does.
func (f *fakeNotificationPreferences) SavePreference(_ context.Context, userID, channel string, expectedVersion int64, url, token, user string) (int64, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.saveErr != nil {
		return 0, time.Time{}, f.saveErr
	}
	f.saves = append(f.saves, preferenceSaveCall{
		userID: userID, channel: channel, expectedVersion: expectedVersion,
		url: url, token: token, user: user,
	})
	version := f.newVersion
	if version == 0 {
		version = expectedVersion + 1
	}
	return version, preferencesTime(), nil
}

// DisablePreference records the request and answers the configured error. It answers
// nil for EVERY request the way the real store does for an already-disabled row, so a
// handler that branched on the answer could not tell the states apart even in
// principle.
func (f *fakeNotificationPreferences) DisablePreference(_ context.Context, userID, channel string, expectedVersion int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disableErr != nil {
		return f.disableErr
	}
	f.disables = append(f.disables, preferenceVersionCall{userID: userID, channel: channel, expectedVersion: expectedVersion})
	return nil
}

// ClearPreference records the request and answers the configured deleted flag and
// error. A missing row is (false, nil) — the store's idempotent no-op — and the fake
// answers it the same way.
func (f *fakeNotificationPreferences) ClearPreference(_ context.Context, userID, channel string, expectedVersion int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clearErr != nil {
		return false, f.clearErr
	}
	f.clears = append(f.clears, preferenceVersionCall{userID: userID, channel: channel, expectedVersion: expectedVersion})
	return f.deleted, nil
}

// fakeSessionIDFor signs a user in through a REAL SessionService over the fake
// store and returns the minted session id. Every authenticated-handler test
// goes through it, so the service, the store and the cookie are all the real
// ones rather than faked at the wrong layer.
func fakeSessionIDFor(t *testing.T, store SessionStore, userID string) string {
	t.Helper()
	svc := NewSessionService(store, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	if svc == nil {
		t.Fatal("NewSessionService refused a valid config")
	}
	sessionID, err := svc.SignIn(context.Background(), userID)
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	return sessionID
}

// sessionCookieHeader renders the Set-Cookie value for a session id, using the
// package's own builder so the test exercises the same attribute set production
// does.
func sessionCookieHeader(t *testing.T, sessionID string) *http.Cookie {
	t.Helper()
	header := SessionCookieHeader(sessionID, CookieOptions{BaseURL: "http://127.0.0.1:1", Env: config.EnvDev, TTL: time.Hour})
	if header == "" {
		t.Fatal("SessionCookieHeader rendered nothing")
	}
	cookies := (&http.Response{Header: http.Header{"Set-Cookie": []string{header}}}).Cookies()
	if len(cookies) != 1 {
		t.Fatalf("SessionCookieHeader rendered %d cookies, want 1", len(cookies))
	}
	return cookies[0]
}

// fakeSettingsReader is an in-memory SettingsReader. It is keyed by owner and
// records the id every call was made with, for the reason fakeDeviceLister is:
// several acceptance criteria are about the ARGUMENT the handler passes down, and
// "the reset is scoped to the caller" is only observable through that argument.
//
// The two rows are independent, so a test can hold settings for one human while
// another human has never pushed — the second case in handlers_settings_test.go.
type fakeSettingsReader struct {
	mu        sync.Mutex
	rows      map[string]SettingsStatus // owner user id -> metadata
	resets    []string                  // the user ids ResetSettings was asked about
	statusErr error
	resetErr  error
}

// newFakeSettingsReader builds an empty fake: no owner has pushed.
func newFakeSettingsReader() *fakeSettingsReader {
	return &fakeSettingsReader{rows: map[string]SettingsStatus{}}
}

// set seeds one owner's metadata.
func (f *fakeSettingsReader) set(userID string, status SettingsStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[userID] = status
}

// SettingsStatusFor returns the owner's metadata. A user with no row gets the
// zero value — HasSettings false, version 0, zero time — and no error, which is
// the contract store.ReadUserSettings documents and the reason the page has an
// empty state rather than a failure.
func (f *fakeSettingsReader) SettingsStatusFor(_ context.Context, userID string) (SettingsStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return SettingsStatus{}, f.statusErr
	}
	return f.rows[userID], nil
}

// ResetSettings records the user id and answers nil for EVERY id, including one
// with no row: whether "there was nothing to delete" and "the row was deleted"
// collapse is the HANDLER's property to prove, and the fake answers the way
// store.DeleteUserSettings does — a miss is not an error — so a handler that
// branched on the answer could not tell the two states apart even in principle.
func (f *fakeSettingsReader) ResetSettings(_ context.Context, userID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resets = append(f.resets, userID)
	delete(f.rows, userID)
	return f.resetErr
}
