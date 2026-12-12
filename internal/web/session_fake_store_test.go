// The SessionStore seam and its in-memory test double.
//
// It is its own file because AGENTS.md splits a test the way it splits a
// production file: session_test.go holds the SessionService tests,
// middleware_test.go the HTTP tests, and both need the same fake. The fake is
// deliberately NOT a database — it is a map guarded by a mutex, which is what
// makes a 503-versus-401 split testable with no Postgres.
//
// TWO FIDELITY NOTES, both mirroring what the schema says:
//
//   - The fake keys its rows by the HASH of the session id, because that is the
//     shape sessions.id_hash has (0004_users_provisioning_and_sessions.sql) and
//     because a fake that keyed by plaintext would let a future bug store the
//     plaintext and still pass.
//   - SessionByID enforces expiry the way the real query's expires_at predicate
//     does: an expired row is NOT FOUND, not "found and expired". The
//     indistinguishability of the two states is therefore a property of the
//     fake as well as of the service.
package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// fakeSessionStore is an in-memory SessionStore. A nil store is never installed
// as one: a nil SessionService is how a deployment with no database says so.
type fakeSessionStore struct {
	mu   sync.Mutex
	rows map[string]fakeSessionRow
}

// fakeSessionRow is one sessions row as this fake sees it.
type fakeSessionRow struct {
	userID    string
	expiresAt time.Time
}

// newFakeSessionStore returns an empty fake.
func newFakeSessionStore() *fakeSessionStore {
	return &fakeSessionStore{rows: map[string]fakeSessionRow{}}
}

// sessionKey is the lowercase hex SHA-256 of a session id — the same
// construction the sessions.id_hash column stores.
func sessionKey(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])
}

// InsertSession stores a row keyed by the hash of its id.
func (f *fakeSessionStore) InsertSession(_ context.Context, sessionID, userID string, expiresAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[sessionKey(sessionID)] = fakeSessionRow{userID: userID, expiresAt: expiresAt}
	return nil
}

// SessionByID returns the owner of a live row. An expired row and a row that
// never existed are the same answer: found == false.
func (f *fakeSessionStore) SessionByID(_ context.Context, sessionID string) (userID string, found bool, _ error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	row, ok := f.rows[sessionKey(sessionID)]
	if !ok {
		return "", false, nil
	}
	if !row.expiresAt.After(time.Now()) {
		return "", false, nil
	}
	return row.userID, true, nil
}

// DeleteSession removes a row. Deleting an id that is not there is not an error.
func (f *fakeSessionStore) DeleteSession(_ context.Context, sessionID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rows, sessionKey(sessionID))
	return nil
}

// DeleteSessionsForUser removes every row one user holds.
func (f *fakeSessionStore) DeleteSessionsForUser(_ context.Context, userID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, row := range f.rows {
		if row.userID == userID {
			delete(f.rows, key)
		}
	}
	return nil
}

// DeleteExpiredSessions deletes every lapsed row and reports how many went.
func (f *fakeSessionStore) DeleteExpiredSessions(_ context.Context, now time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	deleted := 0
	for key, row := range f.rows {
		if !row.expiresAt.After(now) {
			delete(f.rows, key)
			deleted++
		}
	}
	return deleted, nil
}

// liveSessionIDs reports how many rows the fake currently holds a live row for.
// Tests use it to prove a refused sign-in wrote nothing.
func (f *fakeSessionStore) liveSessionIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(f.rows))
	for key := range f.rows {
		ids = append(ids, key)
	}
	return ids
}
