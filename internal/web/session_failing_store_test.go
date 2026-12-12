// The second SessionStore double: one that fails every call, standing in for a
// database that is configured and unreachable. It lives beside the happy-path
// fake in session_fake_store_test.go's sibling rather than inside it because a
// fake that fails is a different subject from a fake that works.
package web

import (
	"context"
	"errors"
	"time"
)

// failingSessionStore answers every read with an error, standing in for a
// database that is up in configuration and down at runtime.
type failingSessionStore struct{}

// InsertSession always fails.
func (*failingSessionStore) InsertSession(context.Context, string, string, time.Time) error {
	return errStoreDown
}

// SessionByID always fails.
func (*failingSessionStore) SessionByID(context.Context, string) (string, bool, error) {
	return "", false, errStoreDown
}

// DeleteSession always fails.
func (*failingSessionStore) DeleteSession(context.Context, string) error { return errStoreDown }

// DeleteSessionsForUser always fails.
func (*failingSessionStore) DeleteSessionsForUser(context.Context, string) error { return errStoreDown }

// DeleteExpiredSessions always fails.
func (*failingSessionStore) DeleteExpiredSessions(context.Context, time.Time) (int, error) {
	return 0, errStoreDown
}

// errStoreDown is the fake's "the database is unreachable" error.
var errStoreDown = errors.New("store: unreachable")

var _ SessionStore = (*failingSessionStore)(nil)
