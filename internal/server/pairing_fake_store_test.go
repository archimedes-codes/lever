// The test doubles behind the claim route's tests: the auth.PairingStore the
// handler tests drive a REAL auth.PairingService over, and the wrapper that puts
// one of internal/store's own claim sentinels on the fake's error channel.
//
// It is split from the two files that test against it so each stays one readable
// subject: this one is the double and the injection surface,
// handlers_pairing_test.go is the status taxonomy and the body-parsing cases, and
// handlers_pairing_log_test.go is the log stream and the audit record.
// AGENTS.md — "a split file gets a split test file".
package server

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// fakePairingStore is the injected auth.PairingStore the handler tests drive.
//
// A fake SERVICE is impossible — Deps.Pairing is a concrete *auth.PairingService
// with unexported fields — so the real service is built over this fake with
// auth.NewPairingService. That is strictly better here rather than merely forced:
// the behaviour under test is the handler's classification of a claim failure,
// and the real service has to be in the path for that to mean anything.
//
// The method set mirrors auth.PairingStore exactly. There is no `var _`
// assertion because the repo uses none; a drifted fake fails to compile at the
// auth.NewPairingService call site, which is loud and local.
type fakePairingStore struct {
	// claimErr, when set, is returned for every ClaimPairingCode call. It is
	// the whole injection surface: every status the handler maps is produced by
	// wrapping one of internal/store's own exported sentinels in it — see
	// storeClaimErr, which is the only way to get one onto this field.
	claimErr error
	// token is what a successful claim hands back.
	token string
	// codes records the hashes ClaimPairingCode received. It is how a test
	// proves the service hashed the presented code before touching the store,
	// which is the only way a future card that skips the hash shows up at the
	// wire.
	codes []string
	// claimCtx receives the context the claim path passed, so a test can prove
	// the claim-path deadline actually reaches the store. It is a plain field
	// assignment, like codes: nothing in this package drives the fake from more
	// than one goroutine, and the concurrency pin belongs to internal/ratelimit.
	claimCtx context.Context
	// block, when non-nil, is awaited before the claim answers, so a test can
	// hold the claim open until the claim path's deadline fires. A test that
	// sets it must NOT expect a 201, and must not close it: closing it turns
	// every later test on the same fake into a race.
	block chan struct{}
}

// InsertPairingCode implements auth.PairingStore. The claim route never mints,
// so nothing is stored and nothing is asserted about it. The scope is taken and
// ignored for the same reason.
func (*fakePairingStore) InsertPairingCode(_ context.Context, _, _, _, _ string, _ time.Time) error {
	return nil
}

// ClaimPairingCode implements auth.PairingStore. The codeHash argument is
// already HashToken(code): the service hashes before calling, and this records
// the hash rather than any plaintext.
//
// It keeps the context rather than discarding it, because that is the only way a
// deadline test can observe what the claim path did with it.
func (f *fakePairingStore) ClaimPairingCode(ctx context.Context, codeHash string) (string, string, error) {
	f.codes = append(f.codes, codeHash)
	f.claimCtx = ctx
	if f.block != nil {
		// Wait for the claim path's deadline (or for the test to close the
		// channel) so a deadline test can observe what the context did. Never
		// set block in a test that expects a 201.
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-f.block:
		}
	}
	if f.claimErr != nil {
		return "", "", f.claimErr
	}
	return "device-under-test", f.token, nil
}

// DeviceByTokenHash implements auth.PairingStore. The claim route never
// verifies, so it is never called.
func (*fakePairingStore) DeviceByTokenHash(_ context.Context, _ string) (string, string, error) {
	return "", "", errors.New("fake: DeviceByTokenHash must not be called by the claim route")
}

// RevokeDevice implements auth.PairingStore. The claim route never revokes.
func (*fakePairingStore) RevokeDevice(_ context.Context, _ string) error {
	return errors.New("fake: RevokeDevice must not be called by the claim route")
}

// DeviceScopeByTokenHash implements auth.PairingStore. The claim route never
// verifies, so it is never called — and it must not be, which is why the body
// says so rather than answering a device. The other methods of that interface are
// written the same way, and the claim tests depend on those bodies staying
// unreachable. The fourth string is the device's owner id, which the scoped
// lookup carries beside the scope, so a miss is four empties.
func (*fakePairingStore) DeviceScopeByTokenHash(_ context.Context, _ string) (string, string, string, string, error) {
	return "", "", "", "", errors.New("fake: DeviceScopeByTokenHash must not be called by the claim route")
}

// storeClaimErr wraps one of internal/store's own exported claim sentinels the
// way internal/store's classify path wraps it, so errors.Is can see through it.
//
// Identity is what errors.Is compares, not message: a locally-declared
// errors.New with store-shaped text is a DIFFERENT VALUE and satisfies none of
// the handler's arms. These four sentinels — and only these — can.
//
// The outer wrap is the shape auth.PairingService puts on the error on its way
// out ("auth: claim pairing code: %w"), so a chain built here is the chain the
// handler actually receives. It is duplicated rather than delegated to the
// service on purpose: the service is the code under test, so a test that
// borrowed its wrap would stop being a tripwire the day that wrap changed.
func storeClaimErr(sentinel error) error {
	return fmt.Errorf("auth: claim pairing code: %w",
		fmt.Errorf("store: claim pairing code: %w", sentinel))
}
