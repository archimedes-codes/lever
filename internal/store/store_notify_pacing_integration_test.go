//go:build integration

package store

import (
	"testing"
	"time"
)

// TestProviderPacingReserveReleaseCooldownAndFencing proves the durable pacing
// lifecycle against real PostgreSQL: atomic all-key reservation, blocking a
// second worker while reserved or cooling down, fenced release (stale token is
// a no-op), monotonic cooldown advancement, and idle purge.
func TestProviderPacingReserveReleaseCooldownAndFencing(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	keys := []string{"user:discord:inst-1", "deployment:slack"}

	// First worker acquires all keys atomically.
	token1, wait, acquired, err := p.ReserveProviderPacing(ctx, keys, time.Minute)
	if err != nil {
		t.Fatalf("first ReserveProviderPacing() err = %v", err)
	}
	if !acquired || token1 == "" || wait != 0 {
		t.Fatalf("first reserve = (token=%q, wait=%v, acquired=%v), want acquired with token", token1, wait, acquired)
	}

	// Second worker sharing even one key is deferred with a short bounded re-check
	// wait (<= 5s) rather than the full reservation lease, leaving the reservation untouched.
	token2, wait2, acquired2, err := p.ReserveProviderPacing(ctx, []string{"deployment:slack", "user:pushover:inst-2"}, time.Minute)
	if err != nil {
		t.Fatalf("second ReserveProviderPacing() err = %v", err)
	}
	if acquired2 || token2 != "" || wait2 <= 0 || wait2 > reservedRecheckCapSeconds*time.Second {
		t.Fatalf("second reserve = (token=%q, wait=%v, acquired=%v), want deferred with wait in (0, %ds]", token2, wait2, acquired2, reservedRecheckCapSeconds)
	}

	// An unrelated key can still be reserved concurrently without blocking.
	tokenUnrelated, _, acquiredUnrelated, err := p.ReserveProviderPacing(ctx, []string{"user:pushover:inst-2"}, time.Minute)
	if err != nil || !acquiredUnrelated || tokenUnrelated == "" {
		t.Fatalf("unrelated reserve = (token=%q, acquired=%v, err=%v), want acquired", tokenUnrelated, acquiredUnrelated, err)
	}
	if err := p.ReleaseProviderPacing(ctx, tokenUnrelated, nil); err != nil {
		t.Fatalf("release unrelated err = %v", err)
	}

	// A stale token cannot release or overwrite token1's reservation.
	if err := p.ReleaseProviderPacing(ctx, "00000000-0000-0000-0000-000000000000", map[string]time.Duration{
		"deployment:slack": 10 * time.Minute,
	}); err != nil {
		t.Fatalf("stale ReleaseProviderPacing() err = %v", err)
	}
	_, _, acquiredAfterStale, err := p.ReserveProviderPacing(ctx, []string{"deployment:slack"}, time.Minute)
	if err != nil || acquiredAfterStale {
		t.Fatalf("stale release cleared reservation: acquired=%v err=%v", acquiredAfterStale, err)
	}

	// Real token1 releases both keys and sets a 30s cooldown on deployment:slack only.
	if err := p.ReleaseProviderPacing(ctx, token1, map[string]time.Duration{
		"deployment:slack": 30 * time.Second,
	}); err != nil {
		t.Fatalf("ReleaseProviderPacing(token1) err = %v", err)
	}

	// user:discord:inst-1 had 0 cooldown so it is immediately reservable again.
	token3, _, acquired3, err := p.ReserveProviderPacing(ctx, []string{"user:discord:inst-1"}, time.Minute)
	if err != nil || !acquired3 {
		t.Fatalf("reserve cleared key = (acquired=%v, err=%v), want true, nil", acquired3, err)
	}
	if err := p.ReleaseProviderPacing(ctx, token3, nil); err != nil {
		t.Fatalf("release token3 err = %v", err)
	}

	// deployment:slack is still cooling down with the full uncapped 30s cooldown.
	_, cooldownWait, acquiredCool, err := p.ReserveProviderPacing(ctx, []string{"deployment:slack"}, time.Minute)
	if err != nil || acquiredCool || cooldownWait < 25*time.Second {
		t.Fatalf("reserve cooling key = (wait=%v, acquired=%v, err=%v), want deferred with wait >= 25s", cooldownWait, acquiredCool, err)
	}

	// Active cooldown row is NOT purged even if updated_at is backdated.
	if _, err := p.Pool().Exec(ctx, `UPDATE notification_provider_pacing SET updated_at = now() - interval '30 days'`); err != nil {
		t.Fatalf("backdate updated_at: %v", err)
	}
	purged, err := p.PurgeProviderPacing(ctx, 14*24*time.Hour)
	if err != nil {
		t.Fatalf("PurgeProviderPacing() err = %v", err)
	}
	if purged != 2 {
		// user:discord:inst-1 and user:pushover:inst-2 are idle & old; deployment:slack still has active cooldown.
		t.Errorf("PurgeProviderPacing() purged %d rows, want 2 (active cooldown must survive)", purged)
	}
}
