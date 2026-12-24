package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestProviderPacingMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG
	ctx := context.Background()

	if _, _, _, err := p.ReserveProviderPacing(ctx, []string{"deployment:discord"}, time.Minute); !errors.Is(err, ErrDisabled) {
		t.Errorf("ReserveProviderPacing() err = %v, want ErrDisabled", err)
	}
	if err := p.ReleaseProviderPacing(ctx, "00000000-0000-0000-0000-000000000001", nil); !errors.Is(err, ErrDisabled) {
		t.Errorf("ReleaseProviderPacing() err = %v, want ErrDisabled", err)
	}
	if _, err := p.PurgeProviderPacing(ctx, 24*time.Hour); !errors.Is(err, ErrDisabled) {
		t.Errorf("PurgeProviderPacing() err = %v, want ErrDisabled", err)
	}
}

func TestCanonicalPacingKeysDeduplicatesSortsAndSkipsEmpty(t *testing.T) {
	got := canonicalPacingKeys([]string{"user:slack:b", "", "deployment:discord", "user:slack:b", "deployment:email"})
	want := []string{"deployment:discord", "deployment:email", "user:slack:b"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("canonicalPacingKeys() = %v, want %v", got, want)
	}
	if got := canonicalPacingKeys([]string{"", ""}); len(got) != 0 {
		t.Errorf("canonicalPacingKeys(empty) = %v, want empty", got)
	}
}

func TestProviderPacingSQLPinsLockOrderFencingAndMonotonicCooldown(t *testing.T) {
	if !strings.Contains(lockProviderPacingKeysSQL, "ORDER BY pacing_key") || !strings.Contains(lockProviderPacingKeysSQL, "FOR UPDATE") {
		t.Errorf("lockProviderPacingKeysSQL must lock in canonical pacing_key order:\n%s", lockProviderPacingKeysSQL)
	}
	if strings.Contains(lockProviderPacingKeysSQL, "SKIP LOCKED") {
		t.Errorf("lockProviderPacingKeysSQL must not use SKIP LOCKED on key-addressed pacing rows:\n%s", lockProviderPacingKeysSQL)
	}
	if !strings.Contains(lockProviderPacingByTokenSQL, "ORDER BY pacing_key") || !strings.Contains(lockProviderPacingByTokenSQL, "FOR UPDATE") {
		t.Errorf("lockProviderPacingByTokenSQL must lock held keys in canonical pacing_key order:\n%s", lockProviderPacingByTokenSQL)
	}
	if !strings.Contains(lockProviderPacingKeysSQL, "LEAST(COALESCE(EXTRACT(EPOCH FROM (reserved_until - now())), 0), $2::double precision)") {
		t.Errorf("lockProviderPacingKeysSQL must bound reservation-only recheck wait while keeping cooldown_until uncapped:\n%s", lockProviderPacingKeysSQL)
	}
	if !strings.Contains(releaseProviderPacingKeyWithCooldownSQL, "AND reserve_token = $2::uuid") {
		t.Errorf("releaseProviderPacingKeyWithCooldownSQL must fence on reserve_token:\n%s", releaseProviderPacingKeyWithCooldownSQL)
	}
	if !strings.Contains(releaseProviderPacingKeyWithCooldownSQL, "cooldown_until IS NULL OR cooldown_until < now()") {
		t.Errorf("releaseProviderPacingKeyWithCooldownSQL must advance cooldown_until monotonically:\n%s", releaseProviderPacingKeyWithCooldownSQL)
	}
	if !strings.Contains(releaseProviderPacingTokenSQL, "WHERE reserve_token = $1::uuid") {
		t.Errorf("releaseProviderPacingTokenSQL must fence on reserve_token:\n%s", releaseProviderPacingTokenSQL)
	}
	if !strings.Contains(purgeProviderPacingSQL, "cooldown_until IS NULL OR cooldown_until <= now()") ||
		!strings.Contains(purgeProviderPacingSQL, "reserved_until IS NULL OR reserved_until <= now()") ||
		!strings.Contains(purgeProviderPacingSQL, "ORDER BY pacing_key") ||
		!strings.Contains(purgeProviderPacingSQL, "FOR UPDATE SKIP LOCKED") {
		t.Errorf("purgeProviderPacingSQL must skip locked rows in canonical order and never delete active rows:\n%s", purgeProviderPacingSQL)
	}
}
