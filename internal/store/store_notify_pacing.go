// Durable per-provider/credential pacing persistence (migration 0015).
//
// ReserveProviderPacing acquires an atomic, deadlock-free reservation across
// all pacing keys for one notification fan-out, using PostgreSQL's own clock
// (`now()`) so cooldowns survive process restarts and coordinate multiple lever
// processes sharing one database.
//
// ReleaseProviderPacing releases the reservation fenced by the UUID reserve
// token and monotonically advances cooldown_until for any key that earned a
// provider cooldown. A stale token after lease expiry is a zero-row no-op.
//
// PurgeProviderPacing removes idle pacing rows whose cooldown and reservation
// have elapsed so deleted per-user credential instances do not accumulate.

package store

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"
)

const insertProviderPacingKeysSQL = `INSERT INTO notification_provider_pacing (pacing_key)
SELECT unnest($1::text[])
ON CONFLICT (pacing_key) DO NOTHING`

// reservedRecheckCapSeconds bounds the deferral delay returned when a pacing
// key is held ONLY by an active in-flight reservation (reserved_until > now())
// rather than an explicit provider cooldown. The reservation lease itself stays
// QueueLease (180 s) for crash recovery, while contending workers re-check
// after at most 5 s so a healthy 200 ms HTTP send never delays another row by
// three minutes.
const reservedRecheckCapSeconds = 5

const lockProviderPacingKeysSQL = `SELECT pacing_key,
       GREATEST(
           COALESCE(EXTRACT(EPOCH FROM (cooldown_until - now())), 0),
           LEAST(COALESCE(EXTRACT(EPOCH FROM (reserved_until - now())), 0), $2::double precision),
           0
       )::double precision AS wait_seconds
  FROM notification_provider_pacing
 WHERE pacing_key = ANY($1::text[])
 ORDER BY pacing_key
   FOR UPDATE`

const acquireProviderPacingKeysSQL = `WITH tok AS (
    SELECT gen_random_uuid() AS reserve_token
)
UPDATE notification_provider_pacing AS p
   SET reserved_until = now() + GREATEST($2::interval, interval '0'),
       reserve_token = tok.reserve_token,
       updated_at = now()
  FROM tok
 WHERE p.pacing_key = ANY($1::text[])
RETURNING tok.reserve_token::text`

const lockProviderPacingByTokenSQL = `SELECT pacing_key
  FROM notification_provider_pacing
 WHERE reserve_token = $1::uuid
 ORDER BY pacing_key
   FOR UPDATE`

const releaseProviderPacingKeyWithCooldownSQL = `UPDATE notification_provider_pacing
   SET reserved_until = NULL,
       reserve_token = NULL,
       cooldown_until = CASE
           WHEN cooldown_until IS NULL OR cooldown_until < now() + GREATEST($3::interval, interval '0')
           THEN now() + GREATEST($3::interval, interval '0')
           ELSE cooldown_until
       END,
       updated_at = now()
 WHERE pacing_key = $1
   AND reserve_token = $2::uuid`

const releaseProviderPacingTokenSQL = `UPDATE notification_provider_pacing
   SET reserved_until = NULL,
       reserve_token = NULL,
       updated_at = now()
 WHERE reserve_token = $1::uuid`

const purgeProviderPacingSQL = `WITH stale AS (
    SELECT pacing_key
      FROM notification_provider_pacing
     WHERE updated_at < now() - GREATEST($1::interval, interval '0')
       AND (cooldown_until IS NULL OR cooldown_until <= now())
       AND (reserved_until IS NULL OR reserved_until <= now())
     ORDER BY pacing_key
       FOR UPDATE SKIP LOCKED
)
DELETE FROM notification_provider_pacing AS p
 USING stale
 WHERE p.pacing_key = stale.pacing_key`

// canonicalPacingKeys deduplicates, strips empty keys, and sorts keys
// lexicographically so every worker locks pacing rows in the same order and
// lock-order deadlocks are impossible.
func canonicalPacingKeys(keys []string) []string {
	if len(keys) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(keys))
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if k == "" {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ReserveProviderPacing atomically reserves all non-empty pacing keys for one
// delivery attempt using PostgreSQL's clock. If any key is currently cooling
// down or reserved by another live worker, no row is modified and the method
// returns ("", wait, false, nil) where wait is the rounded-up remaining delay.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ReserveProviderPacing(ctx context.Context, keys []string, lease time.Duration) (token string, wait time.Duration, acquired bool, err error) {
	if p.pool == nil {
		return "", 0, false, fmt.Errorf("store: reserve provider pacing: %w", ErrDisabled)
	}
	if lease <= 0 {
		return "", 0, false, fmt.Errorf("store: reserve provider pacing: lease must be positive, got %v", lease)
	}
	canonical := canonicalPacingKeys(keys)
	if len(canonical) == 0 {
		return "", 0, true, nil
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return "", 0, false, fmt.Errorf("store: reserve provider pacing: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Retry ensure+lock inside the transaction if a concurrent PurgeProviderPacing
	// deleted an idle row between INSERT ... ON CONFLICT DO NOTHING and FOR UPDATE.
	var maxWaitSeconds float64
	lockedAll := false
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := tx.Exec(ctx, insertProviderPacingKeysSQL, canonical); err != nil {
			return "", 0, false, fmt.Errorf("store: reserve provider pacing: ensure keys: %w", err)
		}

		rows, err := tx.Query(ctx, lockProviderPacingKeysSQL, canonical, float64(reservedRecheckCapSeconds))
		if err != nil {
			return "", 0, false, fmt.Errorf("store: reserve provider pacing: lock keys: %w", err)
		}
		lockedCount := 0
		maxWaitSeconds = 0
		for rows.Next() {
			var key string
			var waitSeconds float64
			if scanErr := rows.Scan(&key, &waitSeconds); scanErr != nil {
				rows.Close()
				return "", 0, false, fmt.Errorf("store: reserve provider pacing: scan wait: %w", scanErr)
			}
			lockedCount++
			if waitSeconds > maxWaitSeconds {
				maxWaitSeconds = waitSeconds
			}
		}
		if iterErr := rows.Err(); iterErr != nil {
			rows.Close()
			return "", 0, false, fmt.Errorf("store: reserve provider pacing: iterate waits: %w", iterErr)
		}
		rows.Close()

		if lockedCount == len(canonical) {
			lockedAll = true
			break
		}
	}
	if !lockedAll {
		return "", 0, false, fmt.Errorf("store: reserve provider pacing: concurrent purge prevented locking all %d keys", len(canonical))
	}

	if maxWaitSeconds > 0 {
		secs := math.Ceil(maxWaitSeconds)
		if secs < 1 {
			secs = 1
		}
		// Rollback via defer leaves all rows unmodified.
		return "", time.Duration(secs) * time.Second, false, nil
	}

	acquireRows, err := tx.Query(ctx, acquireProviderPacingKeysSQL, canonical, lease)
	if err != nil {
		return "", 0, false, fmt.Errorf("store: reserve provider pacing: acquire: %w", err)
	}
	updatedCount := 0
	for acquireRows.Next() {
		if scanErr := acquireRows.Scan(&token); scanErr != nil {
			acquireRows.Close()
			return "", 0, false, fmt.Errorf("store: reserve provider pacing: scan token: %w", scanErr)
		}
		updatedCount++
	}
	if iterErr := acquireRows.Err(); iterErr != nil {
		acquireRows.Close()
		return "", 0, false, fmt.Errorf("store: reserve provider pacing: iterate token: %w", iterErr)
	}
	acquireRows.Close()
	if updatedCount != len(canonical) || token == "" {
		return "", 0, false, fmt.Errorf("store: reserve provider pacing: expected %d acquired rows with non-empty token, got %d", len(canonical), updatedCount)
	}

	if err := tx.Commit(ctx); err != nil {
		return "", 0, false, fmt.Errorf("store: reserve provider pacing: commit: %w", err)
	}
	return token, 0, true, nil
}

// ReleaseProviderPacing releases all reservations carrying token and
// monotonically advances cooldown_until for every key in cooldowns with a
// positive duration. Keys are updated in sorted order inside one short
// transaction. A stale token after lease expiry matches zero rows and is a
// no-op, not an error.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ReleaseProviderPacing(ctx context.Context, token string, cooldowns map[string]time.Duration) error {
	if p.pool == nil {
		return fmt.Errorf("store: release provider pacing: %w", ErrDisabled)
	}
	if token == "" {
		return nil
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: release provider pacing: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Lock every row carrying this reserve_token in canonical pacing_key order
	// BEFORE updating, matching ReserveProviderPacing's lock order and making
	// AB-BA deadlocks impossible even on partial cooldowns.
	lockRows, err := tx.Query(ctx, lockProviderPacingByTokenSQL, token)
	if err != nil {
		return fmt.Errorf("store: release provider pacing: lock keys: %w", err)
	}
	var lockedKeys []string
	for lockRows.Next() {
		var k string
		if scanErr := lockRows.Scan(&k); scanErr != nil {
			lockRows.Close()
			return fmt.Errorf("store: release provider pacing: scan key: %w", scanErr)
		}
		lockedKeys = append(lockedKeys, k)
	}
	if iterErr := lockRows.Err(); iterErr != nil {
		lockRows.Close()
		return fmt.Errorf("store: release provider pacing: iterate keys: %w", iterErr)
	}
	lockRows.Close()
	if len(lockedKeys) == 0 {
		// Stale token after lease expiry: zero-row no-op.
		return nil
	}

	for _, k := range lockedKeys {
		if d := cooldowns[k]; d > 0 {
			if _, err := tx.Exec(ctx, releaseProviderPacingKeyWithCooldownSQL, k, token, d); err != nil {
				return fmt.Errorf("store: release provider pacing cooldown: %w", err)
			}
		}
	}

	if _, err := tx.Exec(ctx, releaseProviderPacingTokenSQL, token); err != nil {
		return fmt.Errorf("store: release provider pacing clear: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: release provider pacing: commit: %w", err)
	}
	return nil
}

// PurgeProviderPacing deletes idle provider pacing rows older than retention
// whose cooldown and reservation have elapsed.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) PurgeProviderPacing(ctx context.Context, retention time.Duration) (int, error) {
	if p.pool == nil {
		return 0, fmt.Errorf("store: purge provider pacing: %w", ErrDisabled)
	}
	if retention <= 0 {
		return 0, fmt.Errorf("store: purge provider pacing: retention must be positive, got %v", retention)
	}

	tag, err := p.pool.Exec(ctx, purgeProviderPacingSQL, retention)
	if err != nil {
		return 0, fmt.Errorf("store: purge provider pacing: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
