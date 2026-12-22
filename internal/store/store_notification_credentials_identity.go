package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// normalizeNotificationCredentialInstanceID validates the store's incarnation
// boundary. The empty string is the create sentinel, not a UUID; the nil UUID is
// rejected so it cannot be mistaken for a real incarnation.
func normalizeNotificationCredentialInstanceID(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if len(raw) != 36 || raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
		return "", false
	}
	for i := range raw {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := raw[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return "", false
		}
	}
	normalized := strings.ToLower(raw)
	if normalized == "00000000-0000-0000-0000-000000000000" {
		return "", false
	}
	return normalized, true
}

func notificationCredentialConflict(operation string) error {
	return fmt.Errorf("store: %s notification credential: %w", operation, ErrNotificationCredentialConflict)
}

// WriteNotificationCredential writes one credential incarnation at one exact
// (instance_id, version) snapshot revision. A create is version zero with an empty expected id;
// every other write must name a valid incarnation and version snapshot and can never insert.
func (p *PG) WriteNotificationCredential(ctx context.Context, userID, channel, expectedInstanceID string, expectedVersion int64, enabled bool, sealed json.RawMessage) (instanceID string, version int64, updatedAt time.Time, err error) {
	if p.pool == nil {
		return "", 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", ErrDisabled)
	}
	if expectedVersion < 0 {
		return "", 0, time.Time{}, notificationCredentialConflict("write")
	}
	if expectedVersion == 0 {
		if expectedInstanceID != "" {
			return "", 0, time.Time{}, notificationCredentialConflict("write")
		}
		err = p.pool.QueryRow(ctx, firstWriteSQL, userID, channel, enabled, sealed).
			Scan(&instanceID, &version, &updatedAt)
		if err == nil {
			return instanceID, version, updatedAt, nil
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return "", 0, time.Time{}, notificationCredentialConflict("write")
		}
		return "", 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", err)
	}

	normalized, valid := normalizeNotificationCredentialInstanceID(expectedInstanceID)
	if !valid {
		return "", 0, time.Time{}, notificationCredentialConflict("write")
	}
	err = p.pool.QueryRow(ctx, writeNotificationCredentialSQL, userID, channel, normalized, expectedVersion, sealed, enabled).
		Scan(&instanceID, &version, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, time.Time{}, notificationCredentialConflict("write")
	}
	if err != nil {
		return "", 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", err)
	}
	return instanceID, version, updatedAt, nil
}

// DeleteNotificationCredential deletes only the named (instance_id, version) snapshot.
// The version-zero empty-id arm is a probe, never a delete or a create.
func (p *PG) DeleteNotificationCredential(ctx context.Context, userID, channel, expectedInstanceID string, expectedVersion int64) (deleted bool, err error) {
	if p.pool == nil {
		return false, fmt.Errorf("store: delete notification credential: %w", ErrDisabled)
	}
	if expectedVersion < 0 {
		return false, notificationCredentialConflict("delete")
	}
	if expectedVersion == 0 && expectedInstanceID == "" {
		var probe int64
		err := p.pool.QueryRow(ctx, deleteProbeSQL, userID, channel).Scan(&probe)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("store: delete notification credential: %w", err)
		}
		return false, notificationCredentialConflict("delete")
	}
	normalized, valid := normalizeNotificationCredentialInstanceID(expectedInstanceID)
	if !valid {
		return false, notificationCredentialConflict("delete")
	}
	tag, err := p.pool.Exec(ctx, deleteNotificationCredentialSQL, userID, channel, normalized, expectedVersion)
	if err != nil {
		return false, fmt.Errorf("store: delete notification credential: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	var probe int64
	err = p.pool.QueryRow(ctx, deleteProbeSQL, userID, channel).Scan(&probe)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: delete notification credential: %w", err)
	}
	return false, notificationCredentialConflict("delete")
}
