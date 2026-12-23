//go:build integration

package store

import (
	"bytes"
	"testing"
)

// The VAULT-KEY statements against a real PostgreSQL: the whole row's round trip
// — params, version and salt together — and the ownership predicate on a table
// whose primary key IS the owner.
//
// ITS TWINS ARE store_sync_vault_test.go, which covers these statements' TEXT and
// the three methods' shapes with no database, and store_sync_integration_test.go,
// which covers the record table's sequence, keyset pull and byte bound. The split
// is the production split (AGENTS.md's "tests mirror their production file", and a
// split file gets a split test file), and it is also why this file stays small:
// the vault key is three statements, and a 650-line integration file holding three
// subjects is three files.
//
// openLivePG is the shared helper — unexported in package store, defined in
// store_pairing_integration_test.go — and it brings the two properties every test
// here depends on: it skips without LEVER_DATABASE_URL, and it calls
// freshTestSchema so the private schema isolation holds. THE HAZARD IT DEFUSES is
// recorded there and must not be re-litigated: internal/store/migrations' helper
// drops the `public` schema wholesale, and internal/store compiles to TWO test
// binaries sharing one LEVER_DATABASE_URL, so a test that held its tables in
// `public` would be destroyed mid-run by the other binary.
//
// Neither this file nor its twin imports internal/auth or internal/sync, and
// neither may: a test file in package store that imported either would create the
// exact import edge the production code is forbidden to have, and `go list -tags
// integration` would catch it.

// TestVaultKeyRoundTrips proves the whole row's write and read — the three
// derivation inputs together — and that the read MISSES for a user who has never
// written one, which is a bool and not an error.
//
// THE ROUND TRIP IS ALL FOUR VALUES OR IT IS NOTHING, and that is the property
// this test exists for rather than "a write then a read": the salt, the version
// and the params travel together because a browser needs all three to derive
// anything, and a partial row fails in a browser as a wrong password with no
// diagnostic anywhere. The replacement arm is asserted the same way, because a
// replacement that updated the key but not the salt would leave a row whose
// inputs describe the PREVIOUS wrap.
func TestVaultKeyRoundTrips(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const userLabel = "sync-vault"
	user := syncTestUser(ctx, t, pg, userLabel).ID

	const (
		params1 = `{"iterations":600000}`
		params2 = `{"iterations":800000}`
	)
	salt1 := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	salt2 := []byte{0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7,
		0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0, 0xef}

	// The miss first: no row yet.
	row, found, err := pg.ReadVaultKey(ctx, user)
	if err != nil {
		t.Fatalf("ReadVaultKey before any write returned an error: %v", err)
	}
	if found || row.KDFParams != "" || row.KDFVersion != 0 || row.KDFSalt != nil {
		t.Errorf("ReadVaultKey before any write = (%+v, %v), want a zero row and false: "+
			"a miss is the state a first write arrives in", row, found)
	}
	wrapped, found, err := pg.ReadWrappedVaultKey(ctx, user)
	if err != nil {
		t.Fatalf("ReadWrappedVaultKey before any write returned an error: %v", err)
	}
	if found || wrapped != nil {
		t.Errorf("ReadWrappedVaultKey before any write = (%x, %v), want nil and false: "+
			"a miss is the state a first write arrives in", wrapped, found)
	}
	bundle, found, err := pg.ReadVaultKeyBundle(ctx, user)
	if err != nil {
		t.Fatalf("ReadVaultKeyBundle before any write returned an error: %v", err)
	}
	if found || bundle.KDFParams != "" || bundle.KDFVersion != 0 ||
		bundle.KDFSalt != nil || bundle.WrappedKey != nil {
		t.Errorf("ReadVaultKeyBundle before any write = (%+v, %v), want a zero bundle and "+
			"false: a miss is the state a first write arrives in", bundle, found)
	}

	// THE FIRST WRITE IS THE UPSERT'S CREATE ARM. sync_vault_keys has a PRIMARY KEY
	// on user_id and no seed row, so a bare INSERT would collide on the second write
	// and a bare UPDATE would match nothing on the first — the same class of
	// failure 0007 section 4 records for the sequence table.
	if err := pg.WriteVaultKey(ctx, user, params1, 1, salt1, []byte("wrapped-key-material")); err != nil {
		t.Fatalf("WriteVaultKey returned an error on a user's first row: %v", err)
	}
	row, found, err = pg.ReadVaultKey(ctx, user)
	if err != nil {
		t.Fatalf("ReadVaultKey after the write returned an error: %v", err)
	}
	if !found {
		t.Fatalf("ReadVaultKey after the write = found false, want a row")
	}
	wrapped, found, err = pg.ReadWrappedVaultKey(ctx, user)
	if err != nil {
		t.Fatalf("ReadWrappedVaultKey after the first write returned an error: %v", err)
	}
	if !found || !bytes.Equal(wrapped, []byte("wrapped-key-material")) {
		t.Errorf("ReadWrappedVaultKey after the first write = (%q, %v), want the first key's bytes whole and true",
			string(wrapped), found)
	}

	// THE BUNDLE AFTER THE FIRST WRITE: the wrapped key and all three derivation
	// inputs from ONE row version, exactly as the first write stored them.
	bundle, found, err = pg.ReadVaultKeyBundle(ctx, user)
	if err != nil {
		t.Fatalf("ReadVaultKeyBundle after the first write returned an error: %v", err)
	}
	if !found {
		t.Fatalf("ReadVaultKeyBundle after the first write = found false, want a row")
	}
	if bundle.KDFParams != params1 {
		t.Errorf("bundle kdf_params = %q, want %q verbatim", bundle.KDFParams, params1)
	}
	if bundle.KDFVersion != 1 {
		t.Errorf("bundle kdf_version = %d, want 1", bundle.KDFVersion)
	}
	if !bytes.Equal(bundle.KDFSalt, salt1) {
		t.Errorf("bundle kdf_salt = %x, want %x whole", bundle.KDFSalt, salt1)
	}
	if !bytes.Equal(bundle.WrappedKey, []byte("wrapped-key-material")) {
		t.Errorf("bundle wrapped_key = %q, want the first key's bytes whole",
			string(bundle.WrappedKey))
	}
	if row.KDFParams != params1 {
		t.Errorf("kdf_params = %q, want %q verbatim", row.KDFParams, params1)
	}
	if row.KDFVersion != 1 {
		t.Errorf("kdf_version = %d, want 1", row.KDFVersion)
	}
	if !bytes.Equal(row.KDFSalt, salt1) {
		t.Errorf("kdf_salt = %x, want %x whole", row.KDFSalt, salt1)
	}

	// A second write REPLACES the row rather than colliding: the upsert's DO
	// UPDATE arm, on upsertUserSQL's reasoning — and it replaces ALL FOUR columns,
	// which is the assertion a partial replacement would fail.
	if err := pg.WriteVaultKey(ctx, user, params2, 2, salt2, []byte("wrapped-key-material-2")); err != nil {
		t.Fatalf("the second WriteVaultKey returned an error — a replacement collided: %v", err)
	}
	row, found, err = pg.ReadVaultKey(ctx, user)
	if err != nil {
		t.Fatalf("ReadVaultKey after the replacement returned an error: %v", err)
	}
	if !found {
		t.Fatalf("ReadVaultKey after the replacement = found false, want a row")
	}
	wrapped, found, err = pg.ReadWrappedVaultKey(ctx, user)
	if err != nil {
		t.Fatalf("ReadWrappedVaultKey after the replacement returned an error: %v", err)
	}
	if !found || !bytes.Equal(wrapped, []byte("wrapped-key-material-2")) {
		t.Errorf("ReadWrappedVaultKey after the replacement = (%q, %v), want the second key's bytes whole and true",
			string(wrapped), found)
	}

	// THE BUNDLE AFTER THE REPLACEMENT: all four values from the SECOND row, not
	// a mixture of the first row's inputs with the second row's key. A read that
	// combined two queries could observe exactly that mixture during a replacement.
	bundle, found, err = pg.ReadVaultKeyBundle(ctx, user)
	if err != nil {
		t.Fatalf("ReadVaultKeyBundle after the replacement returned an error: %v", err)
	}
	if !found {
		t.Fatalf("ReadVaultKeyBundle after the replacement = found false, want a row")
	}
	if bundle.KDFParams != params2 {
		t.Errorf("bundle kdf_params after the replacement = %q, want %q", bundle.KDFParams, params2)
	}
	if bundle.KDFVersion != 2 {
		t.Errorf("bundle kdf_version after the replacement = %d, want 2", bundle.KDFVersion)
	}
	if !bytes.Equal(bundle.KDFSalt, salt2) {
		t.Errorf("bundle kdf_salt after the replacement = %x, want %x: a mixture of the "+
			"first and second rows would fail here", bundle.KDFSalt, salt2)
	}
	if !bytes.Equal(bundle.WrappedKey, []byte("wrapped-key-material-2")) {
		t.Errorf("bundle wrapped_key after the replacement = %q, want the second key's "+
			"bytes whole", string(bundle.WrappedKey))
	}
	if row.KDFParams != params2 {
		t.Errorf("kdf_params after the replacement = %q, want %q", row.KDFParams, params2)
	}
	if row.KDFVersion != 2 {
		t.Errorf("kdf_version after the replacement = %d, want 2: the DO UPDATE arm left the "+
			"previous version beside the new params", row.KDFVersion)
	}
	if !bytes.Equal(row.KDFSalt, salt2) {
		t.Errorf("kdf_salt after the replacement = %x, want %x: the DO UPDATE arm left the "+
			"previous salt beside the new key", row.KDFSalt, salt2)
	}

	// And the row-level read proves the WRAPPED KEY landed whole: the inputs read
	// deliberately selects no key-shaped column, so the key itself is checked at
	// the table. The salt is checked there too, because a column the read does not
	// project is a column nothing else in this file would notice being wrong.
	var storedSalt []byte
	if err := pg.Pool().QueryRow(ctx,
		`SELECT wrapped_key, kdf_salt FROM sync_vault_keys WHERE user_id = $1`, user).
		Scan(&wrapped, &storedSalt); err != nil {
		t.Fatalf("reading sync_vault_keys: %v", err)
	}
	if string(wrapped) != "wrapped-key-material-2" {
		t.Errorf("the stored wrapped key = %q, want the second write's bytes whole",
			string(wrapped))
	}
	if !bytes.Equal(storedSalt, salt2) {
		t.Errorf("the stored kdf_salt = %x, want %x", storedSalt, salt2)
	}
}

// TestVaultKeyRowIsScopedToItsOwner pins the ownership predicate against a real
// table: a second user's write does not disturb the first's row, and reading for a
// user who never wrote one is a miss rather than another tenant's row.
//
// THE PREDICATE IS `WHERE user_id = $1` ON A TABLE WHOSE PRIMARY KEY IS user_id,
// so this is the assertion that the key a browser derives with is the key written
// for that human — the one place a cross-tenant read would be a corpus disclosure
// rather than a data bug.
func TestVaultKeyRowIsScopedToItsOwner(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const (
		ownerLabel = "sync-vault-owner"
		otherLabel = "sync-vault-other"
	)
	owner := syncTestUser(ctx, t, pg, ownerLabel).ID
	other := syncTestUser(ctx, t, pg, otherLabel).ID

	saltA := []byte("owner-salt-value!!")
	saltB := []byte("other-salt-values")
	if err := pg.WriteVaultKey(ctx, owner, `{"iterations":600000}`, 1, saltA, []byte("key-a")); err != nil {
		t.Fatalf("WriteVaultKey(owner) returned an error: %v", err)
	}
	if err := pg.WriteVaultKey(ctx, other, `{"iterations":600000}`, 1, saltB, []byte("key-b")); err != nil {
		t.Fatalf("WriteVaultKey(other) returned an error: %v", err)
	}

	rowA, found, err := pg.ReadVaultKey(ctx, owner)
	if err != nil {
		t.Fatalf("ReadVaultKey(owner) returned an error: %v", err)
	}
	if !found || !bytes.Equal(rowA.KDFSalt, saltA) {
		t.Errorf("ReadVaultKey(owner) = (%+v, %v), want owner's own salt %x", rowA, found, saltA)
	}
	wrappedA, found, err := pg.ReadWrappedVaultKey(ctx, owner)
	if err != nil {
		t.Fatalf("ReadWrappedVaultKey(owner) returned an error: %v", err)
	}
	if !found || !bytes.Equal(wrappedA, []byte("key-a")) {
		t.Errorf("ReadWrappedVaultKey(owner) = (%q, %v), want the owner's own key bytes and true",
			string(wrappedA), found)
	}
	bundleA, found, err := pg.ReadVaultKeyBundle(ctx, owner)
	if err != nil {
		t.Fatalf("ReadVaultKeyBundle(owner) returned an error: %v", err)
	}
	if !found || !bytes.Equal(bundleA.KDFSalt, saltA) ||
		!bytes.Equal(bundleA.WrappedKey, []byte("key-a")) {
		t.Errorf("ReadVaultKeyBundle(owner) = (%+v, %v), want the owner's own salt %x and key bytes",
			bundleA, found, saltA)
	}
	rowB, found, err := pg.ReadVaultKey(ctx, other)
	if err != nil {
		t.Fatalf("ReadVaultKey(other) returned an error: %v", err)
	}
	if !found || !bytes.Equal(rowB.KDFSalt, saltB) {
		t.Errorf("ReadVaultKey(other) = (%+v, %v), want other's own salt %x", rowB, found, saltB)
	}
	wrappedB, found, err := pg.ReadWrappedVaultKey(ctx, other)
	if err != nil {
		t.Fatalf("ReadWrappedVaultKey(other) returned an error: %v", err)
	}
	if !found || !bytes.Equal(wrappedB, []byte("key-b")) {
		t.Errorf("ReadWrappedVaultKey(other) = (%q, %v), want the other user's own key bytes and true",
			string(wrappedB), found)
	}
	bundleB, found, err := pg.ReadVaultKeyBundle(ctx, other)
	if err != nil {
		t.Fatalf("ReadVaultKeyBundle(other) returned an error: %v", err)
	}
	if !found || !bytes.Equal(bundleB.KDFSalt, saltB) ||
		!bytes.Equal(bundleB.WrappedKey, []byte("key-b")) {
		t.Errorf("ReadVaultKeyBundle(other) = (%+v, %v), want the other user's own salt %x "+
			"and key bytes — the owner's bundle must never be answerable for this user",
			bundleB, found, saltB)
	}

	// A user who never wrote one is a MISS even though two other users have rows.
	const absentLabel = "sync-vault-absent"
	absent := syncTestUser(ctx, t, pg, absentLabel).ID
	rowAbsent, found, err := pg.ReadVaultKey(ctx, absent)
	if err != nil {
		t.Fatalf("ReadVaultKey(absent) returned an error: %v", err)
	}
	if found || !bytes.Equal(rowAbsent.KDFSalt, nil) {
		t.Errorf("ReadVaultKey(absent) = (%+v, %v), want a zero row and false: another "+
			"user's row must never be answerable for this one", rowAbsent, found)
	}
	wrappedAbsent, found, err := pg.ReadWrappedVaultKey(ctx, absent)
	if err != nil {
		t.Fatalf("ReadWrappedVaultKey(absent) returned an error: %v", err)
	}
	if found || wrappedAbsent != nil {
		t.Errorf("ReadWrappedVaultKey(absent) = (%q, %v), want nil and false: another "+
			"user's wrapped key must never be answerable for this one", string(wrappedAbsent), found)
	}
	bundleAbsent, found, err := pg.ReadVaultKeyBundle(ctx, absent)
	if err != nil {
		t.Fatalf("ReadVaultKeyBundle(absent) returned an error: %v", err)
	}
	if found || bundleAbsent.KDFSalt != nil || bundleAbsent.WrappedKey != nil ||
		bundleAbsent.KDFParams != "" || bundleAbsent.KDFVersion != 0 {
		t.Errorf("ReadVaultKeyBundle(absent) = (%+v, %v), want a zero bundle and false: "+
			"another user's bundle must never be answerable for this one", bundleAbsent, found)
	}
}
