package store

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The total-sync VAULT-KEY store's unit tests, mirroring store_sync_vault.go the
// way store_sync_test.go mirrors store_sync.go. They need no database: the ones
// that do live in store_sync_integration_test.go behind the `integration` build
// tag.
//
// WHY THESE ARE SQL-TEXT AND SHAPE ASSERTIONS, the same reason as the record
// file's: internal/store has ZERO fakes — there is no fake pool and no interface
// to stand in for one — so what a unit test here can pin is the statement text,
// the method shapes and the SOURCE of the comments that carry the file's contract.
// The round trip against a real table is provable only against a real server.
//
// It does not import internal/sync, and must not: internal/store imports nothing
// of ours except internal/config (ARCHITECTURE.md's dependency rule), and a test
// file here that named sync.DeriveVaultKey would create the very import edge the
// production code is forbidden to have.

// TestVaultKeyMethodsRejectADisconnectedStore pins the property every *PG method
// has: a *PG with no pool answers ErrDisabled rather than nil-dereferencing
// inside a request goroutine — ReadUserSettings at
// internal/store/store_settings.go:227-229 is the cited precedent.
//
// EACH METHOD IS ASSERTED ON ALL OF ITS RETURN VALUES. found is false HERE and
// only here for the WRONG reason, and the distinction is the reason this assertion
// is spelled out: a disconnected store reports a real failure through err, and err
// is what the handler answers 503 for. If the read ever came back
// (VaultKeyRow{}, false, nil), a dead database would read as "this human never
// enrolled an encryption password" and the browser's unlock control would silently
// disappear — which is a worse failure than a 503, because it is indistinguishable
// from the truth.
func TestVaultKeyMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()

	row, found, err := p.ReadVaultKey(ctx, "user-1")
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("ReadVaultKey() err = %v, want ErrDisabled", err)
	}
	if found || row.KDFParams != "" || row.KDFVersion != 0 || row.KDFSalt != nil {
		t.Errorf("ReadVaultKey() returned data alongside the error: row=%+v found=%v", row, found)
	}

	wrappedKey, found, err := p.ReadWrappedVaultKey(ctx, "user-1")
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("ReadWrappedVaultKey() err = %v, want ErrDisabled", err)
	}
	if found || wrappedKey != nil {
		t.Errorf("ReadWrappedVaultKey() returned data alongside the error: wrappedKey=%x found=%v", wrappedKey, found)
	}

	bundle, found, err := p.ReadVaultKeyBundle(ctx, "user-1")
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("ReadVaultKeyBundle() err = %v, want ErrDisabled", err)
	}
	if found || bundle.KDFParams != "" || bundle.KDFVersion != 0 ||
		bundle.KDFSalt != nil || bundle.WrappedKey != nil {
		t.Errorf("ReadVaultKeyBundle() returned data alongside the error: bundle=%+v found=%v", bundle, found)
	}

	err = p.WriteVaultKey(ctx, "user-1", `{"iterations":600000}`, 1, []byte("salt"), []byte("key"))
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("WriteVaultKey() err = %v, want ErrDisabled", err)
	}
}

// TestVaultKeyMethodShapesArePinned asserts the four method signatures against
// ordinary function literals, on TestSyncMethodShapesArePinned's pattern: a
// method value's type does NOT carry the receiver, so each literal is a plain
// function of (ctx, …), and a change to either side reads as a diff.
//
// THE WRITE'S SHAPE IS THE ONE WORTH PINNING, because it is the signature this
// card changed and a caller that dropped the salt would still compile: `salt` and
// `wrappedKey` are BOTH []byte, so swapping them is a compile-clean bug that
// writes a key derived from the salt's bytes under a salt of the key's bytes — and
// the failure surfaces in a browser as a wrong password. The literal below is the
// only thing in the tree that says which []byte is which.
func TestVaultKeyMethodShapesArePinned(t *testing.T) {
	var p PG

	vaultRead := reflect.TypeOf(p.ReadVaultKey)
	if vaultRead != wantReadVaultKeyShape {
		t.Errorf("ReadVaultKey has type %v, want %v", vaultRead, wantReadVaultKeyShape)
	}
	vaultWrite := reflect.TypeOf(p.WriteVaultKey)
	if vaultWrite != wantWriteVaultKeyShape {
		t.Errorf("WriteVaultKey has type %v, want %v", vaultWrite, wantWriteVaultKeyShape)
	}
	wrappedRead := reflect.TypeOf(p.ReadWrappedVaultKey)
	if wrappedRead != wantReadWrappedVaultKeyShape {
		t.Errorf("ReadWrappedVaultKey has type %v, want %v", wrappedRead, wantReadWrappedVaultKeyShape)
	}
	bundleRead := reflect.TypeOf(p.ReadVaultKeyBundle)
	if bundleRead != wantReadVaultKeyBundleShape {
		t.Errorf("ReadVaultKeyBundle has type %v, want %v", bundleRead, wantReadVaultKeyBundleShape)
	}
}

// The expected method types, spelled as ordinary function literals.
var (
	// The read returns the DERIVATION INPUTS, the miss as a bool, and an error —
	// and the bool has to be a value rather than a sentinel or a nil check, because
	// the consuming package may import neither pgx's ErrNoRows nor a store
	// sentinel.
	wantReadVaultKeyShape = reflect.TypeOf(
		func(context.Context, string) (VaultKeyRow, bool, error) {
			return VaultKeyRow{}, false, nil
		})

	// The wrapped-key read returns the key bytes, the miss as a bool, and an
	// error. The bool is a value rather than a sentinel or a nil check, matching
	// ReadVaultKey's miss contract.
	wantReadWrappedVaultKeyShape = reflect.TypeOf(
		func(context.Context, string) ([]byte, bool, error) {
			return nil, false, nil
		})

	// The bundle read returns the wrapped key AND all three derivation inputs
	// from one row version, the miss as a bool, and an error. The bool is a value
	// rather than a sentinel or a nil check, matching ReadVaultKey's miss contract.
	wantReadVaultKeyBundleShape = reflect.TypeOf(
		func(context.Context, string) (VaultKeyBundle, bool, error) {
			return VaultKeyBundle{}, false, nil
		})

	// The write takes params, the version, the SALT and then the wrapped key, in
	// that order. The two []byte parameters are adjacent and interchangeable to a
	// compiler, so this literal is the tree's only statement of which is which.
	wantWriteVaultKeyShape = reflect.TypeOf(
		func(context.Context, string, string, int16, []byte, []byte) error { return nil })
)

// TestVaultKeyReadSelectsTheDerivationInputsAndNotTheWrappedKey is the statement-
// side half of the route's contract, and it is two assertions in one direction:
// the three inputs ARE projected, and the wrapped key is NOT.
//
// THE ABSENCE IS THE DISCIPLINE rather than a projection choice, the same shape
// selectSyncManifestSQL's no-payload rule takes: `GET /v1/sync/vault` answers
// params, version, salt and has_vault_key and never the key (0007 section 8), so a
// column the route must not answer with is not selected rather than selected and
// filtered out in Go. Adding it back would put recovery-key material one field
// away from a response.
func TestVaultKeyReadSelectsTheDerivationInputsAndNotTheWrappedKey(t *testing.T) {
	sql := selectVaultKeySQL

	for _, want := range []string{"kdf_params", "kdf_version", "kdf_salt"} {
		if !strings.Contains(sql, want) {
			t.Errorf("selectVaultKeySQL does not project %s, so a browser cannot derive a "+
				"vault key from what this read returns:\n%s", want, sql)
		}
	}

	// The projection is everything between SELECT and FROM, and the wrapped key
	// must not be in it.
	upper := strings.ToUpper(sql)
	selectAt := strings.Index(upper, "SELECT")
	fromAt := strings.Index(upper, "FROM")
	if selectAt < 0 || fromAt < 0 || fromAt < selectAt {
		t.Fatalf("selectVaultKeySQL has no SELECT…FROM shape:\n%s", sql)
	}
	projection := sql[selectAt+len("SELECT") : fromAt]
	if strings.Contains(strings.ToLower(projection), "wrapped_key") {
		t.Errorf("selectVaultKeySQL's projection carries the wrapped key, which "+
			"`GET /v1/sync/vault` must never answer with (0007 section 8):\n%s", sql)
	}
}

// TestWrappedVaultKeyReadSelectsOnlyTheWrappedKey pins the new key-leaving
// statement's projection. Browser unlock asks for wrapped_key by name; the
// metadata read remains the path that never selects it.
func TestWrappedVaultKeyReadSelectsOnlyTheWrappedKey(t *testing.T) {
	sql := selectWrappedVaultKeySQL

	upper := strings.ToUpper(sql)
	selectAt := strings.Index(upper, "SELECT")
	fromAt := strings.Index(upper, "FROM")
	if selectAt < 0 || fromAt < 0 || fromAt < selectAt {
		t.Fatalf("selectWrappedVaultKeySQL has no SELECT…FROM shape:\n%s", sql)
	}
	projection := strings.ToLower(sql[selectAt+len("SELECT") : fromAt])
	if !strings.Contains(projection, "wrapped_key") {
		t.Errorf("selectWrappedVaultKeySQL does not select wrapped_key:\n%s", sql)
	}
	for _, unwanted := range []string{"kdf_params", "kdf_version", "kdf_salt", "user_id", "created_at"} {
		if strings.Contains(projection, unwanted) {
			t.Errorf("selectWrappedVaultKeySQL selects %s along with the key; it should select only wrapped_key:\n%s",
				unwanted, sql)
		}
	}
	if !strings.Contains(sql, "FROM sync_vault_keys") {
		t.Errorf("selectWrappedVaultKeySQL does not read sync_vault_keys:\n%s", sql)
	}
	if !strings.Contains(sql, "WHERE user_id = $1") {
		t.Errorf("selectWrappedVaultKeySQL lacks the owner predicate WHERE user_id = $1:\n%s", sql)
	}
}

// TestVaultKeyBundleReadSelectsTheWholeRow pins the bundle statement's
// projection: the wrapped key AND all three derivation inputs, in the scan
// order ReadVaultKeyBundle uses, with the ownership predicate on the primary
// key. The bundle is the explicit key-leaving path for a native device, so the
// statement must select everything the device needs in ONE query — a read that
// split the key from the inputs across two queries could observe different row
// versions during a replacement.
func TestVaultKeyBundleReadSelectsTheWholeRow(t *testing.T) {
	sql := selectVaultKeyBundleSQL

	upper := strings.ToUpper(sql)
	selectAt := strings.Index(upper, "SELECT")
	fromAt := strings.Index(upper, "FROM")
	if selectAt < 0 || fromAt < 0 || fromAt < selectAt {
		t.Fatalf("selectVaultKeyBundleSQL has no SELECT…FROM shape:\n%s", sql)
	}
	projection := strings.ToLower(sql[selectAt+len("SELECT") : fromAt])
	for _, want := range []string{"kdf_params", "kdf_version", "kdf_salt", "wrapped_key"} {
		if !strings.Contains(projection, want) {
			t.Errorf("selectVaultKeyBundleSQL does not project %s; a native device cannot "+
				"derive and open the wrapped key without it:\n%s", want, sql)
		}
	}
	for _, unwanted := range []string{"user_id", "created_at"} {
		if strings.Contains(projection, unwanted) {
			t.Errorf("selectVaultKeyBundleSQL selects %s along with the row's values; the "+
				"bundle carries only the four values the device needs:\n%s", unwanted, sql)
		}
	}
	if !strings.Contains(sql, "FROM sync_vault_keys") {
		t.Errorf("selectVaultKeyBundleSQL does not read sync_vault_keys:\n%s", sql)
	}
	if !strings.Contains(sql, "WHERE user_id = $1") {
		t.Errorf("selectVaultKeyBundleSQL lacks the owner predicate WHERE user_id = $1:\n%s", sql)
	}
	// The projection order is the scan order: params, version, salt, then the key.
	order := []string{"kdf_params", "kdf_version", "kdf_salt", "wrapped_key"}
	previous := -1
	for _, column := range order {
		at := strings.Index(projection, column)
		if at < 0 {
			t.Fatalf("selectVaultKeyBundleSQL's projection omits %s:\n%s", column, sql)
		}
		if at <= previous {
			t.Errorf("selectVaultKeyBundleSQL projects %s out of order; ReadVaultKeyBundle "+
				"scans params, version, salt, wrapped_key:\n%s", column, sql)
		}
		previous = at
	}
}

// TestVaultKeyWriteReplacesEveryColumn pins the upsert's DO UPDATE arm, and the
// reason is a failure no error message would surface: a replacement that updated
// the wrapped key but not the salt would leave a row whose params and salt
// describe the PREVIOUS wrap, and the new key would be unopenable everywhere with
// no diagnostic anywhere — the browser reports a wrong password.
//
// So all four columns are asserted on BOTH arms: named in the INSERT's column
// list, bound as parameters, and named in the DO UPDATE's SET list.
func TestVaultKeyWriteReplacesEveryColumn(t *testing.T) {
	sql := upsertVaultKeySQL

	for _, want := range []string{
		"INSERT INTO sync_vault_keys",
		"ON CONFLICT (user_id) DO UPDATE",
		"RETURNING 1",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("upsertVaultKeySQL is missing %q:\n%s", want, sql)
		}
	}

	// Every column of the row is in the INSERT's column list AND in the SET list.
	// The SET list is checked separately because `EXCLUDED.kdf_salt` appearing only
	// in the VALUES clause would be a column the DO UPDATE arm never touches.
	setAt := strings.Index(sql, "DO UPDATE")
	if setAt < 0 {
		t.Fatalf("upsertVaultKeySQL has no DO UPDATE arm:\n%s", sql)
	}
	columns := sql[:setAt]
	set := sql[setAt:]
	for _, column := range []string{"kdf_params", "kdf_version", "kdf_salt", "wrapped_key"} {
		if !strings.Contains(columns, column) {
			t.Errorf("upsertVaultKeySQL's INSERT column list omits %s, so the value never "+
				"reaches the row:\n%s", column, sql)
		}
		if !strings.Contains(set, "EXCLUDED."+column) {
			t.Errorf("upsertVaultKeySQL's DO UPDATE arm never sets %s = EXCLUDED.%s, so a "+
				"replacement leaves the previous value beside the new one:\n%s",
				column, column, sql)
		}
	}

	// created_at is deliberately NOT in the SET list: it records when the row FIRST
	// appeared, which is a fact about the user's first vault-key write and not about
	// the latest replacement.
	if strings.Contains(set, "created_at") {
		t.Errorf("upsertVaultKeySQL overwrites created_at on a replacement; it records when "+
			"the row first appeared:\n%s", sql)
	}
}

// TestVaultKeyStatementsOwnTheirUser is the ownership-predicate pin for the
// vault statements: user_id is the primary key, so `WHERE user_id = $1` (or the
// conflict target) is the whole tenant boundary, on revokeOwnedDeviceSQL's rule.
func TestVaultKeyStatementsOwnTheirUser(t *testing.T) {
	for name, sql := range map[string]string{
		"selectVaultKeySQL":        selectVaultKeySQL,
		"selectWrappedVaultKeySQL": selectWrappedVaultKeySQL,
		"selectVaultKeyBundleSQL":  selectVaultKeyBundleSQL,
		"upsertVaultKeySQL":        upsertVaultKeySQL,
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(sql, "user_id = $1") && !strings.Contains(sql, "ON CONFLICT (user_id)") {
				t.Errorf("%s carries no ownership predicate on the primary key:\n%s", name, sql)
			}
		})
	}
}

// TestVaultKeySaltIsNeverNamedInAnError pins the one thing this file's errors must
// not do: carry a salt byte, a params byte or a wrapped-key byte.
//
// The assertion is over the SOURCE rather than over a runtime error, because a
// pgx error's text is not something a unit test can produce — so what is pinned is
// that every wrap in the file is a fixed operation name and a wrapped error, with
// no bound parameter interpolated. A future `%s` on a salt or a key would show up
// here.
func TestVaultKeySaltIsNeverNamedInAnError(t *testing.T) {
	src := storeVaultSourceText(t)

	// The operation names are the only literals allowed to reach a wrap.
	for _, want := range []string{
		`fmt.Errorf("store: read vault key: %w", ErrDisabled)`,
		`fmt.Errorf("store: read vault key: %w", err)`,
		`fmt.Errorf("store: read wrapped vault key: %w", ErrDisabled)`,
		`fmt.Errorf("store: read wrapped vault key: %w", err)`,
		`fmt.Errorf("store: read vault key bundle: %w", ErrDisabled)`,
		`fmt.Errorf("store: read vault key bundle: %w", err)`,
		`fmt.Errorf("store: write vault key: %w", err)`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("store_sync_vault.go no longer wraps %s, so an error's shape has "+
				"changed and this file's no-secret-text rule is unmeasured", want)
		}
	}

	// And no wrap in the file interpolates anything but an error: every fmt.Errorf
	// here carries exactly one %w and no %s, %v, %q or %d.
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "fmt.Errorf(") {
			continue
		}
		for _, verb := range []string{"%s", "%v", "%q", "%d", "%x"} {
			if strings.Contains(trimmed, verb) {
				t.Errorf("store_sync_vault.go interpolates %s into an error's text, and a "+
					"bound parameter on this table is a salt, a KDF param set or a wrapped key:\n%s",
					verb, trimmed)
			}
		}
		if strings.Count(trimmed, "%w") != 1 {
			t.Errorf("store_sync_vault.go wraps with %d %%w verbs; the rule is one wrapped "+
				"error and a fixed operation name:\n%s", strings.Count(trimmed, "%w"), trimmed)
		}
	}
}

// TestVaultKeySourceCarriesTheContract pins the comments this file exists to
// carry, because each is a reason a future reader would otherwise re-litigate — and
// the salt's non-secrecy is the one most likely to be "fixed" in the
// security-wardening direction, which would be a regression: withholding a salt
// buys no security and costs the ability to derive the key anywhere but the device
// that wrapped it.
func TestVaultKeySourceCarriesTheContract(t *testing.T) {
	src := storeVaultSourceText(t)
	for _, want := range []struct{ what, needle string }{
		{"the salt is not a secret", "THE SALT IS NOT A SECRET"},
		{"why a wrapped key alone is unopenable", "USELESS WITHOUT ITS DERIVATION INPUTS"},
		{"the ErrDisabled precedent, cited by FILE", "store_settings.go:227-229"},
		{"the store may not import internal/sync", "never imports internal/sync"},
	} {
		if !strings.Contains(src, want.needle) {
			t.Errorf("store_sync_vault.go does not carry %s (%q): the comment IS the "+
				"contract and a reader who cannot find it will re-litigate it",
				want.what, want.needle)
		}
	}
}

// TestVaultKeyRowHasNoWrappedKeyField is a SHAPE assertion rather than a value
// one, and it is the type-level half of the route's contract: no field exists for
// a wrapped key to be put in, so a future edit cannot leak it from a read without
// first adding a field and naming what it is for.
func TestVaultKeyRowHasNoWrappedKeyField(t *testing.T) {
	rowType := reflect.TypeOf(VaultKeyRow{})
	for i := range rowType.NumField() {
		field := rowType.Field(i)
		if strings.EqualFold(field.Name, "WrappedKey") || strings.Contains(field.Tag.Get("json"), "wrapped") {
			t.Errorf("store.VaultKeyRow has a %s field: this type is what `GET /v1/sync/vault` "+
				"answers from and it must never carry the wrapped key (0007 section 8)", field.Name)
		}
	}
	// The three derivation inputs are all present, so the absence above is not a
	// type that stopped carrying anything.
	for _, want := range []string{"KDFParams", "KDFVersion", "KDFSalt"} {
		if _, ok := rowType.FieldByName(want); !ok {
			t.Errorf("store.VaultKeyRow has no %s field, so a browser cannot get that "+
				"derivation input", want)
		}
	}
}

// storeVaultSourceText reads this file's own production source, so the pins above
// read the REAL file rather than a copy that could drift — the same pattern
// storeSyncSourceText uses, including its stat guard so a miss names the working
// directory rather than reporting a bare "no such file".
func storeVaultSourceText(t *testing.T) string {
	t.Helper()

	if _, err := os.Stat(storeVaultFile); err != nil {
		t.Fatalf("read %s: %v — the vault store's source is not where this file says it is",
			storeVaultFile, err)
	}
	raw, err := os.ReadFile(storeVaultFile)
	if err != nil {
		t.Fatalf("read %s: %v", storeVaultFile, err)
	}
	return string(raw)
}

// storeVaultFile is the production file the source assertions are about.
const storeVaultFile = "store_sync_vault.go"
