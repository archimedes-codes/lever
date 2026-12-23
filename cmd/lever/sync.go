// The total-sync browser surface's wiring: the adapter that maps the store's
// sealed-record rows onto internal/web's seam, and the builder that decides
// whether the website has that collaborator at all.
//
// WHY THIS IS A FILE OF ITS OWN. cmd/lever/web.go is close to AGENTS.md's 600-line
// breakpoint by its own header's reckoning, so a new adapter goes in the file named
// for its subject rather than appended to the pile. That is the rule's own words — "A
// file you are about to grow past ~600 lines is split in the same commit that grows
// it" — and it is also the shape login_budget.go and sweepers.go took out of web.go
// for the same reason. pairing.go and settings.go are the precedent for a
// composition-root subject in its own file; this is that precedent pointed at the
// browser surface. No line count is quoted for web.go: a number in a header is stale
// the first time the file is edited, and "the rule it is near" is the part that stays
// true.
//
// WHY THE ADAPTER IS HERE AND NOT IN internal/web. internal/web may import only
// internal/config and internal/oidc (AGENTS.md's dependency direction), so it
// cannot name *store.PG — whose ReadSyncManifest returns []store.SyncManifestRow
// and SyncRecordsForIDs returns []store.SyncSealedRow, which are the SAME FIELD
// NAMES as web.SyncRecordSummary and web.SealedRecord but DIFFERENT TYPES, so Go
// will not accept *store.PG structurally. deviceListAdapter and
// settingsAdapter are the two precedents in web.go, and the mapping lives here
// because cmd/lever is the only package that may name both sides.
//
// THIS ADAPTER DOES NOT DECRYPT, AND IT COULD NOT. It imports neither
// internal/settings nor internal/sync and has no key to do it with: under E2EE the
// vault key is derived in the browser from a password the server never sees
// (ADR 0007 Decision 10), so what this adapter moves about a key is the DERIVATION
// INPUTS and nothing else — ciphertext about records, and two columns about a key
// it cannot use. That is the opposite of settingsAdapter's rule, which holds a
// cipher precisely to open a document and then drop the plaintext — and web.go's
// settingsAdapter doc is where that difference is written down from the other side.
//
// WHAT IS NOT HERE, AND WHY. No decrypt call, and none will ever be: this
// adapter reads `sync_vault_keys` for the DERIVATION INPUTS a browser needs — the
// KDF parameters, the KDF generation and the per-user salt — and nothing else about
// a key, because no part of this process can use them. It reads them because it is
// the only package that may name both `*store.PG` and `web.SyncManifest`, and it
// reads them through store.ReadVaultKey, which selects the inputs and NOT the
// wrapped key. A reader looking for a decrypt call here has found the wrong file:
// cmd/lever's settingsAdapter is the one that holds a key, and it holds it for a
// different feature.
//
// THE ONE EXCEPTION IS WrappedVaultKeyFor, AND THE EXCEPTION IS THE ROUTE'S
// WHOLE REASON TO EXIST. Browser unlock needs the owner's wrapped key through
// a human session, not a device token, and the store's ReadWrappedVaultKey is
// the explicit key-leaving path Task 1 added for exactly that. It is a SEPARATE
// METHOD FROM SyncManifestFor on purpose: ReadVaultKey, which the manifest read
// uses, still selects the derivation inputs and NOT the key, so GET
// /v1/sync/vault keeps answering params, version, salt and has_vault_key and
// never the key (0007 section 8). Widening ReadVaultKey's projection would
// silently put the key on the API route — the exact trade 0007 section 8 made.
//
// THE COMPILE-TIME PIN FOR THIS ADAPTER IS ONE LINE IN web.go'S EXISTING var
// BLOCK — `_ web.SyncReader = syncReaderAdapter{}` — and it is NOT DUPLICATED here,
// for the mechanical reason its own note gives: a second declaration would compile
// while reading as two authorities. The pin exists in that block today, so a drift in
// either method fails there AND at the `return` inside syncViewFor rather than only
// at one of the two.
package main

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// syncBlobNonceSize is the length of the AES-GCM nonce at the front of a sealed
// blob: nonce(12) ‖ ciphertext ‖ tag(16), in one bytea column.
const syncBlobNonceSize = 12

// syncReaderAdapter is *store.PG seen as web.SyncReader, with the row mapping and
// the nonce slice that make the seam hold.
type syncReaderAdapter struct {
	// pg is the store the two methods are forwarded to. A concrete *store.PG for
	// the reason deviceListAdapter's and settingsAdapter's are: the three sync
	// statements live on *store.PG rather than on the four-method store.Store
	// interface (ADR 0007 Decision 12).
	pg *store.PG
}

// SyncManifestFor returns userID's record metadata, mapped from the store's rows,
// together with the vault key's derivation inputs.
//
// THE MAPPING IS THREE FIELD COPIES, A SUM, TWO PASSED-THROUGH FACTS AND ONE
// SECOND READ, and nothing else. TotalSize is accumulated here rather than asked
// of the store, because a sum over rows the adapter already holds is one loop and
// a second statement would be a second round trip for a number the caller can add
// up. Truncated and KDFVersion are the two facts that arrive from the store
// already decided and are copied rather than recomputed — see the call and the
// `found` branch below.
//
// THE SECOND READ IS store.ReadVaultKey, AND IT IS WHY THE PAGE'S UNLOCK CONTROL
// CAN EXIST AT ALL. A wrapped key is not openable from its bytes alone: PBKDF2
// takes a password, a SALT and a ROUND COUNT, so a browser holding only the key
// could derive any number of keys and have no way to choose. The three inputs come
// from sync_vault_keys beside it — `kdf_params` carries the round count as JSON,
// `kdf_salt` is the salt — and they are what static/sync.js reads out of the page.
// THE VERSION IS THE FOURTH COLUMN ON THAT ROW AND IT GOES ALONG, because the
// params are only meaningful for the KDF generation that wrote them: `kdf_version`
// says which one, and a browser that never learns it cannot tell a derivation it
// cannot perform from a wrong password.
//
// THE MANIFEST READ IS store.ReadSyncManifest AND NOT THE WRAPPER BESIDE IT, which
// is the same read with the truncated flag DISCARDED. The flag is a fact about the
// table (the store over-reads one row past its own cap to answer it), and a page
// that cannot carry it reports the rows it got as the whole corpus — so the wrapper
// is the wrong call for a seam whose struct has a field for exactly this.
//
// THE TWO READS ARE NOT ONE TRANSACTION AND THAT IS NOT A HAZARD HERE: a manifest
// and a vault-key row are unrelated facts about one user, a torn read shows a
// human a table from one instant and an unlock control from the next, and neither
// can be wrong in a way that matters. What WOULD matter is a store failure, and
// that is an error rather than a silently-empty manifest — see below.
//
// THE SALT IS BASE64'D HERE AND NOT IN internal/web, because the seam carries a
// STRING (web.SyncManifest.KDFSalt) and bytes have to become text somewhere. It is
// base64 rather than hex or raw because it is the encoding the export and the pull
// already use for ciphertext, so a browser has one decoder rather than two — and
// because a salt is NOT a secret (0007 section 11), putting it on a page in the
// clear is not a leak to weigh.
//
// A HUMAN WITH NO WRAPPED KEY GETS AN EMPTY KDFParams AND KDFSalt AND
// HasVaultKey false, which is what hides the unlock control: the page must not
// offer a password field that cannot derive anything. That is the `!found` branch
// below, and it is NOT an error — it is the state a first vault-key write arrives
// in.
//
// NO ERROR IS INVENTED FOR A HUMAN WITH NO RECORDS: an empty slice is the state a
// first push arrives in, which is why the page has an empty state rather than a
// 500. A STORE FAILURE IS an error, on both reads, and the handler answers its
// fixed 500 — a manifest that came back empty because the database was down would
// read as "you have never synced".
func (a syncReaderAdapter) SyncManifestFor(ctx context.Context, userID string) (web.SyncManifest, error) {
	// THE READ THAT RETURNS THE TRUNCATED FLAG, and not the same-shaped wrapper
	// beside it. store.PG.SyncRecordManifest is a convenience that DISCARDS the
	// flag, which would leave web.SyncManifest.Truncated permanently false and a
	// human with 86,000 records looking at a table of 5,000 with nothing on the
	// page saying the rest exists — the store's own doc for that read names the
	// browser's browse table as what it backs.
	rows, truncated, err := a.pg.ReadSyncManifest(ctx, userID)
	if err != nil {
		return web.SyncManifest{}, fmt.Errorf("lever: read sync manifest: %w", err)
	}
	manifest := web.SyncManifest{
		Records: make([]web.SyncRecordSummary, 0, len(rows)),
		// Passed through rather than inferred from len(rows), per
		// internal/server's SyncService.Manifest: a count against a cap cannot
		// tell "exactly at the cap" from "past it", and the store over-reads one
		// row past its own bound so the flag is a fact the query answered.
		Truncated: truncated,
	}
	for _, row := range rows {
		manifest.Records = append(manifest.Records, web.SyncRecordSummary{
			RecordID:  row.RecordID,
			Version:   row.Version,
			Size:      row.Size,
			UpdatedAt: row.UpdatedAt,
		})
		manifest.TotalSize += row.Size
	}

	vault, found, err := a.pg.ReadVaultKey(ctx, userID)
	if err != nil {
		// The error's own text is the store's, which names the operation and
		// nothing else — no salt byte, no params and no wrapped key. It reaches a
		// log line through the handler's type-only logger, not through this wrap.
		return web.SyncManifest{}, fmt.Errorf("lever: read vault key: %w", err)
	}
	if found {
		manifest.HasVaultKey = true
		manifest.KDFParams = vault.KDFParams
		// THE VERSION RIDES ALONGSIDE THE TWO DERIVATION INPUTS, and the reason
		// is that the browser cannot ask: docs/api-v1.md section 9 tells a client
		// to read `kdf_version` BEFORE `kdf_params` to know whether it can derive
		// from this row at all, and a page that never rendered it would run
		// PBKDF2-SHA-256 over a v2 row's salt and params and report a failure
		// indistinguishable from a wrong password. PUT /v1/sync/vault accepts any
		// version in [1, 32767] and stores the row, so the row can exist before
		// any KDF this page derives — refusing on the version is static/sync.js's
		// job and this is the line that makes it possible.
		manifest.KDFVersion = vault.KDFVersion
		manifest.KDFSalt = base64.StdEncoding.EncodeToString(vault.KDFSalt)
	}
	return manifest, nil
}

// SealedRecords returns the sealed blobs for recordIDs, mapped from the store's
// rows, WITH THE NONCE SLICED OUT OF THE BLOB.
//
// THE SLICE IS THE WHOLE SUBSTANTIVE THING THIS ADAPTER DOES, and there is no
// `nonce` COLUMN TO READ INSTEAD. internal/sync's blob layout is
// `nonce(12) ‖ ciphertext ‖ tag(16)` and the whole thing is ONE bytea, recorded in
// internal/store/migrations/0007_total_sync.sql section 10 precisely so that a
// reader looking for a nonce column does not conclude it is missing: splitting the
// nonce out would mean storing it twice or slicing it in two places, and either is
// a bug waiting for the day the two copies disagree.
//
// So Payload is base64 of the WHOLE stored blob — nonce included, which is what a
// device's pull and static/sync.js both expect — and Nonce is base64 of the first
// twelve bytes of that same value. They overlap by design and that is not a
// redundancy to remove: the export's reader uses whichever field it needs without
// knowing the framing.
//
// A record id that is not the caller's is simply ABSENT from the result: the
// ownership predicate is in the store's SQL (`WHERE user_id = $1`), and "not yours"
// and "no such record" are one answer there — the enumeration defence, and the
// reason the handler has nothing to branch on.
//
// NOTHING IS DECRYPTED. The bytes are base64'd and returned; a wrong key, a wrong
// AAD and a corrupt blob are the BROWSER's discovery, and one failure for all
// three is internal/sync's ErrUnopenable rule restated on the wire.
func (a syncReaderAdapter) SealedRecords(ctx context.Context, userID string, recordIDs []string) ([]web.SealedRecord, error) {
	rows, err := a.pg.SyncRecordsForIDs(ctx, userID, recordIDs)
	if err != nil {
		return nil, fmt.Errorf("lever: read sealed sync records: %w", err)
	}
	sealed := make([]web.SealedRecord, 0, len(rows))
	for _, row := range rows {
		// A blob shorter than the nonce is not a blob this layout can describe.
		// It is skipped rather than sliced: slicing would panic on a short value,
		// and a truncated row is a storage fact worth hearing about in the browser
		// as a record that did not open rather than as a 500 for the whole export.
		// internal/sync's minBlobLength (nonce + tag) is what a well-formed value
		// always exceeds, so this branch is unreachable for anything the seal
		// wrote — and a record that goes missing from an export is a smaller wrong
		// than a request goroutine that panics, which is why the skip is here
		// rather than an error the handler would have to answer.
		if len(row.Payload) < syncBlobNonceSize {
			continue
		}
		sealed = append(sealed, web.SealedRecord{
			RecordID: row.RecordID,
			// The nonce is SLICED, not queried: payload[:12] of the same bytes
			// below. There is no nonce column (migration 0007 section 10).
			Nonce:   base64.StdEncoding.EncodeToString(row.Payload[:syncBlobNonceSize]),
			Payload: base64.StdEncoding.EncodeToString(row.Payload),
		})
	}
	return sealed, nil
}

// WrappedVaultKeyFor returns userID's wrapped recovery key, base64'd, and
// whether the row exists at all.
//
// THIS IS THE ADAPTER'S ONE KEY-LEAVING READ, and the file header's "no key
// bytes leave this table" sentence is narrowed by it on purpose. ReadVaultKey
// still selects the derivation inputs and NOT the wrapped key, so GET
// /v1/sync/vault keeps answering params, version, salt and has_vault_key and
// never the key (0007 section 8). Browser unlock is the explicit counter-path:
// the human's own signed-in session asks for the wrapped key by name, through
// this method, and the store's `WHERE user_id = $1` predicate addresses at most
// the caller's one row. The two reads are separate statements on purpose —
// widening ReadVaultKey's projection would silently put the key on the API
// route, which is exactly what 0007 section 8 traded away.
//
// THE BYTES COME BACK BASE64'D HERE AND NOT IN internal/web, for the same
// reason the salt is base64'd in SyncManifestFor: the seam carries a STRING
// (web.SyncReader.WrappedVaultKeyFor's wrappedKey) and bytes have to become
// text somewhere, and base64 is the encoding the export's payload and the
// manifest's KDFSalt already use, so a browser has one decoder rather than two.
//
// A MISS IS ("", false, nil), NOT AN ERROR: the same miss shape
// store.ReadVaultKey gives, and the state a human who never enrolled arrives
// in. A STORE FAILURE IS an error, wrapped with the operation name only — no
// salt byte, no params and no wrapped-key byte in the text — so the handler
// answers its fixed 500 rather than a delivery that looks like "no key".
//
// NOTHING IS DECRYPTED AND NOTHING IS LOGGED HERE: the adapter holds no key it
// could open with, and the handler owns the audit record and the 500.
func (a syncReaderAdapter) WrappedVaultKeyFor(ctx context.Context, userID string) (wrappedKey string, found bool, err error) {
	key, found, err := a.pg.ReadWrappedVaultKey(ctx, userID)
	if err != nil {
		// The error's own text is the store's, which names the operation and
		// nothing else — no wrapped-key byte, no salt, no params. It reaches a
		// log line through the handler's type-only logger, not through this wrap.
		return "", false, fmt.Errorf("lever: read wrapped vault key: %w", err)
	}
	if !found {
		return "", false, nil
	}
	return base64.StdEncoding.EncodeToString(key), true, nil
}

// syncViewFor builds the website's total-sync seam over the store, or returns an
// untyped nil when there is no database.
//
// IT BORROWS settingsViewFor's UNTYPED-NIL DISCIPLINE AND NOT ITS ARITY, and the
// difference is the point rather than an inconsistency. settingsViewFor takes
// three arguments because settings sync pairs a store with a cipher: two causes of
// "no collaborator" (no database, no LEVER_SETTINGS_MASTER_KEY) and two values to
// nil-check. Total sync has NO SECOND HALF — the server holds ciphertext only and
// needs no secret to serve it — so `pg == nil` is the only nil cause, and one
// argument is the whole truth about that.
//
// WHY A FUNCTION RATHER THAN A LITERAL IN buildWeb, which is settingsViewFor's
// stated reason and applies identically: WebsiteConfig.Sync is an INTERFACE, and a
// literal written as `syncReaderAdapter{pg: pg}` would hand the handler a NON-NIL
// INTERFACE HOLDING AN ADAPTER OVER A NIL STORE — it would pass the `cfg.Sync ==
// nil` check and then panic inside the first query instead of answering 503. Here
// the nil branch is the only way to get a nil, so the property is visible at the
// call site rather than assumed. cmd/lever/sync_test.go is the test that pins the
// nil half cannot become a typed nil.
//
// IT TAKES NO LOGGER, for the reason settingsViewFor's doc gives: neither this
// function nor the adapter it builds logs anything. The handlers own the audit and
// the 500 records, and this adapter adds no record of its own.
func syncViewFor(pg *store.PG) web.SyncReader {
	if pg == nil {
		return nil
	}
	return syncReaderAdapter{pg: pg}
}
