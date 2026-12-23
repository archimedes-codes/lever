// Package web — the total-sync browser surface's own view types and the seam it
// reads through.
//
// The browser surface for total sync: a METADATA table of a human's sealed
// records, and an export that writes ciphertext to a file on the user's machine.
//
// THIS FILE REVERSES ADR 0006 DECISION 13, BY THAT DECISION'S OWN ESCAPE HATCH.
// Decision 13 forbade a website surface from rendering a document body, and its
// wording anticipated this: "if a future card wants the contents it is a new
// decision, not an extension of this one." ADR 0007 is that new decision, and
// what it reversed is narrower than it sounds: the browser may see the contents,
// and LEVER still never renders, logs, or exports a plaintext body. Every byte
// this package moves about records is either a plaintext metadata column
// (record id, size, version, timestamp) or the sealed blob it cannot open.
//
// BROWSE IS METADATA-ONLY, and that is a property of the storage rather than a
// modesty: sync_records' columns ARE plaintext (0007_total_sync.sql section 1),
// so a table of record ids, byte sizes, versions and last-synced times needs no
// decryption and holds no user content. What it DOES hold is metadata about
// somebody's corpus, which is visible to the server by construction and is not a
// claim about access-pattern secrecy either — the vault package's own doc says
// exactly that.
//
// THE BROWSER DECRYPTS, so the seam hands back CIPHERTEXT and says so.
// SealedRecord.Payload is the whole stored blob and this package never opens it:
// under E2EE the browser holds the only plaintext and the device holds the only
// writer (ADR 0007 Decision 11), so a browser-initiated "restore" IS an export.
//
// THE SEAM IS DECLARED HERE AND ADAPTED IN cmd/lever, per the rule
// settings_view.go and device_lister.go state: internal/web imports internal/
// config and internal/oidc and nothing else, so it cannot name *store.PG (whose
// SyncRecordManifest returns []store.SyncManifestRow — the same four fields as
// SyncRecordSummary but a DIFFERENT TYPE, so Go will not accept it structurally)
// and there is no second half to pair it with. The mapping lives in cmd/lever/
// sync.go, the one package that may name both.
//
// THERE IS NO OPEN-AND-DISCARD STEP HERE, UNLIKE SettingsReader, AND THE
// DIFFERENCE IS THE FILE'S MOST IMPORTANT SENTENCE. SettingsStatusFor is allowed
// to open the sealed document to prove it decrypts and then drop the plaintext,
// because settings has a per-user key derived from an operator master key and
// cmd/lever's settingsAdapter holds it. Total sync has no such key: the vault key
// is derived from a password the server never sees, so the process COULD NOT
// open a record even if it were allowed to. A reader who copies the settings
// precedent and adds a decrypt call to this package would be writing a call with
// no key to make.
package web

import (
	"context"
	"time"
)

// SyncRecordSummary is one row of the browser's metadata table.
//
// Every field is a PLAINTEXT COLUMN on sync_records, which is why the table needs
// no decryption and why nothing a human typed can appear here: the payload is a
// different type (SealedRecord) and no template reads it.
type SyncRecordSummary struct {
	// RecordID is the record's natural key — the Archimedes row's id, immutable
	// by construction, and the one string a client may send back to the export.
	RecordID string
	// Version is the record's version as assigned by the per-user sequence. It is
	// OPAQUE to this package and to a human: it orders a pull, it does not count
	// edits, and it is deliberately not contiguous (0007_total_sync.sql section 3).
	Version int64
	// Size is the SEALED byte count, nonce and tag included. It is not the
	// plaintext's size and cannot be: the server never sees the plaintext.
	Size int64
	// UpdatedAt is the last push of this version.
	UpdatedAt time.Time
}

// SyncManifest is the whole table's payload, rendered by sync.html.
//
// IT IS A POINTER FIELD ON pageData (pageData.Sync is *SyncManifest), so a
// template that dereferences it without a nil check panics on a zero pageData —
// which is exactly what TestEveryTemplateParses renders. sync.html guards with
// {{if .Sync}} and keeps every .Sync. reference inside it.
type SyncManifest struct {
	// Records is the metadata table's rows, in the order the seam returns them.
	Records []SyncRecordSummary
	// TotalSize is the sum of Records' sealed sizes, so a browser can show what
	// an export of everything would weigh without opening a record.
	//
	// IT IS THE SUM OF THE CARRIED ROWS AND NOT OF THE CORPUS, which is a fact
	// about a human with more records than the manifest read may return — the
	// same case Truncated reports, and the reason the two fields are only useful
	// together. internal/server's syncManifestResponse states the identical
	// caveat about its own `total_size`.
	TotalSize int64
	// Truncated reports whether the store holds records the manifest read did not
	// carry, so a table showing every row it got is not showing the whole corpus.
	//
	// IT IS PASSED THROUGH FROM THE STORE AND NOT INFERRED, per the rule
	// internal/server/sync_service.go's Manifest states: a row count compared
	// against the cap cannot tell "exactly at the cap" from "past it", and the
	// store over-reads one row past its cap so "there is more" is a fact the query
	// answers rather than a guess a caller makes. The flag-dropping convenience
	// wrapper (store.PG.SyncRecordManifest) is the wrong call for this seam: this
	// struct exists to carry it, and a manifest that cannot is a page that reports
	// 5,000 records to a human with 86,000 with nothing on the page saying so.
	Truncated bool
	// HasVaultKey reports whether sync_vault_keys holds a wrapped key for this
	// human — the recovery key, not the vault key itself. It is a BOOLEAN and not
	// the key: the server cannot unwrap it and this package has no use for the
	// bytes beyond the question "is there one".
	HasVaultKey bool
	// KDFParams is the row's `kdf_params` JSON verbatim — sync.KeyParams,
	// `{"iterations": 600000}` in v1 — and it is the ITERATION COUNT static/sync.js
	// derives the vault key at.
	//
	// IT EXISTS BECAUSE A HARDCODED COUNT IN THE JS WOULD BE A SILENT FAILURE.
	// internal/sync's PBKDF2Iterations is MEASURED rather than guessed — 600 000
	// rounds, and both measurements are recorded in ADR 0007's subsection "The
	// PBKDF2 cost parameter is measured" — and a round-count mismatch is
	// indistinguishable from a wrong password: PBKDF2 answers a key either way
	// and GCM then reports one failure for a wrong count and a wrong password
	// alike. So the count rides to the browser as data and the script reads it out
	// of the page.
	//
	// Empty when the human has no wrapped key, which is the same case
	// HasVaultKey reports and the reason the page's unlock control is hidden
	// rather than broken for a human who never enrolled.
	KDFParams string
	// KDFVersion is which KDF generation produced the row: 1 is PBKDF2-HMAC-SHA-
	// 256, the only one this tree derives. It is store.VaultKeyRow.KDFVersion
	// carried through, and docs/api-v1.md section 9 states the reading rule it
	// exists for — "Read it BEFORE `kdf_params`, to know whether you can derive
	// from this row at all" — which is why the version is a COLUMN beside the
	// params rather than a key inside the JSON it would have to be parsed to find.
	//
	// IT IS HERE BECAUSE THE DERIVATION CANNOT ASK. static/sync.js would run
	// PBKDF2-SHA-256 over a v2 row's salt and params and report a failure
	// indistinguishable from a wrong password, so every human with a v2 vault
	// would be told they had forgotten it — the one failure this design exists to
	// avoid, and the reason the version has to reach the browser as DATA. The
	// script refuses on it before paying for ~600,000 rounds and names the real
	// cause; PUT /v1/sync/vault already accepts any version in [1, 32767], so the
	// row can exist long before a KDF this page can derive does.
	//
	// ZERO MEANS "there is no row", which is the case HasVaultKey reports and the
	// reason the page hides the unlock control rather than offering a password
	// field that cannot derive anything. It is also the value a browser MUST refuse
	// on rather than derive from, which is the whole reason the column is rendered
	// at all: a client that treats "no version" as "the one it knows" would derive
	// from a row that never said which KDF wrote it.
	KDFVersion int16
	// KDFSalt is base64 of sync.NewSalt's per-user salt. A salt is NOT a secret —
	// it is stored in the clear beside the wrapped key precisely so it can be read
	// back — and it is here because PBKDF2 cannot derive the key without the same
	// one the wrap used.
	KDFSalt string
}

// SealedRecord is one record's ciphertext, exactly as stored. The web package
// never opens it: under E2EE the browser holds the only plaintext.
//
// Both fields are base64 of the SAME stored bytes, with Nonce a prefix of Payload
// rather than a second value: the blob is nonce(12) ‖ ciphertext ‖ tag(16) in one
// bytea column and there is no nonce column to read (see the slice in
// cmd/lever/sync.go and 0007_total_sync.sql section 10). Sending the nonce
// separately is not redundancy for its own sake — it is what a browser decrypting
// in JS reads as the IV, and it is the first twelve bytes of what it already has,
// so a reader of the export never has to know the layout to use either field.
type SealedRecord struct {
	// RecordID is the record this blob belongs to.
	RecordID string
	// Nonce is base64 of the blob's first 12 bytes: the AES-GCM IV.
	Nonce string
	// Payload is base64 of the WHOLE stored blob, nonce included — ciphertext and
	// nothing else. It is the same base64 a device's pull answers with.
	Payload string
}

// SyncReader is the seam the browse and export routes reach.
//
// Declared here, in the package that consumes it, and returning types this
// package owns — so internal/web imports neither internal/store nor internal/sync
// for the browser surface, and cmd/lever stays the only package that names them.
//
// BOTH METHODS TAKE THE USER ID and neither takes anything the request could
// name: the caller's id comes from HumanFrom in the handler, exactly as the
// devices page and the settings view do it. A record id in an export selects WHICH
// of the caller's own rows come back and can never name an owner.
//
// NEITHER METHOD MAY DECRYPT. There is no key in this process to do it with; see
// the file header and SettingsReader's own doc, which is the opposite rule for the
// opposite feature.
type SyncReader interface {
	// SyncManifestFor returns userID's record metadata. A human with no records
	// gets an empty Records slice and no error: "never synced" is the state a
	// first push arrives in, not a failure, and it is why the page has an empty
	// state rather than a 500.
	SyncManifestFor(ctx context.Context, userID string) (SyncManifest, error)
	// SealedRecords returns the sealed blobs for recordIDs, which MUST all belong
	// to userID: the ownership predicate is in the store's SQL, and an id that is
	// not the caller's is simply absent from the result rather than an error. That
	// absence is the enumeration defence on this route — one answer for "not
	// yours" and "no such record".
	//
	// An empty recordIDs may answer an empty slice; the handler answers 400 for
	// that case itself and never asks.
	SealedRecords(ctx context.Context, userID string, recordIDs []string) ([]SealedRecord, error)
	// WrappedVaultKeyFor returns userID's wrapped recovery key and whether the
	// row exists at all. A miss is ("", false, nil), the same miss shape
	// store.ReadVaultKey gives, and is NOT an error: it is the state a human who
	// never enrolled arrives in.
	//
	// THE KEY LEAVES THE STORE HERE, IN THIS METHOD: web.SyncManifest's HasVaultKey,
	// KDFParams, KDFVersion and KDFSalt are the derivation inputs only, and
	// store.ReadVaultKey selects them and NOT the key so that GET /v1/sync/vault
	// never answers with it (0007 section 8). Browser unlock is the explicit
	// counter-path — the human's own signed-in session asks for the wrapped key
	// by name, and the ownership predicate in the store's SQL
	// (`WHERE user_id = $1`) addresses at most the caller's one row. The user id
	// comes from HumanFrom in the handler, never from the request.
	//
	// THE BYTES COME BACK BASE64'D, the same encoding the export's payload and
	// the manifest's KDFSalt already use, so a browser has one decoder rather
	// than two. NEITHER THIS METHOD NOR ITS ADAPTER DECRYPTS: there is no key in
	// this process to do it with — see the file header.
	WrappedVaultKeyFor(ctx context.Context, userID string) (wrappedKey string, found bool, err error)
}
