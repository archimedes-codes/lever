// Package server — the total-sync VAULT-KEY handlers: the wrapped recovery key's
// read and its write, and the derivation inputs that make it openable.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT MORE LINES IN handlers_sync.go. That file
// crossed AGENTS.md's 600-line rule the moment this route grew the salt and the
// KDF version, and the rule is that a file crossed past it is split in the commit
// that grows it — "the split is part of the change, while the reason for it is
// still obvious". The reason IS obvious here, and it is not only a line count: the
// record routes move opaque ciphertext a device pulls and their subject is BYTE
// BOUNDS (maxSyncPushBytes, maxSyncPullBytes, the keyset cursor), while this route
// moves DERIVATION INPUTS and its subject is WHAT MAY LEAVE THE TABLE. Two
// subjects, two files, each readable in one pass.
//
// THE DEGRADE ORDER IS handlers_sync.go's, statement for statement, and the
// repetition is deliberate rather than an oversight to factor out: nil
// collaborator FIRST, before any body is read → the defensive 401 → the unowned
// 403 → parse and validate the CALLER'S OWN INPUT → call the collaborator →
// fixed-message errors. A shared helper would hide the order behind a call, and
// the order IS the security property on these routes — a 503 that arrives after
// a parse spends work a deployment without a database should not spend.
// syncUnavailableMessage, syncUnauthenticatedMessage, syncUnownedMessage,
// syncInternalMessage, syncMalformedBodyMessage, syncTooLargeMessage,
// syncServiceFailedMsg and errLogSyncFailed are all declared in handlers_sync.go
// and shared with it: same package, one vocabulary, and this route's own three
// messages, its one body bound and its two wire types live here because they are
// this route's.
//
// THE ONE ABSENCE THIS FILE EXISTS TO KEEP: NO RESPONSE CARRIES THE WRAPPED KEY.
// syncVaultGetResponse has no field for it and selectVaultKeySQL does not select
// it, so the guarantee is three-sided — statement, type and route — and
// TestVaultGetNeverReturnsTheWrappedKey pins the response. THE SALT IS IN THE
// RESPONSE AND THAT IS NOT A CONTRADICTION: 0007 section 11 records that a salt
// is not a secret and is public by design, so withholding it would buy no security
// and would cost the only thing that makes the key derivable outside the device
// that wrapped it.
package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
)

// The vault route's three client-visible messages and its one body bound, all of
// them HERE rather than in handlers_sync.go's shared blocks because all four are
// about this route's body: no other route reads a wrapped_key, a kdf_salt, a
// kdf_version or a 64 KiB ceiling. Each message is a fixed literal and never a
// wrapped error's text, per respond.go's contract.
const (
	// syncVaultKeyRequiredMessage answers a PUT /v1/sync/vault with an empty
	// wrapped_key.
	syncVaultKeyRequiredMessage = "a PUT to /v1/sync/vault requires a base64 wrapped_key"
	// syncVaultSaltRequiredMessage answers a PUT with a missing or non-base64
	// kdf_salt. It is its OWN message rather than a second case of
	// syncVaultKeyRequiredMessage, and the reason is that the two failures are
	// not the same fact for a caller: a bad wrapped_key means "your key could
	// not be stored", a bad salt means "it could be stored and would then be
	// unopenable". One message for both would hide which of the two the caller
	// got wrong, and neither answer needs the other's vocabulary.
	syncVaultSaltRequiredMessage = "a PUT to /v1/sync/vault requires a base64 kdf_salt"
	// syncVaultKDFVersionMessage answers a kdf_version that DECODED and is
	// outside [1, maxSyncKDFVersion] — which in practice means below 1 or exactly
	// zero, because the field is a `*int16` and encoding/json refuses anything
	// above 32767 before this guard runs (that case arrives as
	// syncMalformedBodyMessage instead; maxSyncKDFVersion's doc carries the whole
	// distinction). Its own message for the same reason as the two above: the value
	// is never echoed, so what the caller needs to know is WHICH field was wrong.
	syncVaultKDFVersionMessage = "kdf_version must be an integer in the supported range"

	// maxSyncVaultBodyBytes bounds the PUT /v1/sync/vault body: 64 KiB. A wrapped
	// key is a small blob (a derived key plus AEAD framing, per internal/sync),
	// kdf_params is a small JSON object and kdf_salt is 16 bytes base64'd to 24
	// characters; 64 KiB is generous against all three and still refuses the flood.
	//
	// IT IS HERE AND NOT IN handlers_sync.go's shared bound block, which is the rule
	// this file's split follows: a bound belongs beside the handler that reads it,
	// and no record route reads this one.
	maxSyncVaultBodyBytes = 64 << 10
)

// syncVaultGetResponse is the body of a successful GET /v1/sync/vault, and it
// carries the THREE DERIVATION INPUTS plus the existence flag. THERE IS NO
// wrapped_key KEY and that absence is the route's contract: 0007 section 8's
// trade is that the server holds something it cannot open, and a GET that
// delivered it would widen that trade silently.
// TestVaultGetNeverReturnsTheWrappedKey is the pin, and it asserts the key COUNT
// rather than a fixed list so a key cannot be added here without failing it.
//
// THE SALT IS HERE AND THAT IS NOT A LEAK. `kdf_salt` is not a secret — an
// attacker holding wrapped_key already holds it, and withholding it would buy no
// security while costing the one property that makes the key derivable anywhere
// but the device that wrapped it (0007 section 11). A reader who wants the route
// to be tighter has found the wrong column to tighten.
type syncVaultGetResponse struct {
	// KdfParams is the stored `kdf_params` JSON verbatim: `{"iterations":…}` in
	// v1, carrying the PBKDF2 round count. The server never parses it, so a v2
	// KDF's parameter set travels unchanged (0007 section 8).
	KdfParams string `json:"kdf_params"`
	// KdfVersion is which KDF generation produced the row: 1 is PBKDF2-HMAC-
	// SHA256. A client reads it BEFORE KdfParams, to know whether it can derive
	// from this row at all.
	KdfVersion int16 `json:"kdf_version"`
	// KdfSalt is base64 of the per-user salt, the derivation input PBKDF2 needs
	// beside the password. NOT a secret; see the type's doc.
	KdfSalt string `json:"kdf_salt"`
	// HasVaultKey reports whether a wrapped-key row exists at all. false is
	// the state a first vault-key write arrives in, and it is not an error.
	HasVaultKey bool `json:"has_vault_key"`
}

// syncVaultPutRequest is the wire shape of PUT /v1/sync/vault.
type syncVaultPutRequest struct {
	// WrappedKey is base64 of the sealed recovery key.
	WrappedKey string `json:"wrapped_key"`
	// KdfParams is the JSON describing the KDF that wrapped it, carrying the
	// PBKDF2 round count in v1. It is stored VERBATIM as a string: the server
	// cannot validate a KDF description it does not implement, and 0007 section
	// 8's point is that a v2 row must be readable beside a v1 one without a
	// migration.
	KdfParams string `json:"kdf_params"`
	// KdfSalt is base64 of the per-user salt the key was derived from. It is
	// REQUIRED with the wrapped key, and the reason is that a wrap without its
	// salt is unopenable everywhere: PBKDF2 answers a key for every salt, so a
	// missing one does not fail at write time — it fails in a browser as a wrong
	// password, on every device, forever.
	KdfSalt string `json:"kdf_salt"`
	// KdfVersion is which KDF generation produced this row. It is OPTIONAL and
	// absent means 1 (syncDefaultKDFVersion), which is what keeps a client written
	// before the column existed working: it sends wrapped_key and kdf_params and
	// gets a v1 row, which is exactly what it meant to write.
	KdfVersion *int16 `json:"kdf_version"`
}

// syncDefaultKDFVersion is the KDF version an absent `kdf_version` means: 1,
// PBKDF2-HMAC-SHA256 at the count `kdf_params` carries.
//
// It mirrors 0007_total_sync.sql's `kdf_version smallint NOT NULL DEFAULT 1`, and
// the two must agree because they answer the same question from two sides — the
// database's default for a row inserted without the column, and this route's
// default for a body that omits the field. A client written before the column
// existed sends no version and means v1, so the default is not a guess; it is the
// only version v1 rows can be.
const syncDefaultKDFVersion int16 = 1

// The highest KDF version this route will store. It is a bound on the CALLER'S
// INPUT rather than a policy: the column is `smallint`, so a body carrying 40000
// would be refused by PostgreSQL with a 22003 arithmetic error — a 500 and a log
// line for a typo. Refusing it here answers 400 with a fixed message instead, and
// it also refuses the version no client in the tree can derive from, which is a
// row that would be written and never openable.
//
// WHAT THE CALLER ACTUALLY RECEIVES FOR AN OVER-LARGE VALUE, stated because the
// two cases are not the same and the difference is in the Go type rather than in
// the column: `KdfVersion` on syncVaultPutRequest is a `*int16`, so encoding/json
// fails to DECODE a number above 32767 before this guard ever runs, and the caller
// gets syncMalformedBodyMessage's 400 — the generic malformed-body answer — rather
// than syncVaultKDFVersionMessage's. The guard still earns its place, for the case
// the decode does NOT catch: a value inside int16's range but above this bound
// cannot exist today (32767 IS int16's maximum), so what the guard really refuses
// is a version above the bound SHOULD the field ever be widened to an int or an
// int32 — at which point the arithmetic error becomes reachable and this is the
// line that answers 400 instead. Defence in depth, and the comment used to
// promise a KDF-version message for a case the type makes unreachable.
const maxSyncKDFVersion = 32767

// handleGetVault answers GET /v1/sync/vault with the three derivation inputs and
// the existence flag: {"kdf_params":…,"kdf_version":…,"kdf_salt":…,"has_vault_key":…}.
//
// IT NEVER RETURNS THE WRAPPED KEY, and the absence is the contract rather
// than an omission: 0007 section 8's trade is that the server holds something
// it cannot open, and this route's body shape is what keeps that trade from
// widening silently. TestVaultGetNeverReturnsTheWrappedKey drives a store
// holding a wrapped key and asserts the body has no key in it.
//
// IT DOES RETURN THE SALT, and the two are not inconsistent: the salt is not a
// secret (0007 section 11), the wrapped key is. Returning one and withholding the
// other is the whole shape of the route — a client that has the salt, the params
// and the human's password derives the key; a client that had the wrapped key
// without the salt could derive nothing.
func (s *Server) handleGetVault(w http.ResponseWriter, r *http.Request) {
	if s.deps.Sync == nil {
		respondError(w, http.StatusServiceUnavailable, syncUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, syncUnauthenticatedMessage)
		return
	}

	if device.UserID == "" {
		respondError(w, http.StatusForbidden, syncUnownedMessage)
		return
	}

	row, found, err := s.deps.Sync.VaultKey(r.Context(), device.UserID)
	if err != nil {
		s.logger.Error(syncServiceFailedMsg, "error", errLogSyncFailed(err))
		respondError(w, http.StatusInternalServerError, syncInternalMessage)
		return
	}
	if !found {
		// The miss answers has_vault_key false and EMPTY derivation inputs,
		// not a 404: there is no row to describe, and a 404 would tell a caller
		// something about the user's enrollment state that a 200 with a false
		// already says. The three inputs are zeroed rather than carried over, so
		// a miss cannot answer with a stale salt.
		respondJSON(w, http.StatusOK, syncVaultGetResponse{HasVaultKey: false})
		return
	}
	respondJSON(w, http.StatusOK, syncVaultGetResponse{
		KdfParams:   row.KDFParams,
		KdfVersion:  row.KDFVersion,
		KdfSalt:     base64.StdEncoding.EncodeToString(row.KDFSalt),
		HasVaultKey: true,
	})
}

// handlePutVault answers PUT /v1/sync/vault, bounded at maxSyncVaultBodyBytes,
// answering 204 on success.
//
// The wrapped key travels base64-encoded and is stored VERBATIM: the server
// cannot open it (0007 section 8), so there is nothing to validate beyond
// "it is base64 and it is not empty", and a server that parsed it would be
// parsing a secret.
//
// THE SALT IS REQUIRED WITH IT, and that is the one validation this write
// gains from the derivation inputs. A wrap stored WITHOUT its salt is a row
// nobody can derive a key from — PBKDF2 answers a key for every salt, so the
// write succeeds and the failure lands later, in every browser and on every
// device, as "wrong password" with no diagnostic anywhere. Refusing it here
// turns an unopenable row into a 400 the caller can act on. The salt is NOT
// length-checked: a length rule is internal/sync's (saltSize), the store may not
// import it, and this layer would then be enforcing a constant it cannot see.
//
// `kdf_version` is OPTIONAL and absent means syncDefaultKDFVersion, so a client
// written before the column existed keeps working. A version OUTSIDE
// [1, maxSyncKDFVersion] is a 400: below 1 there is no such KDF, and above
// PostgreSQL's smallint ceiling the INSERT would fail with an arithmetic error —
// a 500 and a log line for a typo in the caller's own body.
func (s *Server) handlePutVault(w http.ResponseWriter, r *http.Request) {
	if s.deps.Sync == nil {
		respondError(w, http.StatusServiceUnavailable, syncUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, syncUnauthenticatedMessage)
		return
	}

	if device.UserID == "" {
		respondError(w, http.StatusForbidden, syncUnownedMessage)
		return
	}

	// The bound is this route's own and smaller than the push's: a wrapped
	// key is a small blob. Over the bound is 413, the same recognition as
	// everywhere else in this file.
	body := http.MaxBytesReader(w, r.Body, maxSyncVaultBodyBytes)
	var req syncVaultPutRequest
	decoded := json.NewDecoder(body)
	if err := decoded.Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			respondError(w, http.StatusRequestEntityTooLarge, syncTooLargeMessage)
			return
		}
		respondError(w, http.StatusBadRequest, syncMalformedBodyMessage)
		return
	}
	if decoded.More() {
		// A second JSON value is refused rather than ignored, on
		// readSettingsObject's reasoning: a vault-key write is ONE write, and
		// a client that sent two has a bug worth a 400.
		respondError(w, http.StatusBadRequest, syncMalformedBodyMessage)
		return
	}

	wrappedKey, err := base64.StdEncoding.DecodeString(req.WrappedKey)
	if err != nil || len(wrappedKey) == 0 {
		respondError(w, http.StatusBadRequest, syncVaultKeyRequiredMessage)
		return
	}

	// THE SALT IS DECODED AND CHECKED FOR PRESENCE, and the two are not the same
	// check: a malformed base64 and an empty one are different caller errors that
	// happen to earn the same 400, because both mean "this row would be
	// unopenable" and the fixed message says nothing about which.
	salt, err := base64.StdEncoding.DecodeString(req.KdfSalt)
	if err != nil || len(salt) == 0 {
		respondError(w, http.StatusBadRequest, syncVaultSaltRequiredMessage)
		return
	}

	version, err := syncKDFVersion(req.KdfVersion)
	if err != nil {
		respondError(w, http.StatusBadRequest, syncVaultKDFVersionMessage)
		return
	}

	if err := s.deps.Sync.PutVaultKey(r.Context(), device.UserID, req.KdfParams, version, salt, wrappedKey); err != nil {
		// The wrapped key is NOT named in the log or the response, and the
		// type-only log line is what keeps a pgx error shape that echoed the
		// bound parameter from putting recovery-key material in the journal.
		s.logger.Error(syncServiceFailedMsg, "error", errLogSyncFailed(err))
		respondError(w, http.StatusInternalServerError, syncInternalMessage)
		return
	}

	respondJSON(w, http.StatusNoContent, nil)
}

// syncKDFVersion folds the PUT body's OPTIONAL version field into the version to
// store, defaulting an absent one to syncDefaultKDFVersion.
//
// THE POINTER IS WHY "ABSENT" AND "ZERO" ARE DIFFERENT FACTS. An `int16` field
// would make an omitted `kdf_version` indistinguishable from an explicit `"kdf_version":0`,
// and 0 is not a KDF version this tree has — so a client that meant v1 by
// omitting the field would have its intent rewritten into a row no client can
// derive from. A `*int16` decodes an absent field as nil and an explicit zero as
// a zero, which this function then refuses.
//
// THE RANGE IS [1, maxSyncKDFVersion] and both ends earn their place: below 1
// there is no such KDF, and above PostgreSQL's smallint ceiling the INSERT fails
// with an arithmetic error that would reach the caller as a 500 and a log line.
//
// THE UPPER END IS UNREACHABLE THROUGH THE WIRE TODAY, and saying so is the point
// of this paragraph rather than a caveat: the parameter is a `*int16`, so a body
// carrying a number above 32767 fails to DECODE and the caller gets the
// malformed-body 400 without this function ever running. The comparison stays
// because the bound is the route's policy and not the type's — widen the field to
// an int or an int32 and the arithmetic error becomes reachable, and this line is
// what answers 400 instead of a 500. maxSyncKDFVersion's doc carries the same
// distinction for a reader who lands there first.
func syncKDFVersion(version *int16) (int16, error) {
	if version == nil {
		return syncDefaultKDFVersion, nil
	}
	if *version < 1 || *version > maxSyncKDFVersion {
		// The value is NOT named in the wrap: the caller gets a fixed 400, and
		// echoing its own body back is the reason syncMalformedBodyMessage exists.
		return 0, fmt.Errorf("server: sync kdf version is outside [1,%d]", maxSyncKDFVersion)
	}
	return *version, nil
}
