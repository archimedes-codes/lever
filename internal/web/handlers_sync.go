// Package web — the total-sync browser surface: browse a human's sealed records
// as metadata, and export a snapshot to a file on the user's machine.
//
// TWO ROUTES, AND THE THIRD URL IS NOT A ROUTE HERE. GET /sync renders the
// metadata table; GET /sync/export writes JSON Lines of CIPHERTEXT as a download;
// and /static/sync.js is served by writeStaticAsset in render.go through the
// syncStaticHandler below, because an asset is not a page and its writing half
// belongs beside the embed it reads from.
//
// WHY THE EXPORT IS A GET AND CARRIES NO CSRF TOKEN. It changes nothing server-side:
// it reads rows the caller already owns and writes them to a file on the caller's
// own disk. A POST would need the token the state-changing routes carry, and the
// only thing that would buy is a form on the page where a link will do. routes.go
// states the rule ("any new state-changing route must carry csrf") and this route
// is not one, so `r.With(session).Get(...)` is the whole registration.
//
// WHY THE FILE IS CIPHERTEXT AND NOT PLAINTEXT, AND WHY THAT IS NOT A WEAKER
// FEATURE. Under E2EE the browser holds the only plaintext and the device holds the
// only writer (ADR 0007 Decision 11), so a browser-initiated restore IS an export:
// a browser cannot write a device's SQLite. An export that DECRYPTED would be a
// different and worse thing — it would put plaintext in a file on a disk lever
// does not control, in a format no lever client reads, for a restore lever could
// not perform anyway. Every byte below is a byte the server cannot read, which is
// the same guarantee ADR 0007 Decision 10a keeps for lever itself.
//
// NO SECRET AND NO PLAINTEXT REACHES A LOG LINE HERE. The audit records carry the
// human's id, the route, a COUNT and a byte total — identity and shape, nothing a
// record contains — and the two 500 arms log the error's TYPE through
// errLogSyncFailed rather than its text, for the reason errLogSettingsFailed
// gives: a driver error from a query over sync_records can carry a row value, and
// on this table the payload column IS the sealed record.
//
// THE USER ID COMES FROM HumanFrom(r.Context()) ON EVERY ROUTE, never from a form
// field or a query parameter. The `records` parameter names WHICH of the caller's
// own rows come back and can never name an owner: the ownership predicate is in
// the store's SQL, and an id that is not the caller's is simply absent.
package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// The sync surface's client-visible messages. Every one is a fixed literal and
// NEVER a wrapped error's text: a wrapped error can carry SQL, a row value or a
// connection string, and these responses go to a browser.
const (
	// syncUnavailableMessage answers a nil SyncReader on all three entry points.
	// ONE constant for all three is deliberate, in the shape
	// settingsUnavailableMessage uses: it is the same fact — the deployment has
	// no total-sync collaborator — reported by three handlers, and it is the
	// taxonomy's 503 case.
	syncUnavailableMessage = "sync is unavailable: lever cannot read your records right now"
	// syncInternalMessage is the catch-all on a read, an export-read or a render
	// failure.
	syncInternalMessage = "your records could not be read"
	// syncExportInternalMessage is the catch-all on an export failure specifically,
	// so a half-built download and a failed page render do not read alike.
	syncExportInternalMessage = "the snapshot could not be built"
	// syncExportBadRequestMessage answers a request with no record ids and one
	// over the cap. ONE message for both: each is "this request asked for a
	// snapshot in a way this route does not serve", and a second message would
	// tell a prober which of two guards it tripped.
	syncExportBadRequestMessage = "the snapshot request is not valid: name the records to export"
	// syncStaticMessage answers a request for anything that is not an allowlisted asset.
	//
	// IT IS DECLARED HERE AND READ IN render.go's writeStaticAsset, which is the only
	// other reader: the message belongs to this route's vocabulary, and the helper
	// that writes the asset answers 404 with it rather than inventing a second
	// sentence for the same fact.
	syncStaticMessage = "no such asset"
)

// maxExportRecords is the most record ids one export request may name.
//
// IT IS A GUARD AGAINST A URL, NOT A POLICY. A browser building an export of every
// record puts one `records=` parameter per id in a query string, and a corpus of
// 77,000 records would make a URL of hundreds of kilobytes — one request, one pass
// over the whole corpus, and a proxy that may refuse the URL long before lever
// sees it. The cap keeps that request answerable and cheap rather than deciding
// that a human may not export their own corpus; anything above it is a 400 and the
// human is told to export a smaller slice.
const maxExportRecords = 500

// jsonlContentType is the export's content type, and it is the FIRST non-HTML one
// this package writes.
//
// WHY IT HAS TO BE SET EXPLICITLY. securityHeaders puts `X-Content-Type-Options:
// nosniff` on EVERY response, this one included, so a response with no content
// type is sniff-blocked rather than offered — the browser refuses to open the
// download it was asked for. The explicit type is what makes the file openable.
const jsonlContentType = "application/jsonl; charset=utf-8"

// javascriptContentType is the static asset's content type, and it is the second
// non-HTML one this package writes.
//
// `script-src 'self'` ALLOWS an external same-origin file, so no CSP change
// accompanies it: the policy already permits this response and forbids the inline
// alternative it replaces.
const javascriptContentType = "application/javascript; charset=utf-8"

// errLogSyncFailed is the one thing between a sync collaborator's error and this
// file's 500 log lines: the error's TYPE and nothing of its text.
//
// It is errLogSettingsFailed pointed at a different table, for a sharper version
// of the same reason: a driver error from a sync_records query can carry a ROW
// VALUE, and the payload column here is the sealed record — so a pgx error shape
// that echoed a bound parameter would put somebody's ciphertext in the journal,
// and ciphertext in a log line is the at-rest boundary crossed for a read of the
// storage layer even though nobody can read it.
//
// It takes only an error, and that is not carelessness about the shape of the rule:
// this package may not import internal/store to branch on a type (AGENTS.md's
// dependency direction), and %T is what the boundary needs anyway — the class, not
// the message.
//
// EVERY 500 ARM IN THIS FILE GOES THROUGH IT, THE RENDER ARM INCLUDED. That last
// one is the sharpest of the four and it is not obviously a collaborator's error:
// renderPage wraps a template's error text, and that text can quote a RENDERED
// value — a record id is chosen by the device that pushed the row and may run to
// 256 characters — so logging it raw would put client-chosen text in the journal
// even though the collaborator failed cleanly. sync_log_test.go drives all four
// arms for that reason.
func errLogSyncFailed(err error) error {
	return fmt.Errorf("web: sync failure (%T)", err)
}

// syncHandler answers GET /sync with the signed-in human's record metadata.
//
// The user id comes from HumanFrom, never from the request: the page is
// self-scoped by construction, the rule the devices page and the settings view
// follow. The nil-collaborator check is the FIRST statement, before anything is
// read, per the repo's 503 case.
//
// WHAT IS RENDERED IS A TABLE OF PLAINTEXT COLUMNS — record id, sealed size,
// version, last-synced time — and nothing a human typed. The sealed blobs are not
// on the page at all: static/sync.js fetches them from the export route when the
// human unlocks, so the browse response carries metadata and no ciphertext.
func syncHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before anything else: a deployment with no sync
		// collaborator must not spend a request's worth of work to answer 503.
		if cfg.Sync == nil {
			respondHTML(w, http.StatusServiceUnavailable, syncUnavailableMessage)
			return
		}

		// Defensive, mirroring devicesHandler's branch: the route sits behind
		// RequireHumanSession, but a zero Human would ask about the empty user id
		// and answer a question about a user that does not exist.
		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		manifest, err := cfg.Sync.SyncManifestFor(r.Context(), human.ID)
		if err != nil {
			// The class, not the text — see errLogSyncFailed.
			cfg.LoggerOr(defaultLogger).Error("web: read sync manifest failed",
				"error", errLogSyncFailed(err))
			respondHTML(w, http.StatusInternalServerError, syncInternalMessage)
			return
		}

		// The audit record in the settings reset's shape: fixed vocabulary, and
		// the human's id and the route — identity and shape, not content. A count
		// and a byte total are metadata about metadata, so the record can say what
		// the page showed without saying anything about it.
		cfg.LoggerOr(defaultLogger).Info("sync manifest rendered",
			"user_id", human.ID,
			"route", syncPath,
			"records", len(manifest.Records),
			"sealed_bytes", manifest.TotalSize,
			"remote", r.RemoteAddr,
		)

		data := pageData{
			Human:   human,
			Sync:    &manifest,
			BaseURL: baseURLOf(r, cfg.BaseURL),
		}
		if err := renderPageResponse(w, "sync.html", data); err != nil {
			// THE TYPE, LIKE THE THREE ARMS BESIDE IT, AND THE RENDER ARM IS THE
			// SHARPEST OF THE FOUR: renderPage wraps a template's error text, and
			// that text can quote a rendered value — a record id is chosen by the
			// device that pushed the row and is up to 256 characters — so logging
			// `err` raw puts client-chosen text in the journal. errLogSyncFailed is
			// the file's own rule and this line was the exception to it.
			cfg.LoggerOr(defaultLogger).Error("web: render sync page",
				"error", errLogSyncFailed(err))
			respondHTML(w, http.StatusInternalServerError, syncInternalMessage)
		}
	}
}

// exportLine is one JSON Lines record of the export: a record's identity and its
// ciphertext, and nothing else.
//
// THE FIELD NAMES ARE SNAKE_CASE because they are a FILE FORMAT and not an HTML
// template's variable names. A device or a script reading the snapshot reads the
// same three keys the /v1 sync wire uses for the same three facts, and that parity
// is the reason the names are not Go's — record_id rather than RecordID is what
// makes the file readable by the client that already reads the API rather than by
// something new written for it.
//
// There is no plaintext field and there will not be one: see the file header for
// why an export that decrypted would be a different and worse thing.
//
// THIS TYPE'S FIELDS ARE IDENTICAL TO SealedRecord's — same three names, same
// order, same types — because marshalExport CONVERTS one into the other rather
// than copying fields across. The conversion is what makes the two drift
// impossible to miss: add a field to SealedRecord and this type stops compiling
// until the export's shape is decided on purpose. The tags are NOT shared (Go
// conversions ignore them, and SealedRecord carries none), so the snake_case names
// below are the whole of the wire format and stay pinned by the export test.
type exportLine struct {
	// RecordID is the record's natural key.
	RecordID string `json:"record_id"`
	// Nonce is base64 of the blob's first 12 bytes, the AES-GCM IV.
	Nonce string `json:"nonce"`
	// Payload is base64 of the WHOLE stored blob, nonce included.
	Payload string `json:"payload"`
}

// syncExportHandler answers GET /sync/export?records=<id>&records=<id> with a
// JSON Lines download of the named records' CIPHERTEXT.
//
// THE ORDER IS handlers_mint.go's: the nil-collaborator 503 FIRST, before any
// parameter is read, then HumanFrom, then validation, then the seam, then the
// audit, then the write. The body is built COMPLETELY before any header is set —
// renderPageResponse's marshal-first rule — because this is the first w.Write in
// the package of a user-derived byte sequence that is not a rendered template, and
// a failure half-way through a download leaves a file on the user's disk that
// looks like a snapshot.
//
// IT IS NOT CSRF-PROTECTED, AND THAT IS CORRECT FOR A GET: the route changes
// nothing server-side, so there is no state to forge a request against.
func syncExportHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before the query string is read: the collaborator
		// check is the taxonomy's 503 case and runs before any parsing.
		if cfg.Sync == nil {
			respondHTML(w, http.StatusServiceUnavailable, syncUnavailableMessage)
			return
		}

		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		recordIDs := r.URL.Query()["records"]
		// THE CAP IS CHECKED BEFORE THE SEAM IS CALLED, so an oversized request
		// costs one slice length and no query. It is a URL guard, not a policy —
		// see maxExportRecords.
		if len(recordIDs) == 0 || len(recordIDs) > maxExportRecords {
			cfg.LoggerOr(defaultLogger).Warn("web: rejected sync export request",
				"records", len(recordIDs),
				"remote", r.RemoteAddr,
			)
			respondHTML(w, http.StatusBadRequest, syncExportBadRequestMessage)
			return
		}

		sealed, err := cfg.Sync.SealedRecords(r.Context(), human.ID, recordIDs)
		if err != nil {
			// The class, not the text: the error can wrap a driver error over a
			// table whose payload column is somebody's ciphertext.
			cfg.LoggerOr(defaultLogger).Error("web: read sealed records failed",
				"error", errLogSyncFailed(err))
			respondHTML(w, http.StatusInternalServerError, syncExportInternalMessage)
			return
		}

		// THE BODY IS BUILT HERE, IN FULL, BEFORE A SINGLE HEADER IS SET.
		body, err := marshalExport(sealed)
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: build sync export failed",
				"error", errLogSyncFailed(err))
			respondHTML(w, http.StatusInternalServerError, syncExportInternalMessage)
			return
		}

		// The audit record BEFORE the response, in the revoke's shape: fixed
		// vocabulary, and the COUNTS rather than the ids. A record id is identity
		// and would be defensible here, but the route's subject is a snapshot of
		// somebody's corpus and a log line does not need to know which parts.
		cfg.LoggerOr(defaultLogger).Warn("sync snapshot exported",
			"user_id", human.ID,
			"route", syncExportPath,
			"records", len(sealed),
			"remote", r.RemoteAddr,
		)

		writeExport(w, body)
	}
}

// marshalExport renders the sealed records as JSON Lines: one record per line,
// each a compact object, and the whole body before any header is written.
//
// JSON Lines rather than a JSON array because the file is meant to be STREAMED and
// APPENDED to — a snapshot of 500 records is one line per record, so a reader can
// take what it needs without holding the whole corpus in memory — and because a
// truncated file still parses line by line rather than failing as a whole.
//
// json.Encoder is used deliberately over json.Marshal of a slice: it escapes the
// HTML-significant characters itself, so a record id containing "<" cannot close a
// tag in whatever tool later renders the file, and it appends the newline that
// terminates each line.
//
// THE LINE IS `exportLine(record)`, a conversion, AND NOT A FIELD-BY-FIELD LITERAL.
// staticcheck's S1016 asks for the conversion, and it is the same program only
// because the two structs are field-identical: the same three names, in the same
// order, all strings. Go's struct conversion ignores tags, so exportLine's json
// tags — record_id, nonce, payload, the file format TestExportIsJSONLinesOfCiphertext
// pins — are what encode, and SealedRecord carries none; the emitted bytes are
// therefore exactly what the literal emitted.
//
// The conversion is the SAFER of the two spellings here. A literal copies what it
// names, so a field SealedRecord grows later is silently missing from the download;
// a conversion is a COMPILE ERROR the moment the two structs drift, because Go
// requires identical field sets. The drift is then a decision made at the compiler
// rather than a wrong file on a user's disk.
func marshalExport(sealed []SealedRecord) ([]byte, error) {
	var out strings.Builder
	out.Grow(len(sealed) * 160)
	encoder := json.NewEncoder(&out)
	for _, record := range sealed {
		if err := encoder.Encode(exportLine(record)); err != nil {
			// Unreachable for these three string fields: json.Encoder fails on
			// values it cannot represent, and a string is always representable.
			// It is handled rather than ignored because a partial body written to
			// a download would be a snapshot that looks complete.
			return nil, fmt.Errorf("web: encode export line: %w", err)
		}
	}
	return []byte(out.String()), nil
}

// writeExport writes a built body as a download. Every header is set here and
// nowhere else, and the body arrives whole.
//
// THE FILENAME IS FIXED AND CONTAINS NO USER-SUPPLIED STRING. It is a date, in a
// quoted filename parameter, so no record id can inject a header value or steer
// the saved name — TestExportFilenamesAreNotUserSupplied pins that with an id
// carrying a quote and a newline. The date is the one variable part and it comes
// from the server's clock, formatted by a layout that cannot produce a quote, a
// backslash or a control character.
//
// The content type is set BEFORE the first write for the reason jsonlContentType
// gives: nosniff is on every response, so an untyped download is sniff-blocked.
func writeExport(w http.ResponseWriter, body []byte) {
	stamp := time.Now().UTC().Format("2006-01-02")
	w.Header().Set("Content-Type", jsonlContentType)
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=\"lever-sync-%s.jsonl\"", stamp))
	w.WriteHeader(http.StatusOK)
	// The status line is already sent, so a failed write has no useful response
	// left to make; respondHTML says the same of its own body and the reasoning is
	// identical. The client sees a short file and retries.
	_, _ = w.Write(body)
}

// syncStaticHandler answers requests for the package's allowlisted static assets.
// It is registered in routes.go and the writing half lives in render.go, beside
// the embed it reads from.
//
// IT IS A HANDLER RATHER THAN A PATH PARAMETER ON A PAGE ROUTE so that the asset's
// path is a CONSTANT matched exactly. There is no wildcard and no parameter, so
// there is no traversal surface at all: a request for anything that is not the one
// asset answers 404 rather than being resolved against a directory.
func syncStaticHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The asset is embedded in the binary and needs no collaborator, so there
		// is no 503 case here. The JavaScript routes additionally sit behind the
		// session middleware; the stylesheet is public because the login page loads
		// it before a session exists. No asset contains a credential.
		writeStaticAsset(w, r)
	}
}
