// The export/download half of the total-sync browser surface: the response headers, the
// JSON-lines ciphertext body, hostile record ids, and the request-size cap.
//
// This is a pure subject-based split from handlers_sync_test.go. The fake, router and browse
// tests stay in that file; the shared harness is not duplicated. exportURL moves here with the
// export tests because it builds the export request, and remains package-visible to the
// unauthenticated, nil-reader and log-hygiene tests that also exercise this route.
package web

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// dispositionPattern is the export's Content-Disposition, anchored at both ends: the exact header
// writeExport sets, so a filename built from a record id fails it.
var dispositionPattern = regexp.MustCompile(`^attachment; filename="lever-sync-\d{4}-\d{2}-\d{2}\.jsonl"$`)

// exportURL builds an export request for the given record ids, one `records=` parameter each —
// the shape sync.html's form and static/sync.js both build — every id percent-encoded, as a
// browser does it too.
//
// THE ENCODING IS NOT OPTIONAL. httptest.NewRequest parses its target as a real HTTP request
// line, so a raw `"` (or CR, LF or space) inside a query value ends the request line and the
// tail lands in the HTTP-version field, where NewRequestWithContext panics `malformed HTTP
// version`. A record id is user-supplied, so a hostile one is the input worth sending —
// encoded; r.URL.Query() decodes it back to the raw bytes, which
// TestExportFilenamesAreNotUserSupplied asserts on the ids the fake recorded.
func exportURL(recordIDs ...string) string {
	if len(recordIDs) == 0 {
		return syncExportPath
	}
	values := url.Values{}
	for _, id := range recordIDs {
		values.Add("records", id)
	}
	return syncExportPath + "?" + values.Encode()
}

// TestExportSetsContentDispositionAndJSONLinesContentType pins the two headers that make a
// download openable. The content type is set EXPLICITLY because securityHeaders puts
// `X-Content-Type-Options: nosniff` on every response, so an untyped download is sniff-blocked
// rather than offered.
func TestExportSetsContentDispositionAndJSONLinesContentType(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setBlobs("user-1", SealedRecord{
		RecordID: "rec-1",
		Nonce:    base64.StdEncoding.EncodeToString([]byte("0123456789AB")),
		Payload:  base64.StdEncoding.EncodeToString([]byte("blob-bytes")),
	})
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, exportURL("rec-1"), nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", exportURL("rec-1"), rec.Code, rec.Body.String())
	}
	// The percent-encoded id decoded back: exportURL's encoding is a round trip, not a
	// mutation of what the handler reads.
	if got := reader.sealReads; len(got) != 1 || len(got[0].recordIDs) != 1 || got[0].recordIDs[0] != "rec-1" {
		t.Errorf("SealedRecords was asked for %v, want exactly [[rec-1]]", got)
	}
	if got := rec.Header().Get("Content-Type"); got != jsonlContentType {
		t.Errorf("Content-Type = %q, want %q", got, jsonlContentType)
	}
	disposition := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(disposition, "attachment;") {
		t.Errorf("Content-Disposition = %q, want an attachment", disposition)
	}
	// THE FILENAME IS QUOTED and carries no user-supplied string: it is lever-sync-<date>.jsonl,
	// and the date is the server's clock.
	if !strings.Contains(disposition, `filename="lever-sync-`) || !strings.HasSuffix(disposition, `.jsonl"`) {
		t.Errorf("Content-Disposition = %q, want a quoted lever-sync-<date>.jsonl filename", disposition)
	}
	// nosniff is on every response, and the explicit content type is what makes the file
	// openable rather than refused; asserted here so the two facts stay together.
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

// TestExportIsJSONLinesOfCiphertext: one line per record, three keys per line, and the values
// are the SEALED bytes rather than anything a reader could read.
func TestExportIsJSONLinesOfCiphertext(t *testing.T) {
	nonce := []byte("0123456789AB")
	blob := append(append([]byte{}, nonce...), []byte("ciphertext-and-tag")...)
	reader := newFakeSyncReader()
	reader.setBlobs("user-1",
		SealedRecord{
			RecordID: "rec-1",
			Nonce:    base64.StdEncoding.EncodeToString(nonce),
			Payload:  base64.StdEncoding.EncodeToString(blob),
		},
		SealedRecord{
			RecordID: "rec-2",
			Nonce:    base64.StdEncoding.EncodeToString(nonce),
			Payload:  base64.StdEncoding.EncodeToString(blob),
		},
	)
	router, cookie, logBuf := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, exportURL("rec-1", "rec-2"), nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("export body is %d lines, want one per record:\n%q", len(lines), body)
	}
	for _, line := range lines {
		var decoded map[string]string
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("export line is not JSON (%v):\n%q", err, line)
		}
		for _, key := range []string{"record_id", "nonce", "payload"} {
			if _, ok := decoded[key]; !ok {
				t.Errorf("export line has no %s: %q", key, line)
			}
		}
		// The payload is base64 of the WHOLE blob, nonce included, so decoding it must
		// give back the nonce at the front; a payload of plaintext would fail this.
		raw, err := base64.StdEncoding.DecodeString(decoded["payload"])
		if err != nil {
			t.Fatalf("payload is not base64 (%v): %q", err, decoded["payload"])
		}
		if !strings.HasPrefix(string(raw), string(nonce)) {
			t.Errorf("payload does not start with the blob's nonce: %q", decoded["payload"])
		}
		if string(raw) != string(blob) {
			t.Errorf("payload is not the whole blob: got %d bytes, want %d", len(raw), len(blob))
		}
	}
	// The audit record carries the count and the route, and no id and no bytes.
	out := logBuf.String()
	if !strings.Contains(out, "sync snapshot exported") {
		t.Errorf("the export wrote no audit record:\n%s", out)
	}
	if strings.Contains(out, "rec-1") || strings.Contains(out, decodedPayloadOf(t, blob)) {
		t.Errorf("the export's audit record carried an id or bytes:\n%s", out)
	}
}

// decodedPayloadOf renders a blob's base64 for the leak assertion above, so that assertion reads
// as "no blob bytes in the log" rather than as a second encoding.
func decodedPayloadOf(_ *testing.T, blob []byte) string {
	return base64.StdEncoding.EncodeToString(blob)
}

// TestExportFilenamesAreNotUserSupplied: a record id carrying a quote, a newline or a backslash
// cannot break the Content-Disposition header or steer the saved filename. The ids reach the BODY
// (as record_id) and the header, and the header is built from the server's clock alone.
func TestExportFilenamesAreNotUserSupplied(t *testing.T) {
	// Three hostile ids, each carrying a byte that has no place in a header value; were the
	// filename built from one, the response would carry a broken header or the recorder would
	// have refused it. A RAW newline is not among them and cannot be, because a request line is
	// terminated BY a CRLF, so no client can put one in a query parameter; `exportURL`'s
	// encoding is how the newline half still arrives — as %0A, decoded to the raw byte the
	// handler must keep out of the header.
	hostile := []string{
		`rec"; filename="evil.jsonl`,
		"rec\nX-Injected: yes",
		`rec\..\windows\system32`,
	}
	reader := newFakeSyncReader()
	rows := make([]SealedRecord, 0, len(hostile))
	for _, id := range hostile {
		rows = append(rows, SealedRecord{
			RecordID: id,
			Nonce:    base64.StdEncoding.EncodeToString([]byte("0123456789AB")),
			Payload:  base64.StdEncoding.EncodeToString([]byte("blob")),
		})
	}
	reader.setBlobs("user-1", rows...)
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, exportURL(hostile...), nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET export with hostile ids = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	// FIRST THE ROUND TRIP, before anything about the response: the ids arrived
	// percent-encoded, so the handler must have decoded them back to the RAW hostile bytes.
	// Without it the header assertions could pass because the ids never reached the handler,
	// which is the weakening the encoding must not become.
	if len(reader.sealReads) != 1 {
		t.Fatalf("SealedRecords was called %d times, want once", len(reader.sealReads))
	}
	asked := reader.sealReads[0].recordIDs
	if len(asked) != len(hostile) {
		t.Fatalf("the handler asked for %d ids, want %d: %q", len(asked), len(hostile), asked)
	}
	for i, id := range hostile {
		if asked[i] != id || !strings.ContainsAny(asked[i], "\"\n\\") {
			t.Errorf("decoded record id %d = %q, want %q with its hostile byte intact", i, asked[i], id)
		}
	}
	if !strings.Contains(asked[0], `"`) || !strings.Contains(asked[1], "\n") {
		t.Errorf("the hostile bytes did not survive the round trip: %q, %q", asked[0], asked[1])
	}
	// And they reach the file too, as the record_id of the line they belong to.
	lines := strings.Split(strings.TrimRight(rec.Body.String(), "\n"), "\n")
	if len(lines) != len(hostile) {
		t.Fatalf("export wrote %d lines, want one per hostile id:\n%q", len(lines), rec.Body.String())
	}
	for i, line := range lines {
		var row map[string]string
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("export line is not JSON (%v): %q", err, line)
		}
		if row["record_id"] != hostile[i] {
			t.Errorf("export line %d's record_id = %q, want %q", i, row["record_id"], hostile[i])
		}
	}
	// NOW THE HEADER, which must be exactly attachment plus one quoted filename built from the
	// server's date, carrying no user-supplied byte.
	disposition := rec.Header().Get("Content-Disposition")
	if strings.Contains(disposition, "evil.jsonl") {
		t.Errorf("a record id steered the saved filename: %q", disposition)
	}
	if strings.Contains(disposition, "\n") || strings.Contains(disposition, "\r") {
		t.Errorf("Content-Disposition carries a newline, so a record id injected a header: %q", disposition)
	}
	// THE EXACT VALUE, NOT A SHAPE: anchored at both ends, so exactly two quotes, nothing
	// appended and no backslash survives — a filename built from a record id would fail at
	// least one of these.
	if !dispositionPattern.MatchString(disposition) {
		t.Errorf("Content-Disposition = %q, want attachment plus exactly one quoted lever-sync-<yyyy-mm-dd>.jsonl filename", disposition)
	}
	if strings.Count(disposition, `"`) != 2 {
		t.Errorf("Content-Disposition = %q, want exactly two quote characters", disposition)
	}
	for _, byte := range []string{"\\", `filename="evil`, "X-Injected"} {
		if strings.Contains(disposition, byte) {
			t.Errorf("Content-Disposition carries the user-supplied %q: %q", byte, disposition)
		}
	}
}

// TestExportIsCappedAtMaxExportRecords: the cap is a guard against a URL with thousands of
// ids rather than a policy, and above it the request is a 400 answered BEFORE the seam.
func TestExportIsCappedAtMaxExportRecords(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1")
	router, cookie, _ := syncRouter(t, reader, "user-1")
	// One id BELOW the cap succeeds, which is what makes the 400 above it a boundary rather
	// than a constant refusal.
	atCap := make([]string, 0, maxExportRecords)
	for i := range maxExportRecords {
		atCap = append(atCap, fmt.Sprintf("rec-%04d", i))
	}
	req := httptest.NewRequest(http.MethodGet, exportURL(atCap...), nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET export with %d ids = %d, want 200 (body %q)", maxExportRecords, rec.Code, rec.Body.String())
	}
	// One ABOVE the cap is refused, and the refusal happens before the read.
	overCap := append(append([]string{}, atCap...), "rec-one-too-many")
	req2 := httptest.NewRequest(http.MethodGet, exportURL(overCap...), nil)
	req2.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("GET export with %d ids = %d, want 400", maxExportRecords+1, rec2.Code)
	}
	if len(reader.sealReads) != 1 {
		t.Errorf("seal reads = %d, want 1: the oversized request must not reach the seam", len(reader.sealReads))
	}
	// No ids at all is the same 400, for the same reason.
	req3 := httptest.NewRequest(http.MethodGet, syncExportPath, nil)
	req3.AddCookie(cookie)
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("GET %s with no record ids = %d, want 400", syncExportPath, rec3.Code)
	}
}
