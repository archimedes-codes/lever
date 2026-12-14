// The browser surface's two RENDERED artifacts: the page's unlock control and the
// KDF inputs it renders for static/sync.js, and the asset itself.
//
// ITS TWIN IS handlers_sync_test.go, which covers the browse table and the export
// download. The split is the one this file's own subject forced: "what the page
// renders about the VAULT KEY" and "what the page and the download render about
// RECORDS" are two subjects, and the vault half crossed AGENTS.md's 600-line
// breakpoint when the derivation inputs landed — so the asset-and-KDF tests came out
// with the template and the JS they pin, rather than growing this file past that
// breakpoint while it held three subjects. The count is NOT quoted here any more:
// a line count in a header is stale the first time the file is edited, and "the rule
// this file crossed" is the part that stays true.
//
// WHAT IS UNDER TEST HERE, and the first three are assertions about a DEFECT THAT
// SHIPPED rather than about a hypothetical:
//
//   - TestTheStaticAssetIsServedAndNothingElseIs — /static/sync.js answers with the
//     JS content type and everything else under /static/ is a 404, an encoded
//     traversal included;
//   - TestSyncPageCarriesNoInlineScript — the page loads the asset from a fixed
//     same-origin path and carries no inline script or handler, both of which
//     `script-src 'self'` forbids;
//   - TestThePageCarriesTheKDFInputsAndTheUnlockControlWhenAKeyExists — the
//     template already named `sync-kdf-params` and `sync-kdf-salt` and so did
//     sync.js, but nothing pinned that a SyncManifest's values SURVIVE the render
//     into those two nodes. A template that renamed one would leave the JS reading
//     an empty node and reporting "This row carries no PBKDF2 iteration count" —
//     an inert browser surface, which is exactly the defect this card closed;
//   - TestThePageHidesTheUnlockControlWithoutAVaultKey — the other half: no
//     password field for a human who never enrolled, rather than one that cannot
//     derive anything;
//   - TestSyncJSNeverHardcodesTheIterationCount — the JS carries no round count as
//     a literal, in any spelling, because a copy here drifts the day the server's
//     count is re-measured and a drift is indistinguishable from a wrong password.
//
// The fake and the harness (fakeSyncReader, syncRouter, syncTime, staticPath,
// syncPath) stay in the twin: they are the injection surface both files drive
// through, and duplicating them would be two authorities over one fixture.
package web

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestTheStaticAssetIsServedAndNothingElseIs: /static/sync.js answers with the JS content type
// and a short cache lifetime, and everything else under /static/ is a 404 — including an encoded
// traversal, which never becomes a path to resolve because the route matches the constant
// exactly.
//
// THE ROUTE SITS BEHIND THE SESSION MIDDLEWARE, like the two routes beside it, so the traversal
// cases present a cookie: the 404 is writeStaticJS's comparison failing, not the middleware's
// redirect, which is the thing under test.
func TestTheStaticAssetIsServedAndNothingElseIs(t *testing.T) {
	reader := newFakeSyncReader()
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, staticPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", staticPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != javascriptContentType {
		t.Errorf("Content-Type = %q, want %q", got, javascriptContentType)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("Cache-Control = %q, want public, max-age=300", got)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "crypto.subtle") {
		t.Errorf("the asset does not look like the browser's decrypt half:\n%.200s", body)
	}

	for _, path := range []string{
		"/static/..%2frender.go",
		"/static/../render.go",
		"/static/nope.js",
		"/static/",
		"/static/sync.js/../../render.go",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "package web") {
			t.Errorf("GET %s served Go source: %s", path, rec.Body.String())
		}
	}
}

// TestSyncPageCarriesNoInlineScript: the page loads the asset from a fixed same-origin path and
// carries no inline script and no inline event handler, both of which `script-src 'self'`
// forbids. The exact CSP string is also pinned in render_test.go's
// TestSecurityHeadersArePresentAndXSSProtectionIsAbsent.
func TestSyncPageCarriesNoInlineScript(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, syncPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	// `script-src 'self'` ALLOWS an external same-origin file and forbids an inline one, so the
	// policy already covered this page: adding a hash, a nonce or a second origin would be a
	// regression dressed as a fix.
	const wantCSP = "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	if got := rec.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("Content-Security-Policy = %q\nwant %q: the policy did not change when the "+
			"asset landed, because 'self' already allows an external script", got, wantCSP)
	}
	for _, tag := range strings.Split(body, "<script")[1:] {
		if end := strings.Index(tag, ">"); end >= 0 {
			tag = tag[:end+1]
		}
		// Every <script> carries a src; an inline one is what `script-src 'self'` forbids.
		if !strings.Contains(tag, "src=") {
			t.Errorf("the page carries an inline <script>; `script-src 'self'` forbids it: %q", tag)
		}
	}
	for _, handler := range []string{"onclick=", "onerror=", "onload=", "onchange=", "onsubmit="} {
		if strings.Contains(body, handler) {
			t.Errorf("the page carries an inline event handler (%q), which `script-src 'self'` forbids", handler)
		}
	}
	// The one script tag is the external asset, at the fixed path.
	if !strings.Contains(body, `<script src="`+staticPath+`"`) && !strings.Contains(body, `/static/sync.js"`) {
		t.Errorf("the page does not load the asset from %s:\n%s", staticPath, body)
	}
}

// TestThePageCarriesTheKDFInputsAndTheUnlockControlWhenAKeyExists is the seam's
// behavioural half: the derivation inputs the browser needs REACH THE PAGE, in the
// two nodes static/sync.js reads, and the unlock control appears with them.
//
// WHY THIS IS A TEST AND NOT A LOOK AT THE TEMPLATE. The template already named
// `sync-kdf-params` and `sync-kdf-salt`, and so did sync.js — but nothing pinned
// that a SyncManifest's KDFParams and KDFSalt survive the render into those two
// nodes, and a template that renamed one of them would leave the JS reading an
// empty node and reporting "This row carries no PBKDF2 iteration count". That is
// an inert browser surface, which is the exact defect this card closed, so the
// two halves are pinned together here rather than in two files that can drift.
//
// The salt assertion is on base64 TEXT rather than on the raw bytes because
// web.SyncManifest.KDFSalt is a string by design (cmd/lever/sync.go base64's it):
// the node has to carry what `atob` will be handed.
func TestThePageCarriesTheKDFInputsAndTheUnlockControlWhenAKeyExists(t *testing.T) {
	salt := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	reader.setVaultKey(SyncManifest{
		HasVaultKey: true,
		KDFParams:   `{"iterations":600000}`,
		KDFVersion:  1,
		KDFSalt:     base64.StdEncoding.EncodeToString(salt),
	})
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, syncPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()

	for _, want := range []struct{ what, needle string }{
		{"the params node sync.js reads", `id="sync-kdf-params" hidden>`},
		// The params are HTML-ESCAPED BY THE TEMPLATE, and the escaping is the
		// reason this needle is not the raw JSON: text/template's htmlEscaper turns
		// `"` into `&#34;`, which the browser decodes back before the JSON parser
		// sees it. A needle written as `{"iterations":600000}` would therefore fail
		// on a CORRECT page, and rewriting it to match whatever comes out is the
		// weakening this test exists to prevent — so the escaped form is asserted
		// and the decoded form is asserted separately, below.
		{"the escaped iteration count inside it", `>{&#34;iterations&#34;:600000}<`},
		// THE VERSION NODE, AND IT IS THE THIRD DERIVATION INPUT RATHER THAN A
		// DECORATION: sync.js reads it before it decodes anything else, because
		// docs/api-v1.md section 9 has a client read `kdf_version` BEFORE
		// `kdf_params` to know whether it can derive from this row at all. A page
		// that stopped rendering it would leave the JS reading an empty node, which
		// Number() reads as 0 and the unlock path would refuse as a KDF version it
		// cannot derive from — an inert control with the true cause misreported.
		{"the version node sync.js reads first", `id="sync-kdf-version" hidden>1<`},
		{"the salt node sync.js reads", `id="sync-kdf-salt" hidden>` + base64.StdEncoding.EncodeToString(salt)},
		{"the unlock control", `id="sync-unlock"`},
		{"the lock control, hidden until a key exists", `id="sync-lock" hidden`},
		{"the password field, typed as a password", `type="password" id="sync-password"`},
	} {
		if !strings.Contains(body, want.needle) {
			t.Errorf("the page is missing %s (%q):\n%s", want.what, want.needle, body)
		}
	}
	// The password field must NOT be a text input: a password rendered in the
	// clear is a shoulder-surf and an autofill hazard, and the page already claims
	// the password is used only in this tab.
	if strings.Contains(body, `type="text" id="sync-password"`) {
		t.Errorf("the encryption password field is a text input:\n%s", body)
	}
}

// TestThePageHidesTheUnlockControlWithoutAVaultKey is the other half of the same
// seam: a human who never enrolled gets prose and NO password field, which is the
// behaviour web.SyncManifest's KDFParams doc promises ("the page's unlock control
// is hidden rather than broken for a human who never enrolled").
//
// The negative assertions matter as much as the positive one: an unlock control on
// a page with no derivation inputs would let a human type a password into a form
// that cannot derive anything, and the status line would say so only after they
// did.
func TestThePageHidesTheUnlockControlWithoutAVaultKey(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	// No setVaultKey: the fake answers "no wrapped key", which is what a
	// sync_vault_keys miss renders as.
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, syncPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with no vault key = %d, want 200 (body %q)", syncPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()

	if !strings.Contains(body, "You have not enrolled an encryption password on any device yet.") {
		t.Errorf("the no-vault-key prose is missing:\n%s", body)
	}
	for _, unwanted := range []string{
		`id="sync-unlock"`,
		`id="sync-password"`,
		`id="sync-kdf-params"`,
		`id="sync-kdf-version"`,
		`id="sync-kdf-salt"`,
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the page carries %s for a human with no wrapped key:\n%s", unwanted, body)
		}
	}
	// The export still works without a vault key: it writes ciphertext, and a
	// human who never enrolled can still get their file.
	if !strings.Contains(body, "Export a snapshot to a file") {
		t.Errorf("the export control disappeared with the unlock control:\n%s", body)
	}
}

// TestSyncJSNeverHardcodesTheIterationCount pins the file's own rule from the
// outside, because it is the one property of static/sync.js that a later edit could
// break silently and that no runtime check would catch: a round count written into
// the JS would keep the page working right up to the day the server's count moved,
// and then every unlock would fail as "wrong password".
//
// WHAT IS ASSERTED IS THE ABSENCE OF A ROUND-COUNT LITERAL and the presence of the
// read that replaces it. The assertion is deliberately about a NUMBER rather than
// about a variable name: a renamed constant is a refactor, a hardcoded 600000 is
// the defect.
func TestSyncJSNeverHardcodesTheIterationCount(t *testing.T) {
	reader := newFakeSyncReader()
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, staticPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", staticPath, rec.Code, rec.Body.String())
	}
	js := rec.Body.String()

	// No PBKDF2 round count anywhere in the file. 600000 is internal/sync's
	// PBKDF2Iterations today; 1000000 and 250000 are the other figures a
	// half-remembered recommendation would land on.
	for _, literal := range []string{"600000", "600_000", "1000000", "250000", "100000"} {
		if strings.Contains(js, literal) {
			t.Errorf("static/sync.js carries the round count %q as a literal: the count comes "+
				"from the server's kdf_params on every unlock, and a copy here drifts the day the "+
				"count is re-measured", literal)
		}
	}
	// And the read that replaces it: the count is taken out of the page's params
	// node, which is only meaningful if the page renders one.
	if !strings.Contains(js, "params.iterations") {
		t.Error("static/sync.js does not read the iteration count out of the rendered kdf_params")
	}
	if !strings.Contains(js, `el("sync-kdf-salt")`) {
		t.Error("static/sync.js does not read the salt out of the rendered page: PBKDF2 cannot " +
			"derive a vault key without the same salt the wrap used")
	}
	// The visible failure when WebCrypto is unavailable, which is what plaintext
	// HTTP looks like (ADR 0007 Decision 10). A silent no-op here would read as a
	// wrong password forever.
	if !strings.Contains(js, "crypto.subtle is unavailable") {
		t.Error("static/sync.js does not fail visibly when crypto.subtle is unavailable")
	}
	// The KDF GENERATION is checked in the same file, and the two literals above are
	// why the check is not a round count: this file refuses a generation it cannot
	// derive before it pays for a derivation, which is the only way a v2 row can be
	// reported as what it is rather than as a wrong password. The assertion is on the
	// node the refusal reads rather than on the sentence, because the node is the
	// seam: a template that stopped rendering it would turn every unlock into that
	// refusal, which no round count could explain.
	if !strings.Contains(js, `el("sync-kdf-version")`) {
		t.Error("static/sync.js does not read the KDF version out of the rendered page, so it " +
			"cannot tell a generation it cannot derive from a wrong password")
	}
}
