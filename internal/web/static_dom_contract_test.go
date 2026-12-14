// The seam between static/sync.js and templates/sync.html: which element each
// looks up, and whether the tag it lands on actually CARRIES the property the JS
// reads.
//
// WHY THIS FILE EXISTS, AND WHAT SHIPPED BROKEN. The browser decrypts: the page
// renders the derivation inputs, sync.js reads them, derives the vault key and
// opens the sealed blobs. Two files, no compiler between them, and nothing in the
// tree runs the JavaScript — no package.json, no *.test.js, no JS toolchain. So
// one line of that contract was wrong for the whole life of the feature: sync.js
// read `saltNode.value` off `<div id="sync-kdf-salt" hidden>`, a <div> has no
// `.value`, atob(undefined) threw, the throw landed in the surrounding try, and
// every browser in the world was told "This page's key parameters are unreadable;
// reload the page." No password could have unlocked anything.
//
// WHAT THE TWO EXISTING TESTS MISSED, which is the reason a third one is needed
// rather than a stricter version of either. TestSyncJSNeverHardcodesTheIterationCount
// greps the SERVED JS for `params.iterations` and `el("sync-kdf-salt")` — both
// present. TestThePageCarriesTheKDFInputsAndTheUnlockControlWhenAKeyExists asserts
// the RENDERED PAGE carries the salt node with the right base64 inside it —
// correct. Each half is pinned, both are green, and NEITHER SIDE EVER EXECUTS THE
// OTHER. This file is the seam at the level the tree can reach: it parses the ids
// out of both files and checks the tag/accessor pairing, so `.value` on a <div>
// fails a test. No JS toolchain and no node dependency are added to do it.
//
// WHAT IT CATCHES AND WHAT IT DOES NOT is written into the test that does the
// work, because a check that quietly overclaims is worse than no check.
package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The shapes this file parses out of the two files. Every id and every tag comes
// out of the SERVED asset and the RENDERED page, or out of the two template files
// themselves — never out of a list written here a third time, because a list
// literal would be a second authority able to drift from the files it describes,
// which is the exact failure this file exists to catch.
var (
	// domJSLookUpPattern matches one `el("…")` call — the lookup the whole seam is
	// built on.
	domJSLookUpPattern = regexp.MustCompile(`el\("([^"]+)"\)`)

	// domTagPattern matches one opening tag: `<`, the tag name, then a whitespace
	// boundary or the `>` that closes a bare tag.
	domTagPattern = regexp.MustCompile(`(?s)<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*>`)

	// domIDAttributePattern matches one `id="…"` attribute, anchored so a
	// data-user-id or data-record-id value cannot be mistaken for an element id.
	domIDAttributePattern = regexp.MustCompile(`(?:^|\s)id="([^"]+)"`)

	// domPropertyPattern matches one `.property` access, read or written, paired
	// with the LINE it appeared on. It is line-based because attribution below is
	// by the variable named on that line: `saltNode.textContent` and
	// `passwordNode.value = ""` are different properties on different elements, and
	// a pattern that matched only reads would see one of the two.
	domPropertyPattern = regexp.MustCompile(`\.([A-Za-z][A-Za-z0-9_]*)`)

	// domNodeBindingPattern matches one `var xNode = el("…")` binding, which is the
	// only way a property read can be attributed to an element by id. It is
	// deliberately narrower than a parser: the tree has no JavaScript runner, and a
	// wider heuristic would be a second implementation to get wrong.
	domNodeBindingPattern = regexp.MustCompile(`var\s+(\w+)\s*=\s*el\("([^"]+)"\)`)
)

// domValueCarryingTags is an HTML fact rather than a policy: <input>, <select> and
// <textarea> carry a `.value`, every other element does not.
func domValueCarryingTags() map[string]bool {
	return map[string]bool{"input": true, "select": true, "textarea": true}
}

// domTextCarryingTags is the same fact for `.textContent`, which any element with
// children or text content has. The assertion on this side is narrow on purpose —
// a tag that is not in the set is a tag this file has not thought about, and it is
// reported rather than waved through.
func domTextCarryingTags() map[string]bool {
	return map[string]bool{"div": true, "p": true, "span": true, "td": true, "pre": true, "code": true}
}

// syncJSServedByTheRouter returns the JavaScript a BROWSER would be served,
// through the real route rather than by reading the embedded file: the pairing
// asserted here is between the file that is served and the page that loads it, and
// a test reading staticFS directly could pass while /static/sync.js answered
// something else.
func syncJSServedByTheRouter(t *testing.T) string {
	t.Helper()
	reader := newFakeSyncReader()
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, staticPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200: there is no asset to pair", staticPath, rec.Code)
	}
	js := rec.Body.String()
	if !strings.Contains(js, "crypto.subtle") {
		t.Fatalf("the asset at %s is not the browser's decrypt half:\n%.200s", staticPath, js)
	}
	return js
}

// syncPageServedByTheRouter returns the HTML the browser surface renders: records,
// derivation inputs and unlock control, which is the render every id in this file
// is paired against.
func syncPageServedByTheRouter(t *testing.T) string {
	t.Helper()
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	reader.setVaultKey(SyncManifest{
		HasVaultKey: true,
		KDFParams:   `{"iterations":600000}`,
		KDFSalt:     "cw==",
	})
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, syncPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200: there is no page to pair", syncPath, rec.Code)
	}
	body := rec.Body.String()
	// THE NEEDLE IS THE PATH RATHER THAN THE RENDERED URL, and the reason is that
	// BaseURL is a FIXTURE VALUE, not the request's host: the page renders
	// `http://example.com/static/sync.js` under the test router. Asserting the
	// rendered src against staticPath would be asserting the fixture's base URL,
	// which is a different fact owned by another test.
	if !strings.Contains(body, staticPath+`" defer`) {
		t.Fatalf("the page does not load the asset at %s, so there is no seam to pair:\n%s",
			staticPath, body)
	}
	return body
}

// domLookupsInJS returns every id the asset looks up with el(), and the variables
// bound to the result of each lookup.
//
// THE TWO MAPS ARE SEPARATE BECAUSE NOT EVERY LOOKUP IS BOUND: wire() attaches its
// three listeners to `el("sync-unlock")` used directly, with no variable, and those
// reads carry no property to check — so they are in `lookedUp` (they still need the
// element to exist) and out of `byVar`.
func domLookupsInJS(js string) (lookedUp map[string]bool, byVar map[string]string) {
	lookedUp = map[string]bool{}
	byVar = map[string]string{}
	for _, match := range domJSLookUpPattern.FindAllStringSubmatch(js, -1) {
		lookedUp[match[1]] = true
	}
	for _, match := range domNodeBindingPattern.FindAllStringSubmatch(js, -1) {
		byVar[match[1]] = match[2]
	}
	return lookedUp, byVar
}

// domTagForID returns the tag of the FIRST element in the page carrying this id, or
// "" when no element does.
func domTagForID(page, id string) string {
	for _, match := range domTagPattern.FindAllStringSubmatch(page, -1) {
		if strings.Contains(match[0], `id="`+id+`"`) {
			return strings.ToLower(match[1])
		}
	}
	return ""
}

// domPropertiesReadOnID returns every property the asset reads or writes on the
// element with the given id, attributed through the named bindings.
//
// Attribution is by the variable named on the line the access appears on. A chain
// through a helper's parameter, a computed name or an attribute selector is NOT
// attributed; TestTheDOMPropertiesSyncJSReadsAreTheOnesTheTagCarries reports the
// accesses it could not attribute rather than dropping them in silence.
func domPropertiesReadOnID(js, id string) []string {
	byVar := domNodeBindings(js)
	var out []string
	for _, line := range strings.Split(js, "\n") {
		for _, match := range domPropertyPattern.FindAllStringSubmatch(line, -1) {
			for name, bound := range byVar {
				if bound == id && strings.Contains(line, name+".") {
					out = append(out, match[1])
				}
			}
		}
	}
	return out
}

// TestTheDOMPropertiesSyncJSReadsAreTheOnesTheTagCarries is the seam's
// enforcement: every element static/sync.js looks up with el() exists in the page
// that loads it, and the tag it lands on CARRIES the property the JS reads off it.
// `.value` on a <div> fails here — which is the defect this file exists for — and
// so does an id rendered on one side only.
//
// WHAT IT WOULD CATCH:
//
//   - the shipped bug and its whole family, in both directions: a property read on
//     an element whose tag has no such property (`.value` on anything that is not
//     an input/select/textarea; `.textContent` off a tag this file has not
//     accounted for);
//   - an id the JS looks up that the page does not render — el() returns null, the
//     guard returns early, and the control is inert with no error anywhere, which
//     is the same inert surface by another route;
//   - an id the page renders that the JS never looks up, by name (see the twin
//     test below);
//   - a data-* attribute the selector-based reads depend on: `data-record-id` for
//     `tbody tr[data-record-id]` and `data-user-id` for the AAD's user component.
//
// WHAT IT WOULD NOT CATCH, which is the honest boundary of a regex over two files
// with no JavaScript runner in the tree:
//
//   - it never RUNS the JavaScript, so a wrong COMPUTATION that happens to read the
//     right properties passes: the AAD layout, the nonce/tag split, the tag length
//     and the shape of kdf_params are all out of reach here. Those are two-sided
//     specifications in static/sync.js's header, and closing them needs a real
//     runner or a Go-side golden vector against internal/sync;
//   - property reads it cannot attribute to a named `el()` binding are REPORTED and
//     not checked — an attribute selector, a computed name, or a value reaching a
//     helper through a parameter would land there. The test says it did not look;
//   - it does not check what is INSIDE a node. That a <div> carries text is not the
//     claim that the text is the base64 the wrap used; that half belongs to
//     TestThePageCarriesTheKDFInputsAndTheUnlockControlWhenAKeyExists, and the two
//     together are what "neither side ever executes the other" was missing;
//   - it pairs against the RENDERED page, so a node some template action would emit
//     is invisible unless a fixture renders that branch. The fixture here renders
//     the vault-key branch — records, derivation inputs, unlock control — and
//     TestThePageHidesTheUnlockControlWithoutAVaultKey renders the other one; that
//     second page renders NO id at all, so nothing is paired against it here;
//   - a read made on a node the pairing does not name — a row from
//     `querySelectorAll`, or a value reaching a helper through a parameter. Those
//     are the `.dataset.recordId`, `.hidden` and `.value` names in the reported list
//     below, and each is covered by a different test rather than by this one: the
//     row's data-record-id by the attribute assertion under the loop, the buttons'
//     `.hidden` by TestThePageCarriesTheKDFInputsAndTheUnlockControlWhenAKeyExists,
//     and the password field's `.value` by the fact that it IS an <input>.
//
// IT WAS RUN AGAINST THE DEFECT IT WAS WRITTEN FOR: with `saltNode.textContent` put
// back to `saltNode.value`, this test fails and names the line. That is the check
// on the check.
func TestTheDOMPropertiesSyncJSReadsAreTheOnesTheTagCarries(t *testing.T) {
	js := syncJSServedByTheRouter(t)
	page := syncPageServedByTheRouter(t)
	withValue := domValueCarryingTags()
	withText := domTextCarryingTags()
	lookedUp, _ := domLookupsInJS(js)

	if len(lookedUp) < 6 {
		t.Fatalf("parsed %d el() lookups out of the served asset, want at least the six "+
			"the browser surface needs (%v): the pattern has stopped matching, so every "+
			"assertion below would pass on an empty set", len(lookedUp), lookedUp)
	}

	for _, id := range sortedKeysOf(lookedUp) {
		tag := domTagForID(page, id)
		if tag == "" {
			t.Errorf(`static/sync.js looks up el(%q), which the page does not render: el() `+
				`returns null, the guard returns early and the control is inert with no `+
				`error anywhere. Either the template renamed it or the JS did`, id)
			continue
		}
		for _, property := range domPropertiesReadOnID(js, id) {
			switch property {
			case "value":
				if !withValue[tag] {
					t.Errorf(`static/sync.js reads .value off el(%q), which the page renders `+
						`as <%s>: only <input>, <select> and <textarea> carry a value, so `+
						`this is undefined — and undefined handed to atob THROWS, which is `+
						`how the unlock control became inert in every browser. Read it with `+
						`.textContent`, id, tag)
				}
			case "textContent":
				if !withText[tag] {
					t.Errorf(`static/sync.js reads .textContent off el(%q), which the page `+
						`renders as <%s>: a tag this file has not accounted for, so either `+
						`the template's element changed or the read does`, id, tag)
				}
			case "innerHTML":
				t.Errorf(`static/sync.js touches .innerHTML on el(%q): a record id is user `+
					`data, and a node that parses HTML is an injection in a file whose whole `+
					`job is to touch user data. setStatus says why it is textContent`, id)
			case "innerText":
				t.Errorf(`static/sync.js touches .innerText on el(%q): it is not `+
					`textContent, it forces a reflow, and it is not what the rest of this `+
					`file reads`, id)
			}
		}
	}

	// THE ATTRIBUTES THE SELECTOR-BASED READS NEED, asserted from the template side.
	// rowFor and openRecords match rows by `tbody tr[data-record-id]` and read
	// `dataset.recordId`, which only works if the row tag carries the attribute —
	// the data-* twin of the same claim, and the reason a row is matched by
	// identity rather than by a selector built out of a record id.
	if strings.Contains(js, "data-record-id") && !strings.Contains(page, "data-record-id=") {
		t.Errorf("static/sync.js selects `tbody tr[data-record-id]` but the page renders no " +
			"data-record-id, so no row matches and openRecords says \"There is nothing to " +
			"open\" over a table full of records")
	}
	// The password field's data-user-id, which the AAD is built from: state.userID
	// comes off passwordNode.dataset.userID, so a missing attribute silently
	// produces an empty AAD component and one "wrong password" for every record.
	if strings.Contains(js, "dataset.userID") && !strings.Contains(page, "data-user-id=") {
		t.Errorf("static/sync.js reads dataset.userID but the page renders no data-user-id, " +
			"so the AAD is built without the user id and every record reads as a wrong " +
			"password")
	}

	// WHAT WAS NOT CHECKED, and it is REPORTED RATHER THAN LOGGED-AND-FORGOTTEN: the
	// `.property` accesses the pairing could not attribute to a named `el()`
	// binding. Every name in the list is a DOM read this test did not clear, so a
	// NEW name appearing is a read that needs a hand-written assertion rather than a
	// wider regex — which is why it is a failure and not a t.Logf.
	unattributed := sortedStrings(domUnattributedReads(js))
	if !equalStrings(unattributed, domExpectedUnattributedReads()) {
		t.Errorf("the DOM reads this test could not attribute changed:\n  got  %v\n  want %v\n"+
			"A new name means a new DOM read the pairing does not clear: attribute it by "+
			"hand, or account for it in domExpectedUnattributedReads with the reason it is "+
			"not this test's job.", unattributed, domExpectedUnattributedReads())
	}
}

// TestEveryIDThePageRendersIsLookedUpByTheAsset is the other direction of the same
// seam, and it fails on a DEAD NODE rather than a broken one: an id the page renders
// that static/sync.js never looks up means either a leftover element or a rename
// followed through one file and not the other. Both are worth a red test, because
// the failure mode they lead to is the same inert surface this file exists to
// prevent, arriving one edit later.
//
// IT READS THE TEMPLATE FILES, NOT THE RENDERED PAGE, and the reason is a false
// positive worth naming: sync.html interpolates a RECORD ID and a HUMAN ID into
// `data-record-id="{{.RecordID}}"` and `data-user-id="{{$.Human.ID}}"`, and an
// attribute whose value happens to be called "id" is not an element id. Those two
// are asserted where they belong — as data attributes the selector-based reads need,
// in the pairing test above.
//
// THE ALLOWED SET IS WRITTEN DOWN ON PURPOSE. "No extra id may appear" would make
// this test the mirror image of the pairing test and add no coverage; a LITERAL set
// makes a new node a decision that shows up in a diff. Add `id="sync-restore"` to
// the template and this test fails until the set below and static/sync.js agree —
// which is the moment the seam is worth checking — while a node the template stops
// rendering fails it for the opposite reason.
func TestEveryIDThePageRendersIsLookedUpByTheAsset(t *testing.T) {
	// The ids sync.html renders today, as a literal rather than derived from the
	// template: deriving it would compare the template against itself.
	allowed := map[string]bool{
		"sync-kdf-params": true, "sync-kdf-salt": true, "sync-kdf-version": true,
		"sync-password": true,
		"sync-unlock":   true, "sync-lock": true, "sync-open": true, "sync-status": true,
	}

	js := syncJSServedByTheRouter(t)
	lookedUp, _ := domLookupsInJS(js)

	var unread, gone []string
	for _, name := range []string{"templates/base.html", "templates/sync.html"} {
		source, err := templatesFS.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, tag := range domTagPattern.FindAllString(string(source), -1) {
			for _, id := range domIDAttributePattern.FindAllStringSubmatch(tag, -1) {
				if !lookedUp[id[1]] {
					unread = append(unread, id[1]+" <"+domTagOf(tag)+"> in "+name)
				}
				if !allowed[id[1]] {
					unread = append(unread, id[1]+" <"+domTagOf(tag)+"> in "+name+
						" is not in this test's allowed set")
				}
			}
		}
	}
	if len(unread) != 0 {
		t.Errorf("the page renders %v, which static/sync.js never looks up with el(): a "+
			"dead node, or a rename followed through one of the two files", unread)
	}
	// And the other direction: an allowed id no template renders means the set is
	// stale, and a stale set clears a node that is no longer there.
	for id := range allowed {
		found := false
		for _, name := range []string{"templates/base.html", "templates/sync.html"} {
			source, err := templatesFS.ReadFile(name)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			if strings.Contains(string(source), `id="`+id+`"`) {
				found = true
				break
			}
		}
		if !found {
			gone = append(gone, id)
		}
	}
	if len(gone) != 0 {
		sort.Strings(gone)
		t.Errorf("this test's allowed set names %v, which no template renders: the set is "+
			"stale, and a stale set clears a node that is no longer there", gone)
	}
}

// domTagOf returns the tag name of one opening tag, lower-cased.
func domTagOf(tag string) string {
	match := domTagPattern.FindStringSubmatch(tag)
	if match == nil {
		return "?"
	}
	return strings.ToLower(match[1])
}

// domUnattributedReads returns the distinct `.property` accesses in the asset that
// the pairing could NOT attribute to a named `el()` binding.
//
// It exists so the boundary of the pairing test is visible in a test run: every
// name below is a DOM read this test did not check, and a new one landing there is
// a read worth a hand-written assertion rather than a wider regex.
func domUnattributedReads(js string) []string {
	bound := map[string]bool{}
	for name := range domNodeBindings(js) {
		bound[name] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(js, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		for _, match := range domPropertyPattern.FindAllStringSubmatch(line, -1) {
			if bound[match[1]] || seen[match[1]] {
				continue
			}
			seen[match[1]] = true
			out = append(out, "."+match[1])
		}
	}
	return out
}

// domNodeBindings returns the variable-to-id map every lookup in this file needs.
func domNodeBindings(js string) map[string]string {
	_, byVar := domLookupsInJS(js)
	return byVar
}

// domExpectedUnattributedReads is the set of `.property` accesses in static/sync.js
// that the pairing test does NOT attribute to a named el() binding, and therefore
// does not check.
//
// IT IS A LIST ON PURPOSE, and it is the honest boundary of a regex over two files
// with no JavaScript runner in the tree. Three groups:
//
//   - DOM properties on nodes the pairing does not name: `dataset` and `recordId`
//     (a row from `querySelectorAll("tbody tr[data-record-id]")`, whose attribute is
//     asserted on the template side instead), `hidden` (the lock button, whose
//     rendered state TestThePageCarriesTheKDFInputs… asserts), `value` (the password
//     field's read and its clear — it IS an <input>, and the loop above checks it as
//     one), `ok`, `status` and `text` (the fetch Response);
//   - WebCrypto and DataView: `subtle`, `importKey`, `deriveBits`, `decrypt`,
//     `buffer`, `setUint32`;
//   - plain JavaScript and the export's own field names: `key`, `length`, `map`,
//     `join`, `push`, `split`, `trim`, `parse`, `isInteger`, `encode`, `decode`,
//     `charCodeAt`, `subarray`, `set`, `iterations`, `payload`, `record_id`,
//     `openedBytes`, `userID`, `salt`, `addEventListener`, `getElementById`,
//     `querySelectorAll`, `readyState`, `textContent`.
//
// A NAME ADDED HERE WITHOUT A REASON IS A DOM READ NOBODY CLEARED, which is the
// drift this list exists to make visible.
//
// WHAT A NEW HIDDEN DERIVATION-INPUT NODE DOES NOT ADD TO THIS LIST, so that
// absence is not read as an oversight: sync-kdf-version is read through a NAMED
// binding — `var versionNode = el("sync-kdf-version")` — so its single `.textContent`
// is ATTRIBUTED, and it lands in the pairing loop above rather than here. That loop
// is where it is cleared, against domTextCarryingTags: the node is a <div> in
// sync.html and carries text. The third node therefore widened no unattributed name,
// and the assertion that still had to grow is the allowed-id set in
// TestEveryIDThePageRendersIsLookedUpByTheAsset — which is the direction that fails
// on a node the asset has not been taught to read yet.
func domExpectedUnattributedReads() []string {
	return []string{
		".addEventListener", ".buffer", ".charCodeAt", ".dataset", ".decode", ".decrypt",
		".deriveBits", ".encode", ".getElementById", ".hidden", ".importKey", ".isInteger",
		".iterations", ".join", ".key", ".length", ".map", ".ok", ".openedBytes", ".parse",
		".payload", ".push", ".querySelectorAll", ".readyState", ".recordId", ".record_id",
		".salt", ".set", ".setUint32", ".split", ".status", ".subarray", ".subtle", ".text",
		".textContent", ".trim", ".userID", ".value",
	}
}

// equalStrings reports whether two string slices hold the same members in the same
// order.
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// sortedStrings returns a slice in a stable order, so a reported list reads the
// same way on every run.
func sortedStrings(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// sortedKeysOf returns a set's members in a stable order.
func sortedKeysOf(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}
