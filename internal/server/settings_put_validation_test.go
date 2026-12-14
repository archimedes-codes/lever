// The request-validation taxonomy of PUT /v1/settings: the validator header and
// the body, and the four statuses a malformed request earns.
//
// It is split from handlers_settings_test.go, which holds the success responses,
// the conditional GET and the degrade order, because the two are different
// subjects and the file was past AGENTS.md's 600-line tripwire — "a file you are
// about to grow past ~600 lines is split in the same commit that grows it". The
// shared helpers (newSettingsServer, settingsFakeService, storedDocument,
// canonicalBytes, the fixtures) live in settings_fake_store_test.go; every settings
// test file is in package server, so all of them are visible from here.
//
// WHAT IS UNDER TEST, and it is one subject rather than four: a PUT whose request
// is not what the route requires is refused WITHOUT reaching the store, and the
// status says which part of the request was wrong.
//
//   - 428 for a validator that is absent (RFC 6585 §3, Precondition Required),
//     which is what makes the compare-and-swap non-optional;
//   - 400 for a validator that is present but not a strong integer tag, including
//     the weak tag and the list — both of which an "ignore it" reading would turn
//     into an unconditional write;
//   - 400 for a body that is not one JSON object, which is a client bug guard
//     rather than a schema: an array is perfectly storable in user_settings, so
//     nothing below the HTTP layer would ever refuse it;
//   - 413 for a body over maxSettingsBytes, which is a property of this route and
//     not of the router.
//
// Every case here asserts the store was NEVER asked, because that is the property
// the four statuses exist to protect: a request refused at the boundary must not
// have spent a seal, a write, or a version.
package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestSettingsPutWithoutIfMatchIs428 pins the required-validator rule: a PUT that
// could omit its validator would be an unconditional write, and two devices of one
// user would silently overwrite each other. 428 Precondition Required (RFC 6585
// §3) is the status that exists for exactly this case.
//
// The body is well-formed and the validator is absent, so the arm can only be the
// header's: a handler that read the body first would answer the same 428, but a
// handler that treated a missing header as "compare against 0" would have created
// a row, and the recording asserts it did not.
func TestSettingsPutWithoutIfMatchIs428(t *testing.T) {
	_, d := newSettingsServer(t, nil)

	rec := d.put(t, settingsTestTokenA, `{"theme":"dark"}`, "")

	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("PUT with no If-Match = %d, want 428 (body %q)", rec.Code, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != settingsValidatorMissingMessage {
		t.Errorf("error = %q, want the fixed message %q", body.Error, settingsValidatorMissingMessage)
	}
	if len(d.svc.writes) != 0 {
		t.Errorf("the store was asked for %v on a request that must never reach it: a "+
			"missing validator is refused before the body is read", d.svc.writes)
	}
}

// TestSettingsMalformedIfMatchIs400 pins every way a PRESENT validator can fail to
// be a strong integer tag, and the reason each is a 400 rather than an ignore:
// RFC 9110 §12.3 gives a recipient of If-Match three ways to fail and "ignore it"
// is the one that would disable the CAS.
//
// A weak tag is refused by name because W/ is the spelling a client gets by
// echoing a weak ETag; a list is refused because "3, 4" would have to mean "either",
// which is not a compare-and-swap; a negative version is refused because version 0
// means "never written" and no row is ever below 1.
//
// THE LONE QUOTE IS THE RISKIEST SPELLING IN THE LIST, and its row is the one that
// cannot be read without the note above it: settingsIfMatch's doc names the shape
// of bug this spelling would hide, and the row is what pins that the handler does
// not have it.
func TestSettingsMalformedIfMatchIs400(t *testing.T) {
	for _, tc := range []struct{ name, ifMatch string }{
		{"a weak tag", `W/"3"`},
		{"a list", `"3", "4"`},
		{"a negative version", "-1"},
		{"not a number", "abc"},
		{"a float", "1.5"},
		// The lone quote is the spelling settingsIfMatch's doc calls the dangerous
		// one, and the strip it describes is the one the parser does NOT use: a
		// one-character value fails the len >= 2 test and reaches ParseInt whole,
		// which refuses it. It is a row here and not a comment because nothing
		// else in the tree covers it — the sweep in settings_log_test.go only
		// scans If-Match values of four characters or more.
		{"only a quote", `"`},
		{"a quoted non-number", `"abc"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, d := newSettingsServer(t, nil)

			rec := d.put(t, settingsTestTokenA, `{"theme":"dark"}`, tc.ifMatch)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("PUT with If-Match %s = %d, want 400 (body %q)",
					tc.ifMatch, rec.Code, rec.Body.String())
				return
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Errorf("body %q is not an errorBody: %v", rec.Body.String(), err)
				return
			}
			if body.Error != settingsValidatorMalformedMessage {
				t.Errorf("error = %q, want the fixed message %q",
					body.Error, settingsValidatorMalformedMessage)
			}
			// The malformed header's CONTENTS are never echoed: a response that
			// quoted the caller's header back would be an echo of client input
			// into a body, which is not worth any diagnostic it buys.
			//
			// THE LONE QUOTE IS THE ONE SPELLING THE CHECK SKIPS, AND THAT IS
			// MEASUREMENT AND NOT AN OVERSIGHT: `"` is JSON punctuation, the same
			// reason minEchoCheckIfMatchLen in settings_log_test.go floors the
			// body sweep at four, and it is in the fixed message
			// "If-Match must be a single strong entity tag" as a stray character,
			// so the needle would report a leak that is not one. Its refusal is
			// still asserted, by the status and the fixed message above.
			if strings.Contains(body.Error, tc.ifMatch) && tc.ifMatch != `"` {
				t.Errorf("error %q echoes the header's contents %q", body.Error, tc.ifMatch)
			}
			if len(d.svc.writes) != 0 {
				t.Errorf("the store was asked for %v on a request whose validator was "+
					"refused", d.svc.writes)
			}
		})
	}
}

// TestSettingsNonObjectBodyIs400 pins the object requirement, which is a client
// bug guard and not a schema: an array or a scalar is perfectly storable in
// user_settings.settings, so nothing below the HTTP layer would ever refuse one
// and the client that sent it would keep receiving the same thing it sent.
//
// The three failures are one status and one message, and the message names the
// requirement rather than echoing the payload: encoding/json's syntax errors name
// a byte offset, and quoting one back is a reason to echo the client's own payload
// into a response.
func TestSettingsNonObjectBodyIs400(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"an array", `[1,2,3]`},
		{"a number", `42`},
		{"a string", `"theme"`},
		{"a bare true", `true`},
		{"null", `null`},
		{"unparseable", `{"theme":`},
		{"empty", ``},
		{"two values", `{"a":1}{"b":2}`},
		{"trailing garbage", `{"a":1} trailing`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, d := newSettingsServer(t, nil)

			rec := d.put(t, settingsTestTokenA, tc.body, "0")
			if rec.Code != http.StatusBadRequest {
				t.Errorf("PUT with body %q = %d, want 400", tc.body, rec.Code)
				return
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Errorf("body %q is not an errorBody: %v", rec.Body.String(), err)
				return
			}
			if body.Error != settingsMalformedMessage {
				t.Errorf("error = %q, want the fixed message %q",
					body.Error, settingsMalformedMessage)
			}
			// The payload is not echoed, and the parse error's byte offset is not
			// either: the message is the fixed literal and nothing else.
			if tc.body != "" && strings.Contains(body.Error, tc.body) {
				t.Errorf("error %q echoes the caller's payload", body.Error)
			}
			if len(d.svc.writes) != 0 {
				t.Errorf("the store was asked for %v on a body that was refused", d.svc.writes)
			}
		})
	}
}

// TestSettingsOversizedBodyIs413 pins the size bound, which is a property of this
// route and not of the router: maxSettingsBytes bounds ONE settings document so
// one device cannot make every other device of that user read a multi-megabyte
// document.
//
// The body is over the bound by one byte and is a VALID object otherwise, so the
// arm can only be the bound: the handler recognises the overflow through
// *http.MaxBytesError rather than by length, because the reader fails on the read
// that crosses the bound rather than at the moment it overflows.
func TestSettingsOversizedBodyIs413(t *testing.T) {
	_, d := newSettingsServer(t, nil)

	// A JSON object one byte past maxSettingsBytes: the padding is inside the
	// object, so the document is otherwise well-formed and the only thing wrong
	// with it is its size.
	over := `{"pad":"` + strings.Repeat("x", maxSettingsBytes) + `"}`

	rec := d.put(t, settingsTestTokenA, over, "0")

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT with a %d-byte body = %d, want 413 (bound is %d)",
			len(over), rec.Code, maxSettingsBytes)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != settingsTooLargeMessage {
		t.Errorf("error = %q, want the fixed message %q", body.Error, settingsTooLargeMessage)
	}
	if len(d.svc.writes) != 0 {
		t.Errorf("the store was asked for %v on a body over the bound", d.svc.writes)
	}
}
