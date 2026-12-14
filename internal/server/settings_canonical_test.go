// The canonicalisation of PUT /v1/settings: two key orders of one document reach
// the store as one byte sequence, and the seal is handed the canonical form rather
// than what the client sent.
//
// It is split from handlers_settings_test.go, which holds the success responses,
// the conditional GET and the degrade order, because the two are different
// subjects and the file was past AGENTS.md's 600-line tripwire — "a file you are
// about to grow past ~600 lines is split in the same commit that grows it". The
// shared helpers (newSettingsServer, settingsFakeService, storedDocument,
// canonicalBytes, the fixtures) live in settings_fake_store_test.go; every settings
// test file is in package server, so all of them are visible from here.
//
// WHY THIS IS A SUBJECT AND NOT A CASE. The card's done-when is that two devices of
// one user pull back a byte-identical document, and nothing else in the system can
// earn that: jsonb normalisation cannot, because the stored value is an opaque JSON
// string with no key order to reorder, and encryption is non-deterministic by
// construction, because a fresh nonce per Seal makes two identical documents seal to
// two different values. So the convergence has to be earned BEFORE sealing, in
// SettingsService.Put, and these three cases are the only ones that can see it:
//
//   - the two accepted spellings of the validator, because a canonicalisation that
//     silently changed the version would still answer 200 everywhere else;
//   - the two key orders reaching the store BYTE-IDENTICALLY, asserted on the
//     recorded json.RawMessage rather than on a re-decode, because a re-decode into
//     a map is blind to exactly the difference under test;
//   - the bytes the SEAL step is handed, which is the production canonicalise-seal
//     path rather than a double's idea of it.
//
// The e2e file proves the same property through HTTP over a real database; this file
// proves it at the collaborator's boundary, where a failure names the layer.
package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// TestSettingsPutAcceptsEitherSpellingOfTheValidator pins the two accepted
// spellings of If-Match: the quoted form RFC 9110 §12.3 writes and the bare form
// a client gets by echoing this server's own unquoted ETag header. Refusing the
// bare spelling would make the wire format a trap for the first client that does
// the obvious thing.
func TestSettingsPutAcceptsEitherSpellingOfTheValidator(t *testing.T) {
	for _, tc := range []struct{ name, ifMatch string }{
		{"bare", "4"},
		{"quoted", `"4"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, d := newSettingsServer(t, func(svc *settingsFakeService) {
				svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
					return 5, time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), nil
				}
			})

			rec := d.put(t, settingsTestTokenA, `{"n":1}`, tc.ifMatch)
			if rec.Code != http.StatusOK {
				t.Fatalf("PUT with If-Match %s = %d, want 200 (body %q)",
					tc.ifMatch, rec.Code, rec.Body.String())
			}
			if len(d.svc.expected) != 1 || d.svc.expected[0] != 4 {
				t.Errorf("the store was asked to compare against %v, want exactly [4]: the "+
					"spelling of the header must not change the version it carries",
					d.svc.expected)
			}
		})
	}
}

// TestSettingsTwoKeyOrdersOfOneDocumentReachTheStoreByteIdentical is the
// canonicalisation assertion, and the assertion is on the RECORDED BYTES rather
// than on a re-decode.
//
// WHY THE RECORDED BYTES AND NOT A MAP. Two documents that differ only in key
// order decode into the SAME map, so a test that compared decoded values would
// pass whether or not anything canonicalised — it would be blind to exactly the
// difference under test. The recorded json.RawMessage is what the collaborator was
// handed, and the property is that the two recordings are byte-identical to each
// other AND equal to encoding/json's own canonical form of the document.
//
// The two documents are pushed as two requests rather than one, because the claim
// under test is about the SERVER canonicalising: device A pushes {"b":1,"a":2} and
// device B pushes {"a":2,"b":1}, and what reaches the store from both is one
// byte sequence. That is the property the done-when is about — encryption is
// non-deterministic by construction and jsonb normalisation cannot reorder the
// keys of an opaque JSON string, so the convergence has to be earned here.
func TestSettingsTwoKeyOrdersOfOneDocumentReachTheStoreByteIdentical(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
			return 1, time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), nil
		}
	})

	first := d.put(t, settingsTestTokenA, `{"b":1,"a":2}`, "0")
	second := d.put(t, settingsTestTokenB, `{"a":2,"b":1}`, "0")
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("the two pushes answered %d and %d, want 200 and 200 (bodies %q and %q)",
			first.Code, second.Code, first.Body.String(), second.Body.String())
	}
	if len(d.svc.documents) != 2 {
		t.Fatalf("the store was handed %d documents, want 2: %s",
			len(d.svc.documents), d.svc.documents)
	}

	recorded := d.svc.documents[0]
	canonical := canonicalBytes(t, json.RawMessage(`{"a":2,"b":1}`))
	if string(recorded) != string(canonical) {
		t.Errorf("the store received %s, want encoding/json's canonical form %s: the "+
			"key order the client sent must not survive to the store", recorded, canonical)
	}
	if string(d.svc.documents[1]) != string(recorded) {
		t.Errorf("the two key orders reached the store as %s and %s, want byte-identical "+
			"documents: without canonicalisation before the seal, two devices pushing the "+
			"same settings in different orders would pull back different bytes",
			d.svc.documents[0], d.svc.documents[1])
	}
	// The two pushes are two DEVICES of two users here, which is the tenant
	// assertion's fixture doing double duty: the owner recorded is the
	// authenticating device's, not the document's author.
	if d.svc.writes[0] != settingsTestUserA || d.svc.writes[1] != settingsTestUserB {
		t.Errorf("the two pushes were recorded as owners %v, want [%s %s]",
			d.svc.writes, settingsTestUserA, settingsTestUserB)
	}
}

// TestSettingsPutSealsTheCanonicalFormNotThePushedBytes drives the REAL Put over
// the REAL cipher and asserts what the seal step was handed.
//
// THE TEST ABOVE PROVES THE HANDOFF, THIS ONE PROVES THE SEAL. settingsFakeService
// .recordSeal runs the production canonicalise-seal path and records the bytes the
// cipher would receive, so the two key orders are shown to converge BEFORE
// encryption rather than after it — which is the only place they can, because a
// fresh nonce per Seal makes the ciphertexts differ by construction.
func TestSettingsPutSealsTheCanonicalFormNotThePushedBytes(t *testing.T) {
	_, d := newSettingsServer(t, nil)
	ctx := t.Context()

	const document = `{"theme":"dark","n":1}`
	if err := d.svc.recordSeal(ctx, settingsTestUserA, json.RawMessage(document)); err != nil {
		t.Fatalf("recording the seal for the first key order: %v", err)
	}
	if err := d.svc.recordSeal(ctx, settingsTestUserA,
		json.RawMessage(`{"n":1,"theme":"dark"}`)); err != nil {
		t.Fatalf("recording the seal for the reordered document: %v", err)
	}
	if len(d.svc.sealed) != 2 {
		t.Fatalf("recorded %d seals, want 2", len(d.svc.sealed))
	}

	// The two sealed values are NOT equal — that is encryption doing its job — so
	// the comparison is on what Open returns, which is the document.
	one, err := settingsTestCipher().Open(ctx, settingsTestUserA, d.svc.sealed[0])
	if err != nil {
		t.Fatalf("opening the first seal: %v", err)
	}
	two, err := settingsTestCipher().Open(ctx, settingsTestUserA, d.svc.sealed[1])
	if err != nil {
		t.Fatalf("opening the second seal: %v", err)
	}
	if string(one) != string(two) {
		t.Errorf("the two key orders opened to %s and %s, want byte-identical documents",
			one, two)
	}
	if want := canonicalBytes(t, json.RawMessage(document)); string(one) != string(want) {
		t.Errorf("the opened document is %s, want the canonical %s", one, want)
	}
	if string(d.svc.sealed[0]) == string(d.svc.sealed[1]) {
		t.Error("the two seals are byte-identical: a fresh nonce per Seal is what makes " +
			"the ciphertext non-deterministic, and identical seals would mean the nonce is " +
			"not random")
	}
}
