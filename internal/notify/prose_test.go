package notify

import (
	"strings"
	"testing"
)

// THE PROSE LITERALS, PINNED AS LITERALS — which is the one thing no existing test did,
// and the reason this file exists.
//
// WHAT THE TREE HAD INSTEAD. internal/server/notifications_queue_test.go compares the
// Message the route composed against `notify.Prose{}.Prose(kind)` — the value under
// test — so changing BOTH literals in this package and the comparison in that one is a
// change the suite cannot see: the assertion is "the route sent what Prose returns",
// which is true of any two strings. docs/api-v1.md claimed the byte-exact assertions
// lived there, and the claim was false in the direction that matters — it read as
// coverage where there was a tautology.
//
// WHAT THIS PINS IS THE WORDING. Four literals, spelled out here, compared against
// what Prose returns. A rewording of either subject or either body fails HERE, in the
// package that owns the strings, and the failure message shows the old and new wording
// side by side — which is the whole point: a product decision about what lever says to
// a human should not be changeable by an edit that leaves every test green.
//
// IT IS ALSO THE ONLY PLACE THE LITERALS ARE WRITTEN TWICE, and the duplication is the
// point rather than a smell: a test that repeats the production value proves nothing,
// and a test that repeats the EXPECTED value proves something.
func TestProseIsTheFixedWordingTheDocsQuote(t *testing.T) {
	for _, tc := range []struct {
		kind          Kind
		wantSubject   string
		wantBody      string
		wantSubjectIn string
	}{
		{
			kind: KindQuestion,
			// THE SUBJECT IS THE ONE README.md AND docs/api-v1.md QUOTE, and quoting
			// it here is what makes a rewording a two-file change rather than a
			// silent one: the docs name this string, so a change has to move the
			// docs or fail here.
			wantSubject:   "Archimedes: a session needs your answer",
			wantBody:      "A session is waiting for an answer before it can continue. Open Archimedes to respond.",
			wantSubjectIn: "Archimedes:",
		},
		{
			kind:          KindFinished,
			wantSubject:   "Archimedes: a session finished",
			wantBody:      "A session finished its work. Open Archimedes to see the result.",
			wantSubjectIn: "Archimedes:",
		},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			gotSubject, gotBody := Prose{}.Prose(tc.kind)
			if gotSubject != tc.wantSubject {
				t.Errorf("Prose(%q).subject = %q, want the fixed literal %q: this is lever's "+
					"user-facing wording and CONTEXT.md's property ③ is that it is lever's, so a "+
					"rewording is a product decision rather than an implementation detail",
					tc.kind, gotSubject, tc.wantSubject)
			}
			if gotBody != tc.wantBody {
				t.Errorf("Prose(%q).body = %q, want the fixed literal %q", tc.kind, gotBody, tc.wantBody)
			}
			// AND THE SUBJECT CARRIES LEVER'S OWN NAME, which is the property that
			// keeps a device's words out of lever's identity: every notification says
			// who sent it.
			if !strings.HasPrefix(gotSubject, tc.wantSubjectIn) {
				t.Errorf("Prose(%q).subject = %q, want it to start with %q", tc.kind, gotSubject, tc.wantSubjectIn)
			}
			// AND NEITHER FIELD IS EMPTY OR INTERPOLATED: a body that grew a %s or a
			// device-supplied fragment would be the first interpolation in the tree,
			// and CONTEXT.md's property ③ forbids it.
			for _, field := range []struct{ name, value string }{{"subject", gotSubject}, {"body", gotBody}} {
				if strings.TrimSpace(field.value) == "" {
					t.Errorf("Prose(%q).%s is empty", tc.kind, field.name)
				}
				for _, verb := range []string{"%s", "%d", "%v", "{{", "${"} {
					if strings.Contains(field.value, verb) {
						t.Errorf("Prose(%q).%s = %q carries the interpolation marker %q: there is no "+
							"fmt and no template anywhere on this path", tc.kind, field.name, field.value, verb)
					}
				}
			}
		})
	}

	// AND THE UNKNOWN KIND ANSWERS THE QUESTION PAIR RATHER THAN AN EMPTY ONE, which
	// is the default arm's contract: an impossible case must not become a Message
	// Validate refuses, because that turns a routing bug into a 500 on the synchronous
	// path and into a row parked for "validate" on the queued one.
	unknownSubject, unknownBody := Prose{}.Prose(Kind("nonsense"))
	if unknownSubject == "" || unknownBody == "" {
		t.Errorf("Prose(Kind(\"nonsense\")) = (%q, %q), want the question pair rather than an empty one",
			unknownSubject, unknownBody)
	}
	if unknownSubject != "Archimedes: a session needs your answer" {
		t.Errorf("Prose of an unknown kind = %q, want the question pair's subject", unknownSubject)
	}
}
