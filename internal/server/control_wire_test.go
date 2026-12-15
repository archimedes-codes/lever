// The R1 vocabulary's own declarations, and the two pins that are about ONE type rather than
// about the whole package.
//
// WHY THIS FILE EXISTS AND WHAT MOVED OUT OF IT. R1 says a Controller sends decisions and never
// policy, and the sharpest documented attack in the evidence base is not prompt injection — it is
// POLICY DRIFT: a remote answer to a permission prompt carried a deny-rule deletion, and "the
// deletion leaves the same records as a local edit by the operator, so Claude Code cannot tell
// who wrote a rule" (arXiv:2611.32195; ADR 0012, R1). The remediation is structural, and a
// structural claim needs a structural check: a comment saying "no policy write" is the same
// sentence the attack walks past.
//
// WHAT THIS FILE USED TO CLAIM AND WHY IT WAS FALSE. Its header said the walk covered "every
// exported struct type … internal/server declares", and the walk was over two hand-maintained
// lists — four wire types in one, five package types in the other. Adding
// `type PolicyEnvelope struct{ OptionID string }` passed it, and so did a new field on any type
// absent from either list. That is the failure shape scope_resolver_test.go's header records for
// the route table it used to hand-maintain: "a route added WITHOUT a row in that slice was never
// looked at: the test passed green while the new route answered 503".
//
// THE ENUMERATION IS NOW IN control_r1_walk_test.go, and it walks the package's SOURCE with
// go/parser — every struct the package declares, at every depth, recursing into named field types
// — rather than a list declared in a test. control_vocabulary_pins_test.go holds the three closed
// sets, derived from the validators the handlers call instead of restated beside themselves. What
// is left HERE is the forbidden-NAME set both of those read, and the one pin whose subject is a
// single type rather than the package: ControlDeps, the collaborator set a remote request's
// handler reads.
//
// Stdlib testing only, no database, and no server is built.
package server

import (
	"reflect"
	"strings"
	"testing"
)

// controlForbiddenFieldNames is R1's excluded set, as names.
//
// THEY ARE LOWER-CASED AND COMPARED THAT WAY, because a field name is the one part of a
// declaration a reader can grep and the one part a rename cannot hide: OptionID, optionID and
// Option_Id all name the same thing to a human and to this test. Underscores are stripped before
// the comparison so a spelling that arrived from a tag or from a rename still matches.
//
// IT IS THE WHOLE SET AND IT IS COMPARED WHOLE. The word "Rule" excludes a field named `Rule`,
// not a field named `DeleteRule`: the comparison is equality on the normalised name, so widening
// it to a substring match is a decision about what R1 excludes rather than something a walk can
// make on its own.
var controlForbiddenFieldNames = []string{"optionid", "policy", "rule", "allowlist"}

// TestControlDepsHoldsNoCredential is the secret-in-a-collaborator pin, and it
// belongs beside R1's because it is the same subject one layer over: what a control
// session's collaborators may HOLD.
//
// RecheckTarget never sees a token because auth.Device deliberately carries none —
// "It carries identity only — no token, no token hash — so it is safe to log" — and
// carrying one to re-check with would break that documented property. So no field
// in ControlDeps may be shaped like a credential, and the check is by name for the
// same reason R1's is.
//
// THE SUBJECT IS ONE TYPE AND THE REFLECTION IS HONEST HERE. ControlDeps is named because it is
// the type under test, not because it stands in for the package: every struct in the package is
// walked by control_r1_walk_test.go's source walk, which is the check that cannot be widened past
// by adding a type. This one asks a narrower question about a named collaborator set, and it is
// a SUBSTRING rule on purpose — a field called ControlToken or apiKeyStore is a credential by
// shape even though its name is not one of the four R1 excludes.
func TestControlDepsHoldsNoCredential(t *testing.T) {
	typ := reflect.TypeOf(ControlDeps{})
	for field := 0; field < typ.NumField(); field++ {
		f := typ.Field(field)
		name := strings.ToLower(f.Name)
		for _, forbidden := range []string{"token", "secret", "password", "credential", "apikey"} {
			if strings.Contains(name, forbidden) {
				t.Errorf("ControlDeps.%s is named after a credential: a control session's "+
					"collaborators carry identity, ids, a registry and an interval, and a "+
					"credential here would have to be logged or compared somewhere", f.Name)
			}
		}
	}
}
