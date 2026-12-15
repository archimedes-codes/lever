// The three closed-set pins, DERIVED from the package rather than restated beside it.
//
// WHY THIS FILE IS SEPARATE. The R1 walk in control_r1_walk_test.go answers "is there a
// policy-write field anywhere in this package?"; this file answers a different question with a
// different method — "is each closed vocabulary EXACTLY the set ADR 0012 records?" — and the
// method is what changed. The previous version of each pin here compared a literal against a
// slice declared two lines above it:
//
//	members := []Decision{DecisionAllow, DecisionReject}
//	if len(members) != 2 { … }
//
// which is a list compared against itself. Adding DecisionEscalate changes neither number, so the
// test stayed green while its own doc said "a third member is a protocol change, and it should
// not be one a test stays green through". The same shape held for the verbs and for the event
// names. A pin that restates the thing it pins cannot fail on a widening, and a widening is the
// only thing it exists to catch.
//
// THE FIX IS TO DERIVE, IN BOTH DIRECTIONS. Each closed set below is cross-checked against the
// validator the handlers actually call — DecisionValid and IsCommandVerb for the answers and the
// verbs, the source walk for the event names and for the members of controlCommandVerb — and the
// check runs BOTH ways:
//
//   - every declared member must be VALID, or a handler would refuse its own vocabulary;
//   - the valid set must be NO LARGER than the declared one, or the validator has grown a member
//     the record does not name — and for validCommandVerbs the size is read off the package's own
//     map rather than off a slice here, because that map IS the caller-side check.
//
// The declared members are still enumerated in these tests. That is not the defect: a vocabulary
// is a decision about WHICH words exist, so the list is the thing being pinned, and what makes
// the pin real is that the list is now checked against the compiler-built set rather than against
// itself.
//
// Stdlib testing only, no server is built and nothing sleeps.
package server

import (
	"go/ast"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// controlPinsTest is the *testing.T every helper in this file reads the package's source with.
//
// The helpers are functions rather than methods because a helper cannot take the test's own t
// through a closure without threading it through every call, and the alternative — one parse per
// caller — would parse the package once per assertion. A single holder is the least machinery
// that keeps the failure messages attributable to the test that ran.
var controlPinsTest *testing.T

// TestDecisionEnumHasExactlyTwoMembers pins R1's closed answer type.
//
// TWO MEMBERS AND NOT THREE, and the third is the one that must never arrive: the desktop
// grounding shows ONE respond_permission call performing TWO policy writes keyed on a
// caller-supplied option_id, so an enum wide enough to carry an option id would be a policy write
// wearing a decision's clothes.
//
// THE COUNT IS DERIVED, NOT RESTATED. The members named here are cross-checked against
// DecisionValid in both directions: each must be valid, and the number of strings DecisionValid
// accepts must not exceed the number declared. The second direction is read out of the method's
// own source rather than from a list in this file, so widening the validator — adding a case, or
// replacing the comparison with something that accepts more — fails this test even though the
// declared members were never touched.
func TestDecisionEnumHasExactlyTwoMembers(t *testing.T) {
	controlPinsTest = t
	members := []Decision{DecisionAllow, DecisionReject}
	if len(members) != 2 {
		t.Fatalf("the decision enum has %d members, want exactly 2: R1's answer type is "+
			"closed and a third member is a protocol change", len(members))
	}
	for _, d := range members {
		if !d.DecisionValid() {
			t.Errorf("DecisionValid(%q) = false, want true: a declared member that the "+
				"validator refuses would make every answer to it a refusal", d)
		}
		if d.String() != string(d) {
			t.Errorf("Decision(%q).String() = %q, want the same string: the renderer is "+
				"what a log line shows and it must not translate", d, d.String())
		}
	}

	// THE VALID SET IS NO LARGER THAN THE DECLARED ONE. controlDecisionValidatorMembers is
	// read out of DecisionValid's own switch, so a third member added to the VALIDATOR fails
	// here whether or not anything else in the package was touched.
	accepted := controlDecisionValidatorMembers(t)
	if len(accepted) > len(members) {
		t.Errorf("DecisionValid accepts %d value(s) %v while the record names %d (%v): the "+
			"validator has grown a member ADR 0012 does not record, which is the widening "+
			"this pin exists to refuse — a wider wire is not additive and a narrower one is",
			len(accepted), accepted, len(members), members)
	}

	// The negative half, and it is the half that matters: an unknown value is REFUSED rather
	// than treated as a reject, because lever answering a prompt on the human's behalf is not
	// something R2 authorises. R2 covers a connection that ENDED; it does not cover a
	// malformed answer.
	for _, bogus := range []Decision{"", "deny", "ALLOW", "option-3", "allow-with-rule-removal",
		"escalate", "Escalate"} {
		if bogus.DecisionValid() {
			t.Errorf("DecisionValid(%q) = true, want false: the enum is closed and a value "+
				"outside it must be refused, not interpreted", bogus)
		}
	}
}

// controlDecisionValidatorMembers returns the values DecisionValid's own body accepts, read from
// the package's source.
//
// WHY THE SOURCE AND NOT A SAMPLED SET OF VALUES. A test could probe a handful of candidate
// strings and assert none is accepted, but a sampled probe only proves the samples were refused:
// the member that matters is the one nobody thought to name. Reading the method reads the
// validator's whole domain, which is the property under test.
//
// THE DOMAIN IS READ FROM BOTH HALVES OF THE METHOD, because DecisionValid is written as two
// equality comparisons rather than a switch — `d == DecisionAllow || d == DecisionReject`, with a
// negation on neither. A reader that only looked for a switch would find no case clauses and
// report an empty domain, which is what happened the first time this pin was written; so every
// ident in the body is read, and the ones that name a string constant are the accepted set. The
// `==` and the `||` are the shape of the check, not members of its domain, and a future rewrite
// into a switch is read by the case-clause pass above.
func controlDecisionValidatorMembers(t *testing.T) []string {
	t.Helper()

	method := controlFindFunc(t, "DecisionValid")
	var accepted []string
	ast.Inspect(method.Body, func(node ast.Node) bool {
		ident, ok := node.(*ast.Ident)
		if !ok {
			return true
		}
		if controlIsStringConstant(ident.Name) {
			accepted = append(accepted, controlResolveIdent(t, ident.Name))
		}
		return true
	})
	if len(accepted) == 0 {
		t.Fatal("DecisionValid's body named no string constant, so the closed-set check " +
			"read nothing and proved nothing")
	}
	return accepted
}

// controlIsStringConstant reports whether name is a package-level constant whose value is a
// string literal — the shape a vocabulary member is declared in.
func controlIsStringConstant(name string) bool {
	for _, file := range controlPackageSource(controlPinsTest) {
		spec, ok := file.values[name]
		if !ok || len(spec.Values) == 0 {
			continue
		}
		_, ok = spec.Values[0].(*ast.BasicLit)
		return ok
	}
	return false
}

// TestCommandVerbVocabularyIsTheFiveTheLedgerNames pins the verb set against the vocabulary
// internal/store documents, and the reason the check lives here is that the ledger's own doc says
// the vocabulary's ENFORCEMENT IS THE CALLER'S.
//
// THE SIZE IS READ OFF THE PACKAGE'S OWN MAP. validCommandVerbs IS the caller-side membership
// test, so its length is the size of the set the handlers accept — and asserting that length
// against five, rather than against a slice declared in this test, is what makes a sixth verb a
// failure instead of a silent agreement between two lists.
//
// The five members are ALSO cross-checked against the handler's own gate,
// controlCommandVerbValid, whose switch is a second closed set the same route consults: a verb
// added to the map and not to the switch would be accepted by IsCommandVerb and refused by every
// handler, which is a vocabulary that disagrees with itself.
func TestCommandVerbVocabularyIsTheFiveTheLedgerNames(t *testing.T) {
	controlPinsTest = t
	verbs := []string{
		CommandVerbPrompt, CommandVerbDecision, CommandVerbStart, CommandVerbStop,
		CommandVerbStatus,
	}
	if len(verbs) != 5 {
		t.Fatalf("the verb vocabulary has %d members, want 5: 0010_control_commands.sql "+
			"and store.CommandIn both name five", len(verbs))
	}

	declared := map[string]bool{}
	for _, verb := range verbs {
		declared[verb] = true
		if !IsCommandVerb(verb) {
			t.Errorf("IsCommandVerb(%q) = false, want true: a declared verb the caller-side "+
				"check refuses would be refused by every handler", verb)
		}
	}

	// THE MAP IS THE SET, and its size is asserted against the package rather than against a
	// list here: a sixth entry in validCommandVerbs fails this test even if no other list in
	// the package moved.
	if len(validCommandVerbs) != len(verbs) {
		t.Errorf("validCommandVerbs holds %d verb(s) %v while the record names %d: the "+
			"caller-side membership test has grown a member 0010_control_commands.sql and "+
			"store.CommandIn do not, and a sixth verb is a protocol change",
			len(validCommandVerbs), controlSortedKeys(validCommandVerbs), len(verbs))
	}
	for verb := range validCommandVerbs {
		if !declared[verb] {
			t.Errorf("validCommandVerbs holds %q, which the record does not name: the "+
				"vocabulary is closed at the five 0010_control_commands.sql spells", verb)
		}
	}

	// The handler's gate, read out of its own switch. It must name the same five.
	gated := controlVerbGateMembers(t)
	if len(gated) != len(verbs) {
		t.Errorf("controlCommandVerbValid accepts %d value(s) %v while the record names %d: "+
			"the handler's gate and the caller-side membership test have to name one "+
			"vocabulary, and a verb in one and not the other is a verb every handler "+
			"refuses", len(gated), gated, len(verbs))
	}
	for _, verb := range gated {
		if !declared[verb] {
			t.Errorf("controlCommandVerbValid accepts %q, which the record does not name",
				verb)
		}
	}

	for _, bogus := range []string{"", "PROMPT", "prompt-with-policy", "delete-rule", "exec",
		"escalate", "replay"} {
		if IsCommandVerb(bogus) {
			t.Errorf("IsCommandVerb(%q) = true, want false: the vocabulary is closed and a "+
				"verb outside it must be refused at the handler", bogus)
		}
	}
}

// controlVerbGateMembers returns the values controlCommandVerbValid's switch accepts, read from
// the package's source and resolved through the verb constants.
func controlVerbGateMembers(t *testing.T) []string {
	t.Helper()

	method := controlFindFunc(t, "controlCommandVerbValid")
	var gated []string
	ast.Inspect(method.Body, func(node ast.Node) bool {
		caseClause, ok := node.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, expr := range caseClause.List {
			ident, ok := expr.(*ast.Ident)
			if !ok {
				continue
			}
			gated = append(gated, controlResolveIdent(t, ident.Name))
		}
		return true
	})
	if len(gated) == 0 {
		t.Fatal("controlCommandVerbValid's switch yielded no accepted verb, so the " +
			"handler's gate was never read and the cross-check proved nothing")
	}
	return gated
}

// TestControlEventNamesAreTheClosedSet pins the five event names ADR 0012 records.
//
// A SIXTH NAME IS A PROTOCOL CHANGE, because a Controller that does not know a name has to guess
// whether it is an instruction — and guessing about an instruction is how a control channel starts
// doing things nobody asked it to.
//
// THE SET IS READ OUT OF THE PACKAGE, and the direction that matters is the one a restating pin
// cannot take: every `Event*` constant the package declares must be one of the five the record
// names, and the five must all be declared. A sixth `EventAudit` added to control_wire.go is
// caught by the first half without anyone editing this file.
//
// The opening frame is NOT a sixth event and is asserted to not collide with one of the five: it
// is an SSE comment, and a comment written through the event writer would read `event: :`, which
// is a sixth name wearing a colon.
func TestControlEventNamesAreTheClosedSet(t *testing.T) {
	controlPinsTest = t
	declared := map[string]string{
		EventLease:           "lease",
		EventCommand:         "command",
		EventEvent:           "event",
		EventDecisionRequest: "decision-request",
		EventRevoked:         "revoked",
	}
	if len(declared) != 5 {
		t.Fatalf("the event vocabulary has %d names, want 5", len(declared))
	}
	for name, want := range declared {
		if name != want {
			t.Errorf("event name = %q, want %q: a rename is a wire break", name, want)
		}
	}

	constantNames := controlEventConstantNames(t)
	if len(constantNames) != len(declared) {
		t.Errorf("the package declares %d Event* constant(s) %v while ADR 0012 records %d: a "+
			"sixth event name is a protocol change, not an addition, because a Controller "+
			"that does not know a name has to guess whether it is an instruction",
			len(constantNames), controlSortedStrings(constantNames), len(declared))
	}
	for _, name := range constantNames {
		if _, ok := declared[name]; !ok {
			t.Errorf("the package declares %q and the record does not name it: the event "+
				"vocabulary is the closed five in ADR 0012", name)
		}
	}

	if strings.HasPrefix(controlStreamOpening, "event:") {
		t.Errorf("the opening frame %q is an EVENT, want an SSE comment line starting "+
			"with ':': the event vocabulary is a closed set of five and a sixth name is "+
			"a protocol change", controlStreamOpening)
	}
	if !strings.HasPrefix(controlStreamOpening, ":") {
		t.Errorf("the opening frame %q does not start with ':', so it is not an SSE "+
			"comment and a Client would try to parse it as an event", controlStreamOpening)
	}
}

// controlEventConstantNames returns the VALUES of every Event* constant the package declares,
// read from the package's source.
//
// The values rather than the identifiers, because a rename of the identifier is not a wire break
// while a change to the value is: what a Controller sees is the string on the `event:` line.
func controlEventConstantNames(t *testing.T) []string {
	t.Helper()

	var names []string
	for _, file := range controlPackageSource(t) {
		for name, spec := range file.values {
			if !strings.HasPrefix(name, "Event") {
				continue
			}
			if len(spec.Values) == 0 {
				t.Fatalf("%s is declared without a value, so the event vocabulary could "+
					"not be read out of the source", name)
			}
			literal, ok := spec.Values[0].(*ast.BasicLit)
			if !ok {
				continue
			}
			names = append(names, controlUnquote(t, literal.Value))
		}
	}
	if len(names) == 0 {
		t.Fatal("no Event* constant was found in the package, so the closed-set check read " +
			"nothing and proved nothing")
	}
	return names
}

// controlFindFunc returns the body of the named method or function in the package's source.
//
// It is how the two validator pins read a validator's DOMAIN rather than a sample of its answers:
// a switch's cases are the whole of what the method accepts, and reading them is what turns
// "these seven strings were refused" into "the accepted set is this size".
func controlFindFunc(t *testing.T, name string) *ast.FuncDecl {
	t.Helper()

	for _, file := range controlPackageSource(t) {
		for _, decl := range file.file.Decls {
			declared, ok := decl.(*ast.FuncDecl)
			if !ok || declared.Name == nil || declared.Name.Name != name {
				continue
			}
			if declared.Body == nil {
				t.Fatalf("%s is declared without a body, so its domain could not be read",
					name)
			}
			return declared
		}
	}
	t.Fatalf("no function or method named %s was found in the package, so the closed-set "+
		"pin has nothing to cross-check against", name)
	return nil
}

// controlResolveIdent maps a constant identifier to the string it names, by reading the
// constant's own declaration.
//
// It is what lets a switch over `DecisionAllow` be compared against a map keyed by the same
// strings without this test knowing either spelling: the value comes from the declaration the
// package makes, so a constant whose VALUE moved is caught by the equality check above rather
// than silently compared against a stale literal here.
func controlResolveIdent(t *testing.T, name string) string {
	t.Helper()

	for _, file := range controlPackageSource(t) {
		spec, ok := file.values[name]
		if !ok || len(spec.Values) == 0 {
			continue
		}
		literal, ok := spec.Values[0].(*ast.BasicLit)
		if !ok {
			continue
		}
		return controlUnquote(t, literal.Value)
	}
	t.Fatalf("%s is used where a string constant was expected but no such constant was "+
		"found in the package", name)
	return ""
}

// controlUnquote strips the quotes off a string literal's source text.
func controlUnquote(t *testing.T, literal string) string {
	t.Helper()

	value, err := strconv.Unquote(literal)
	if err != nil {
		t.Fatalf("unquoting the literal %s: %v", literal, err)
	}
	return value
}

// controlSortedKeys returns a map's keys in order, so a failure message lists a stable set.
func controlSortedKeys(set map[string]bool) []string { return controlSortedStrings(keysOf(set)) }

// keysOf returns a boolean map's keys.
func keysOf(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	return out
}

// controlSortedStrings sorts a copy of a slice of strings, for a stable failure message.
func controlSortedStrings(values []string) []string {
	sorted := append([]string(nil), values...)
	sort.Strings(sorted)
	return sorted
}
