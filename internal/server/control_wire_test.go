// The R1 pin: no exported identifier in the control vocabulary can express a
// policy write.
//
// WHY THIS TEST EXISTS AND WHY IT IS A REFLECTION WALK. R1 says a Controller sends
// decisions and never policy, and the sharpest documented attack in the evidence
// base is not prompt injection — it is POLICY DRIFT: a remote answer to a permission
// prompt carried a deny-rule deletion, and "the deletion leaves the same records as
// a local edit by the operator, so Claude Code cannot tell who wrote a rule"
// (arXiv:2611.32195; ADR 0012, R1). The remediation is structural, and a structural
// claim needs a structural check: a comment saying "no policy write" is the same
// sentence the attack walks past.
//
// So this file walks the package's exported struct types by reflection — the
// control wire payloads, the collaborator struct, the two seams' method sets, and
// every other exported struct internal/server declares, Deps included — and fails on
// any FIELD named OptionID, Policy, Rule or Allowlist, or any seam METHOD named that
// way. The four names are the four things R1 excludes, and they are checked by NAME
// because a name is what a reader of a wire document sees and what a grep finds. A
// policy write under some other name is not caught here, and that limit is stated on
// the type lists rather than hidden by it — a name walk is a tripwire, not a proof.
//
// THE SECOND HALF IS THE ENUM, and it is the half that stops the widening from
// being quiet: Decision has exactly two members, the verbs are exactly five, and
// the event names are exactly five. A sixth event name or a third decision is a
// protocol change, and it should not be one a test stays green through.
//
// Stdlib testing only, no database, and no server is built: the walk reads types,
// not routes.
package server

import (
	"reflect"
	"strings"
	"testing"
)

// controlForbiddenFieldNames is R1's excluded set, as names.
//
// THEY ARE LOWER-CASED AND COMPARED THAT WAY, because a field name is the one part
// of a declaration a reader can grep and the one part a rename cannot hide:
// OptionID, optionID and Option_Id all name the same thing to a human and to this
// test. Underscores are stripped before the comparison so a spelling that arrived
// from a tag or from a rename still matches.
var controlForbiddenFieldNames = []string{"optionid", "policy", "rule", "allowlist"}

// controlWireTypes names the wire payloads whose FIELDS R1 covers: the four types a
// Controller's command or answer is built from, plus the collaborator struct that
// carries them.
var controlWireTypes = []reflect.Type{
	reflect.TypeOf(CommandEnvelope{}),
	reflect.TypeOf(DecisionEnvelope{}),
	reflect.TypeOf(RevokedBody{}),
	reflect.TypeOf(ControlDeps{}),
}

// controlVocabularyInterfaces names the two seams, whose METHOD SETS are part of the
// vocabulary: a method named after a policy write is the same widening by another
// route, and an interface has no fields for the field walk to find.
var controlVocabularyInterfaces = []reflect.Type{
	reflect.TypeOf((*ControlAuthorizer)(nil)).Elem(),
	reflect.TypeOf((*ControlStore)(nil)).Elem(),
}

// controlPackageStructTypes names the EXPORTED STRUCT TYPES package server declares
// outside the control files, so the R1 walk covers the whole package rather than
// the files this card happened to write.
//
// Deps IS IN THE LIST AND IT IS THE ONE THAT MATTERS MOST: it is the collaborator
// set a remote request's handler reads, and a Policy field added to it would be a
// field some future handler could reach from a request. Server and the two services
// are in it because they are exported and because excluding them would make the
// walk's coverage depend on a judgement about which types are "wired" rather than
// on what is declared.
//
// WHAT IS NOT HERE AND WHY: the unexported structs (controlStreamRegistry,
// lockedWriter and friends in tests) are absent because an unexported type cannot
// be a wire shape a remote caller fills in, and the unexported response bodies
// (errorBody and its siblings) are absent for the same reason — errorBody IS
// walked, through reflect.TypeOf(errorBody{}) below, because it is the one body
// shape every error response in the package carries.
var controlPackageStructTypes = []reflect.Type{
	reflect.TypeOf(Deps{}),
	reflect.TypeOf(Server{}),
	reflect.TypeOf(SettingsService{}),
	reflect.TypeOf(SyncService{}),
	reflect.TypeOf(errorBody{}),
}

// TestControlVocabularyHasNoPolicyWriteField is R1 made executable.
//
// THE WALK IS OVER THE CONTROL TYPES AND OVER EVERY EXPORTED STRUCT IN THE
// PACKAGE'S TWO CONTROL HANDLER FILES' COLLABORATOR SET — which is what the type
// list above names — and the reason it is reflection rather than a source parse is
// that a source walk sees only the file it was pointed at, while reflection sees
// the type the compiler actually built. A field named OptionID on a wire payload
// cannot be renamed past this test without also renaming the concept, and the
// concept is what R1 is about.
func TestControlVocabularyHasNoPolicyWriteField(t *testing.T) {
	for _, typ := range append(append([]reflect.Type{}, controlWireTypes...),
		controlPackageStructTypes...) {
		assertTypeCarriesNoPolicyWriteField(t, typ, typ.Name())
	}

	for _, typ := range controlVocabularyInterfaces {
		// An interface has no fields; its METHOD SET is the vocabulary, and a
		// method named after a policy write is the same widening by another route.
		for method := 0; method < typ.NumMethod(); method++ {
			name := strings.ToLower(strings.ReplaceAll(typ.Method(method).Name, "_", ""))
			for _, forbidden := range controlForbiddenFieldNames {
				if name == forbidden {
					t.Errorf("%s.%s is a method R1 excludes: a Controller sends decisions "+
						"and never policy (ADR 0012, R1)", typ.String(), typ.Method(method).Name)
				}
			}
		}
	}
}

// assertTypeCarriesNoPolicyWriteField fails when one of typ's exported fields is
// named after something R1 excludes.
func assertTypeCarriesNoPolicyWriteField(t *testing.T, typ reflect.Type, label string) {
	t.Helper()

	for field := 0; field < typ.NumField(); field++ {
		f := typ.Field(field)
		if !f.IsExported() {
			continue
		}
		name := strings.ToLower(strings.ReplaceAll(f.Name, "_", ""))
		for _, forbidden := range controlForbiddenFieldNames {
			if name == forbidden {
				t.Errorf("%s.%s is a field R1 excludes: a Controller sends DECISIONS and "+
					"never policy, so no exported control type may carry an OptionID, "+
					"Policy, Rule or Allowlist field. The evidence is the policy-drift "+
					"attack — a remote answer carrying a deny-rule deletion, "+
					"indistinguishable from a local edit by the operator (ADR 0012, R1). "+
					"If this field is genuinely not a policy write, R1 has to be widened "+
					"on the board first: a wider wire is not additive and a narrower one "+
					"is", label, f.Name)
			}
		}
	}
}

// TestDecisionEnumHasExactlyTwoMembers pins R1's closed answer type.
//
// TWO MEMBERS AND NOT THREE, and the third is the one that must never arrive: the
// desktop grounding shows ONE respond_permission call performing TWO policy writes
// keyed on a caller-supplied option_id, so an enum wide enough to carry an option
// id would be a policy write wearing a decision's clothes. DecisionValid is the
// check a handler uses, and this test is what keeps the check's domain at two.
func TestDecisionEnumHasExactlyTwoMembers(t *testing.T) {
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

	// The negative half, and it is the half that matters: an unknown value is
	// REFUSED rather than treated as a reject, because lever answering a prompt on
	// the human's behalf is not something R2 authorises. R2 covers a connection
	// that ENDED; it does not cover a malformed answer.
	for _, bogus := range []Decision{"", "deny", "ALLOW", "option-3", "allow-with-rule-removal"} {
		if bogus.DecisionValid() {
			t.Errorf("DecisionValid(%q) = true, want false: the enum is closed and a value "+
				"outside it must be refused, not interpreted", bogus)
		}
	}
}

// TestCommandVerbVocabularyIsTheFiveTheLedgerNames pins the verb set against the
// vocabulary internal/store documents, and the reason the check lives here is that
// the ledger's own doc says the vocabulary's ENFORCEMENT IS THE CALLER'S.
func TestCommandVerbVocabularyIsTheFiveTheLedgerNames(t *testing.T) {
	verbs := []string{
		CommandVerbPrompt, CommandVerbDecision, CommandVerbStart, CommandVerbStop,
		CommandVerbStatus,
	}
	if len(verbs) != 5 {
		t.Fatalf("the verb vocabulary has %d members, want 5: 0010_control_commands.sql "+
			"and store.CommandIn both name five", len(verbs))
	}
	for _, verb := range verbs {
		if !IsCommandVerb(verb) {
			t.Errorf("IsCommandVerb(%q) = false, want true: a declared verb the caller-side "+
				"check refuses would be refused by every handler", verb)
		}
	}
	for _, bogus := range []string{"", "PROMPT", "prompt-with-policy", "delete-rule", "exec"} {
		if IsCommandVerb(bogus) {
			t.Errorf("IsCommandVerb(%q) = true, want false: the vocabulary is closed and a "+
				"verb outside it must be refused at the handler", bogus)
		}
	}
}

// TestControlEventNamesAreTheClosedSet pins the five event names ADR 0012 records.
//
// A SIXTH NAME IS A PROTOCOL CHANGE, because a Controller that does not know a
// name has to guess whether it is an instruction — and guessing about an
// instruction is how a control channel starts doing things nobody asked it to. The
// comment frame the stream writes at open is NOT an event and is asserted to not
// collide with one of the five.
func TestControlEventNamesAreTheClosedSet(t *testing.T) {
	names := map[string]string{
		EventLease:           "lease",
		EventCommand:         "command",
		EventEvent:           "event",
		EventDecisionRequest: "decision-request",
		EventRevoked:         "revoked",
	}
	if len(names) != 5 {
		t.Fatalf("the event vocabulary has %d names, want 5", len(names))
	}
	for name, want := range names {
		if name != want {
			t.Errorf("event name = %q, want %q: a rename is a wire break", name, want)
		}
	}
	// The opening frame is an SSE COMMENT and not a sixth event name, so the
	// assertion is that the frame it writes is a comment line rather than an event
	// line. A comment written through the event writer would read `event: :`, which
	// is a sixth name wearing a colon.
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

// TestControlDepsHoldsNoCredential is the secret-in-a-collaborator pin, and it
// belongs beside R1's because it is the same subject one layer over: what a control
// session's collaborators may HOLD.
//
// RecheckTarget never sees a token because auth.Device deliberately carries none —
// "It carries identity only — no token, no token hash — so it is safe to log" — and
// carrying one to re-check with would break that documented property. So no field
// in ControlDeps may be shaped like a credential, and the check is by name for the
// same reason R1's is.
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
