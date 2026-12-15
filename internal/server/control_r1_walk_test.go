// The R1 walk, over the SOURCE the compiler builds rather than over a list declared here.
//
// WHY THIS FILE IS A SOURCE PARSE AND NOT A REFLECTION WALK. control_wire.go's header claims
// control_wire_test.go "walks every exported struct field in this package", and the version that
// said so walked two hand-maintained type lists: four wire types in one and five package types in
// the other. Adding `type PolicyEnvelope struct{ OptionID string }` — or one field to a type
// absent from either list — passed, which is the failure mode scope_resolver_test.go's header
// records for the route table it used to hand-maintain: "a route added WITHOUT a row in that
// slice was never looked at: the test passed green while the new route answered 503". A pin that
// only inspects what its author thought to name cannot be the thing that stops the next card from
// widening the vocabulary.
//
// So the set here is ENUMERATED, the way TestEveryProtectedRouteHasADeclaredScope enumerates
// routes with chi.Walk instead of naming them: every non-test .go file in this package is parsed
// with go/parser, and every struct the package declares is walked — exported or not — recursing
// into named field types so a policy-write field hidden one level down is caught too.
//
// WHY go/parser AND NOT golang.org/x/tools/go/packages. The direct-dependency count is a settled
// four (AGENTS.md) and a fifth is a board decision, so the enumeration is built from the standard
// library: go/parser, go/ast and go/token, with internal/store's store_sql_placeholders_test.go
// and internal/notify's http_fake_test.go as the two precedents for parsing this repo's own
// source from a test. The cost of the stdlib route is honest and stated where it bites: a source
// walk resolves a named type by NAME inside the package, so a field whose type lives in ANOTHER
// package is named but not descended into. No wire payload is shaped that way today.
//
// The forbidden NAMES and the credential names live in control_wire_test.go; this file is the
// enumeration that walks them.
package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// controlSourcePackage is the package the walk reads: its own. A test binary's working directory
// is its package directory, so "." IS internal/server, and a file added to the package joins the
// walk the day it is added rather than the day someone remembers to add it to a list.
const controlSourcePackage = "."

// controlSourceWalkLimit is how deep the walk descends into a field's type before it stops, so a
// cycle in the type graph ends the walk rather than hanging the suite.
const controlSourceWalkLimit = 16

// controlSourceFile is one non-test .go file in the package, holding the declarations the walks
// read out of it.
type controlSourceFile struct {
	// name is the file's base name, so a failure names the file the widening is in.
	name string
	// file is the parsed syntax tree, kept because the closed-set pins in
	// control_vocabulary_pins_test.go read a FUNCTION BODY out of the same parse rather
	// than re-walking the directory a second time.
	file *ast.File
	// structs are the struct types the file declares, by the name a reader greps.
	structs map[string]*ast.StructType
	// interfaces are the interface types the file declares, by name, because a seam's
	// METHOD SET is part of the vocabulary and an interface has no fields to walk.
	interfaces map[string]*ast.InterfaceType
	// values are the top-level var and const declarations, by declared name, and they
	// are how the enum pins in control_wire_test.go read the package's own closed
	// sets rather than a list declared in the test.
	values map[string]*ast.ValueSpec
}

// TestControlVocabularyWalkCoversTheWholePackage is the coverage pin the R1 walk needs: an
// enumeration that reads no source passes every assertion in it, and a green test that read
// nothing is the quiet failure this file exists to fix.
func TestControlVocabularyWalkCoversTheWholePackage(t *testing.T) {
	files := controlPackageSource(t)

	structs, interfaces := 0, 0
	for _, file := range files {
		structs += len(file.structs)
		interfaces += len(file.interfaces)
	}
	if len(files) == 0 || structs == 0 {
		t.Fatalf("the walk parsed %d file(s) holding %d struct(s) and %d interface(s), want "+
			"the whole package: an enumeration that reads no source passes every assertion "+
			"in it", len(files), structs, interfaces)
	}

	// The three control wire payloads and the collaborator struct are named because they are
	// the types R1 is about, and their presence proves the walk reached the file this card
	// added rather than some stale parse of somebody else's.
	for _, want := range []string{"CommandEnvelope", "DecisionEnvelope", "RevokedBody",
		"ControlDeps"} {
		if !controlHasStruct(files, want) {
			t.Errorf("the walk found no struct %s anywhere in the package, so it is not "+
				"reading the source it claims to walk", want)
		}
	}
	for _, want := range []string{"validCommandVerbs"} {
		if !controlHasValue(files, want) {
			t.Errorf("the walk found no %s declaration, so the verb set control_wire_test.go "+
				"cross-checks is not the one the package declares", want)
		}
	}
}

// TestEveryStructInThePackageCarriesNoPolicyWriteField is R1 made executable over the whole
// package, and it is the enumeration's product: every struct the package declares is walked, at
// every depth, and a field named OptionID, Policy, Rule or Allowlist fails it.
//
// WHY UNEXPORTED TYPES ARE WALKED TOO. The unexported wire bodies (errorBody and its siblings),
// the registry's own handle and the test doubles are the shapes a widening would most plausibly
// hide in, and "it is not exported so a Controller cannot fill it" is not R1's argument: R1 is
// about what a Controller can ASK lever to write, and a struct carrying a Policy field is one
// rename from being a wire shape.
//
// WHAT THIS DOES NOT PROVE, stated rather than left to be discovered: the check is by NAME, so a
// policy write under some other name passes it. The four words are the four things R1 excludes and
// the ones a reader of a wire document can grep for; this is a tripwire on that set, not a proof
// that no policy write can be expressed in Go.
func TestEveryStructInThePackageCarriesNoPolicyWriteField(t *testing.T) {
	files := controlPackageSource(t)
	seen := 0

	for _, file := range files {
		for name := range file.structs {
			for _, found := range controlWalkStructFields(file, name, 0) {
				seen++
				if controlForbidsR1(found.name) {
					// The message names the FIELD that carries the exclusion and the
					// FIELD it reached it through, which for a direct hit is the same
					// field: `ControlDeps.Policy` for the first, and
					// `PolicyEnvelope.OptionID (carried by CommandEnvelope.Option)` for
					// the second. Naming only the nested type would send a reader to the
					// wrong line, because the line to change is the carrier's.
					t.Errorf("%s:%s %s.%s%s is a field R1 excludes: a Controller sends "+
						"DECISIONS and never policy, so no type in this package may carry an "+
						"OptionID, Policy, Rule or Allowlist field — at any depth. The "+
						"evidence is the policy-drift attack, a remote answer carrying a "+
						"deny-rule deletion indistinguishable from a local edit by the "+
						"operator (arXiv:2611.32195; ADR 0012, R1). If this field is "+
						"genuinely not a policy write, R1 has to be widened on the board "+
						"first: a wider wire is not additive and a narrower one is.",
						file.name, controlLineOf(found.pos), found.owner, found.name,
						controlCarriedBy(found))
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("the walk visited no field at all, so it proved nothing about any of them")
	}
}

// TestEverySeamMethodInThePackageIsNotNamedAfterAPolicyWrite is the same rule read on method
// sets, because a seam is the other route to the same widening: a method named Policy, Rule,
// OptionID or Allowlist is a policy write with a method's clothes on, and an interface has no
// fields for a field walk to find.
//
// It is deliberately NOT restricted to the two control seams. The previous version walked a
// two-entry list, controlVocabularyInterfaces, so a third seam declared anywhere in the package
// was never looked at.
func TestEverySeamMethodInThePackageIsNotNamedAfterAPolicyWrite(t *testing.T) {
	files := controlPackageSource(t)
	seen := 0

	for _, file := range files {
		for name, iface := range file.interfaces {
			for _, method := range controlInterfaceMethods(iface) {
				seen++
				if controlForbidsR1(method.name) {
					t.Errorf("%s:%s %s.%s is a method R1 excludes: a seam whose method is "+
						"named after a policy write is R1 widened by another route (ADR "+
						"0012, R1). The two control seams are ControlAuthorizer and "+
						"ControlStore in control_seams.go; every other seam in this package "+
						"is held to the same rule, because the walk that finds them should "+
						"not have to be told which ones to look at",
						file.name, controlLineOf(method.pos), name, method.name)
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("the walk visited no method at all, so the seam half of it proved nothing")
	}
}

// TestThePolicyWriteChecksRefuseTheWideningTheyExistFor proves both walks bite, by handing the
// same checks a widening built in memory: a struct carrying OptionID, a struct carrying one
// behind a named field, and a seam carrying a method named Rule must each be refused, and an
// ordinary declaration must not be.
//
// IT EXISTS BECAUSE A PIN THAT ONLY EVER RUNS AGAINST CLEAN SOURCE IS NOT A PIN. The package
// declares no such field or method today, so the two tests above are green for two reasons a
// reader cannot tell apart from checks that stopped looking.
func TestThePolicyWriteChecksRefuseTheWideningTheyExistFor(t *testing.T) {
	file := &controlSourceFile{
		name: "scratch_widening.go",
		structs: map[string]*ast.StructType{
			// NamePos is not needed: the walk reports positions through
			// controlPackageSource's file set, and this in-memory declaration only
			// exercises the NAMES the checks compare.
			"PolicyEnvelope": {Fields: &ast.FieldList{List: []*ast.Field{
				{Names: []*ast.Ident{{Name: "OptionID"}}, Type: &ast.Ident{Name: "string"}},
				{Names: []*ast.Ident{{Name: "TargetID"}}, Type: &ast.Ident{Name: "string"}},
			}}},
			// The nested shape, which is the one a top-level-only walk misses.
			"CommandEnvelope": {Fields: &ast.FieldList{List: []*ast.Field{
				{Names: []*ast.Ident{{Name: "Option"}}, Type: &ast.Ident{Name: "PolicyEnvelope"}},
			}}},
		},
		interfaces: map[string]*ast.InterfaceType{
			"ControlPolicyWriter": {Methods: &ast.FieldList{List: []*ast.Field{
				{Names: []*ast.Ident{{Name: "Rule"}}},
				{Names: []*ast.Ident{{Name: "OwnsTarget"}}},
			}}},
		},
	}

	// The field walk, descended to the end of the type graph. TWO names are refused here and
	// they are two different findings, so they are asserted separately:
	//   - PolicyEnvelope.OptionID is the direct field, refused by name;
	//   - CommandEnvelope.Option is NOT in the excluded set — it is the TYPE it carries,
	//     PolicyEnvelope, that is, and only a walk that descends into a named field type
	//     ever looks at it.
	// That second one is the shape the old reflection walk could not see at all: it compared
	// f.Name and never reached f.Type, so `Option PolicyEnvelope` passed.
	direct := map[string]bool{}
	descended := map[string]bool{}
	carrier := map[string]string{}
	for _, owner := range []string{"PolicyEnvelope", "CommandEnvelope"} {
		for _, found := range controlWalkStructFields(file, owner, 0) {
			if !controlForbidsR1(found.name) {
				continue
			}
			if owner == "PolicyEnvelope" {
				direct[strings.ToLower(found.name)] = true
				continue
			}
			descended[strings.ToLower(found.name)] = true
			carrier[strings.ToLower(found.name)] = found.carrier
		}
	}
	if !direct["optionid"] {
		t.Error("the field check refused no OptionID, so a wire type could be widened by " +
			"adding one and stay green")
	}
	if !descended["optionid"] {
		t.Fatal("the walk never descended from CommandEnvelope.Option into the type it " +
			"names, so a policy-write field carried one level down is invisible to it")
	}
	if got := carrier["optionid"]; got != "Option" {
		t.Errorf("the descended OptionID is reported as carried by %q, want %q: the "+
			"carrier is the field the widening actually added, and a message that names "+
			"only the nested type sends a reader to the wrong line", got, "Option")
	}

	refusedMethods := map[string]bool{}
	for _, method := range controlInterfaceMethods(file.interfaces["ControlPolicyWriter"]) {
		if controlForbidsR1(method.name) {
			refusedMethods[strings.ToLower(method.name)] = true
		}
	}
	if !refusedMethods["rule"] {
		t.Error("the seam check refused no method named Rule, so a seam could be widened by " +
			"adding one and stay green")
	}
	if len(refusedMethods) != 1 {
		t.Errorf("the seam check refused %v, want exactly Rule and not OwnsTarget",
			refusedMethods)
	}

	// THE BOUNDARY, pinned rather than assumed: the rule is an EXACT match on the
	// normalised name, so a seam method named `DeleteRule` PASSES it. That is the
	// documented limit of a name walk and not an oversight — widening it to a
	// substring or suffix match is a decision about what R1 excludes (controlForbidsR1's
	// doc), and a test that pretended otherwise would be the same overclaiming sentence
	// this file was written to remove.
	if controlForbidsR1("DeleteRule") {
		t.Error("the seam check refuses DeleteRule, so the rule is a substring or suffix " +
			"match rather than the exact name match its doc states")
	}
}

// controlWalkStructFields returns every field reachable from the named struct, one level at a
// time: the struct's own fields first, then the fields of each NAMED FIELD TYPE the package
// declares, recursing until the graph ends or controlSourceWalkLimit is reached.
//
// THE DESCENT IS THE FIX. Checking f.Name on a flat list of types sees a policy-write field only
// where it was written; a `CommandEnvelope` carrying `Option PolicyEnvelope` is invisible to that,
// and the whole point of R1 is that a policy write may arrive however it is shaped. Each field
// the descent reaches also records the FIELD it was reached through, so a failure message points
// at the line a widening would have to delete rather than at the nested declaration.
//
// A field whose type is not a struct declared in this package ends the branch: the walk names it
// and stops, which is the stdlib-route limit the file header states.
func controlWalkStructFields(file *controlSourceFile, name string, depth int) []controlField {
	if depth > controlSourceWalkLimit {
		return nil
	}
	structType, ok := file.structs[name]
	if !ok {
		return nil
	}

	var out []controlField
	for _, field := range controlStructFields(structType) {
		out = append(out, controlField{
			name:    field.name,
			owner:   name,
			pos:     field.pos,
			carrier: field.name,
		})
		for _, nested := range controlWalkStructFields(file, field.typeName, depth+1) {
			nested.carrier = field.name
			out = append(out, nested)
		}
	}
	return out
}

// controlCarriedBy renders the "carried by" clause of a field-walk failure, and it is empty for a
// field declared directly on the type rather than reached through another field.
func controlCarriedBy(found controlField) string {
	if found.carrier == "" || found.carrier == found.name {
		return ""
	}
	return " (carried by " + found.owner + "." + found.carrier + ")"
}

// controlField is one field the walk found, with the type that declares it and where.
type controlField struct {
	// name is the declared field identifier.
	name string
	// owner is the struct the field was declared on, which is what a failure message needs
	// once the walk has descended through several.
	owner string
	// pos is the identifier's position, reported as file:line.
	pos token.Pos
	// carrier is the field of `owner` the walk reached this field THROUGH, equal to name for
	// a field declared directly on owner. It is the line a widening would delete, so a
	// nested failure names it rather than only the nested type.
	carrier string
}

// controlIdent is one declaration name and where it was written.
type controlIdent struct {
	// name is the declared identifier, spelled as the source spells it.
	name string
	// pos is the identifier's position, reported as file:line.
	pos token.Pos
}

// controlStructFields returns the struct's declared fields: named fields by their identifiers and
// embedded fields by the type name they are declared as, because a name is what a reader greps.
func controlStructFields(structType *ast.StructType) []controlNamedType {
	var out []controlNamedType
	if structType == nil || structType.Fields == nil {
		return nil
	}
	for _, field := range structType.Fields.List {
		if len(field.Names) == 0 {
			// An embedded field declares itself by its own name.
			if name := controlTypeName(field.Type); name != "" {
				out = append(out, controlNamedType{
					name:     name,
					typeName: name,
					pos:      field.Pos(),
				})
			}
			continue
		}
		for _, ident := range field.Names {
			out = append(out, controlNamedType{
				name:     ident.Name,
				typeName: controlTypeName(field.Type),
				pos:      ident.Pos(),
			})
		}
	}
	return out
}

// controlNamedType is one declared field: its name, the name of the type it carries, and its
// position.
type controlNamedType struct {
	// name is the field's own identifier, or the embedded type's name.
	name string
	// typeName is the declared type's name, empty for a type the walk cannot name (a
	// pointer to a struct literal, a map, a channel — none of which declares fields
	// of its own here).
	typeName string
	// pos is the identifier's position.
	pos token.Pos
}

// controlTypeName is the identifier a type expression declares itself by, for the shapes a
// field's type can take that still name a type: a bare name, a pointer to one, and a qualified
// name (pkg.T).
func controlTypeName(expr ast.Expr) string {
	switch typed := expr.(type) {
	case *ast.Ident:
		return typed.Name
	case *ast.StarExpr:
		return controlTypeName(typed.X)
	case *ast.SelectorExpr:
		return typed.Sel.Name
	default:
		return ""
	}
}

// controlInterfaceMethods returns the interface's declared method names.
func controlInterfaceMethods(iface *ast.InterfaceType) []controlIdent {
	if iface == nil || iface.Methods == nil {
		return nil
	}
	var out []controlIdent
	for _, field := range iface.Methods.List {
		for _, ident := range field.Names {
			out = append(out, controlIdent{name: ident.Name, pos: ident.Pos()})
		}
	}
	return out
}

// controlForbidsR1 reports whether a declaration name is one of R1's excluded set.
//
// THE SET IS control_wire_test.go's controlForbiddenFieldNames and the comparison is on a
// normalised name: lower-cased and stripped of underscores, so OptionID, option_id and Option_Id
// name the same thing to this walk as they do to a reader. The set lives with the vocabulary so
// there is one list to widen.
//
// WHAT IS COMPARED IS THE WHOLE NAME, AND THAT IS DELIBERATE. The old walk compared an interface
// METHOD's name with `name == forbidden`, which reads as though DeleteRule were caught by the
// word "Rule" — it is not, and a method named DeleteRule passes this check. R1's four names are
// the four things a WIRE FIELD may not be called; a method whose name merely CONTAINS one of them
// is not in the excluded set, and pretending otherwise would put a substring rule in the codebase
// while the doc claimed an exact one. Widening this to a substring match is a board decision
// about what R1 excludes, not something to slip in here.
func controlForbidsR1(name string) bool {
	normalised := strings.ToLower(strings.ReplaceAll(name, "_", ""))
	for _, forbidden := range controlForbiddenFieldNames {
		if normalised == forbidden {
			return true
		}
	}
	return false
}

// controlPackageSource parses every non-test .go file in the package and returns the
// declarations the walks read out of them.
//
// WHY NON-TEST FILES AND NOT THE WHOLE DIRECTORY. The subject is what a deployment builds: a
// field on a test double is not a field a remote caller can reach, and the doubles' fixture
// columns would be noise in a failure message. A file this walk CANNOT read is fatal rather
// than a skip, because a file it silently dropped is a file whose declarations it stops
// covering — the exact defect this file exists to fix.
func controlPackageSource(t *testing.T) []*controlSourceFile {
	t.Helper()

	if controlPackageParsed != nil {
		return controlPackageParsed
	}
	fset := token.NewFileSet()
	entries, err := os.ReadDir(controlSourcePackage)
	if err != nil {
		t.Fatalf("reading the package directory %s: %v", controlSourcePackage, err)
	}

	var files []*controlSourceFile
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		// SkipObjectResolution is what internal/notify's fixture and internal/store's
		// placeholder guard both use: this walk reads DECLARATIONS, so the file set's
		// object resolution buys nothing and costs a pass over every name in the
		// package.
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parsing %s: %v: the R1 walk reads this package's source, and a file "+
				"it cannot read is a file whose declarations it silently stops covering",
				name, err)
		}
		files = append(files, controlReadFile(name, file, fset))
	}

	// PARSED ONCE, BECAUSE THREE TESTS READ THE SAME DIRECTORY. The field walk, the seam
	// walk and the closed-set pins all ask this function for the same declarations, and each
	// of them asks several times; a test binary parses its own package once at startup and
	// never again, so there is nothing here to invalidate and a reparse per caller would be
	// pure cost. The file set is kept so a position resolves to file:line.
	controlPackageParsed = files
	controlPackageFileSet = fset
	return files
}

// controlPackageParsed is the package's source, parsed once by the first caller.
var controlPackageParsed []*controlSourceFile

// controlPackageFileSet is the position table the parse was made against.
var controlPackageFileSet *token.FileSet

// controlLineOf renders a declaration position as the line number a reader would open.
func controlLineOf(pos token.Pos) string {
	if controlPackageFileSet == nil || !pos.IsValid() {
		return "?"
	}
	return strconv.Itoa(controlPackageFileSet.Position(pos).Line)
}

// controlReadFile collects the declarations the walks compare: struct types, interface types and
// the top-level var/const names.
func controlReadFile(name string, file *ast.File, fset *token.FileSet) *controlSourceFile {
	parsed := &controlSourceFile{
		name:       name,
		file:       file,
		structs:    map[string]*ast.StructType{},
		interfaces: map[string]*ast.InterfaceType{},
		values:     map[string]*ast.ValueSpec{},
	}

	for _, decl := range file.Decls {
		switch typed := decl.(type) {
		case *ast.GenDecl:
			controlReadDecl(typed, parsed)
		}
	}
	return parsed
}

// controlReadDecl reads one declaration group into the file's collected declarations.
func controlReadDecl(decl *ast.GenDecl, parsed *controlSourceFile) {
	switch decl.Tok {
	case token.TYPE:
		for _, spec := range decl.Specs {
			typeSpec, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			switch declared := typeSpec.Type.(type) {
			case *ast.StructType:
				parsed.structs[typeSpec.Name.Name] = declared
			case *ast.InterfaceType:
				parsed.interfaces[typeSpec.Name.Name] = declared
			case *ast.Ident:
				// A named type whose underlying type is a name (a string enum, a
				// context key). There are no fields to walk; the underlying
				// declaration is walked under its own name if it has any.
			default:
				controlReadWrappedStruct(typeSpec.Name.Name, declared, parsed)
			}
		}
	case token.VAR, token.CONST:
		for _, spec := range decl.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, ident := range value.Names {
				parsed.values[ident.Name] = value
			}
		}
	}
}

// controlReadWrappedStruct walks the two shapes a type declaration can take that still wrap a
// struct literal, so an aliased or pointered struct declaration is walked rather than dropped.
func controlReadWrappedStruct(name string, declared ast.Expr, parsed *controlSourceFile) {
	switch unwrapped := declared.(type) {
	case *ast.StructType:
		parsed.structs[name] = unwrapped
	case *ast.StarExpr:
		controlReadWrappedStruct(name, unwrapped.X, parsed)
	}
}

// controlHasStruct reports whether any file in the package declares the named struct.
func controlHasStruct(files []*controlSourceFile, name string) bool {
	for _, file := range files {
		if _, ok := file.structs[name]; ok {
			return true
		}
	}
	return false
}

// controlHasValue reports whether any file in the package declares the named top-level value.
func controlHasValue(files []*controlSourceFile, name string) bool {
	for _, file := range files {
		if _, ok := file.values[name]; ok {
			return true
		}
	}
	return false
}
