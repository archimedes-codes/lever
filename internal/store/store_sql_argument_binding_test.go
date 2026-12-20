// Every INSERT's column list must receive its bound arguments IN COLUMN ORDER.
//
// WHY THIS FILE EXISTS. insertCodeSQL bound `scope` into `expires_at`'s slot and
// `expiresAt` into `scope`'s slot, so the mint handed PostgreSQL the STRING
// "lever:device" for a `timestamptz`. Every mint in the tree failed — the ~25
// integration tests across internal/store and cmd/lever that mint a pairing code —
// with
//
//	store: insert pairing code: ERROR: invalid input syntax for type
//	timestamp with time zone: "lever:device" (SQLSTATE 22007)
//
// and NOT ONE TEST IN THE UNTAGGED SUITE COULD HAVE SEEN IT. Two reasons, both
// structural rather than accidental. store_sql_placeholders_test.go guards the
// statement's TEXT and says so itself: it checks that the placeholder NUMBERS are
// contiguous and, in its own words, "does not check argument COUNT". The count was
// right here — five columns, five arguments — so even that check would have passed;
// what was wrong is WHICH argument sits in which slot, and that is a property of a
// CALL SITE that no statement-text test can see. And TestInsertPairingCodeBindsUserIDFirst,
// the tree's only real ORDER proof, is integration-tagged, so it never ran outside CI.
//
// THE CHECK IS AN AST WALK OVER CALL SITES, so it needs no database and runs in the
// default suite. It parses the package's non-test .go files twice: once with go/parser
// to find every method call that hands a SQL constant an argument list, and once with
// go/types to ask what kind each of those arguments actually is.
//
// WHAT IT ASSERTS, stated narrowly because the wide version would be a lie.
//
//  1. A statement whose highest $N placeholder is N must be handed exactly N
//     arguments at its call site, even when SQL expressions occupy other columns.
//     insertCodeSQL PASSES this arm even
//     transposed, because its count was correct — so this arm is a cheap net, not the
//     point of the file.
//  2. An argument whose static Go type is a time.Time must sit in a timestamp column,
//     and an argument that is a Go string must not. THE TRANSPOSITION FAILS THIS ARM
//     AND THIS ARM ALONE, which is why the file exists.
//
// WHY THE TYPES COME FROM go/types RATHER THAN FROM SPELLING. go/types resolves
// `toNullableText(userID)`, a struct field like `in.UserID`, and a `time.Time` parameter
// to their real static types, so the guard does not have to guess from an expression's
// shape. What it still cannot resolve — anything whose type is `any` — claims no
// constraint, and that is the honest answer: pgx's codec for a time.Time argument is a
// timestamp codec and PostgreSQL refuses that codec for any other column type, so a
// time.Time is exactly the value that cannot be transposed with a string and survive.
//
// WHERE THE COLUMN TYPES COME FROM. migrations/*.sql is go:embed-ed into this package,
// so the guard reads the DDL rather than restating it: every column declared
// `timestamptz` is a column an argument must not be a string into. A hand-maintained
// map of timestamp names would be the same "registry a new statement can be forgotten
// in" that store_sql_placeholders_test.go's header argues against.
//
// That is sufficient for the bug that shipped without reconstructing the whole schema:
// expires_at is a `timestamptz` (0001_init.sql), it is the column scope was transposed
// with, and no string argument can be bound there. What the guard does NOT do is resolve
// TEXT columns' nullability or length, or read an ALTER TABLE's effect on a column a
// CREATE TABLE never named — those would need the schema assembled, and the failure
// mode they would catch is not the one this file was written for.
//
// WHAT IT CANNOT SEE, all four of which are why the integration suite still runs and
// must not be described as redundant by this file's existence.
//
//   - TWO ADJACENT COLUMNS OF THE SAME KIND. code_hash and device_name are both text,
//     so a swap between them type-checks here and fails only at the user_id foreign
//     key. That arm belongs to TestInsertPairingCodeBindsUserIDFirst.
//   - AN ARGUMENT WHOSE TYPE IS `any`. toNullableText(userID) returns any, so no kind
//     is claimed for it; a text column mis-bound with one of those is invisible here.
//   - A statement built by concatenation, reached through a helper, or declared in
//     another package. Only a `const NAME = "literal"` passed directly as the call's
//     SQL argument is resolved; everything else is skipped rather than guessed at.
//   - THE SERVER'S OWN VIEW. This is a proxy check over Go source. It narrows the
//     window; it does not replace the statement reaching a real PostgreSQL.
//
// It is a separate file from store_sql_placeholders_test.go rather than a second test in
// it: that file's subject is the numbering of placeholders inside a statement, this one's
// is the pairing of arguments to columns at a call site. Two subjects, two files, per
// AGENTS.md.
//
// This file's subject is the package's call sites rather than one production file, which
// is the same departure from "tests mirror their production file" the contiguity guard
// makes, for the same reason: naming one file would imply it was about that file.

package store

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// migrationFiles is where the schema's column types live, and the guard reads them
// rather than restating them.
const migrationFiles = "migrations"

// timestampColumns reads migrations/*.sql and returns every column declared
// `timestamptz`. THE SCHEMA IS AUTHORITATIVE AND A RESTATED LIST IS A LIE WAITING TO
// ROT: a hand-maintained map of timestamps is the same "registry a new statement can be
// forgotten in" store_sql_placeholders_test.go's header argues against, so this one is
// derived from the DDL that actually creates the columns. migrations/ is go:embed-ed
// into the package, so reading it needs no database and no new dependency.
//
// `expires_at` is a `timestamptz` (0001_init.sql) and is the column insertCodeSQL was
// transposed with, so this is the set the bug that shipped turns on.
//
// WHAT IT PARSES IS DELIBERATELY NARROW: one line at a time, a `name type` pair whose
// type is `timestamptz`, inside a CREATE TABLE block. A line that is a comment, or that
// declares anything else, contributes nothing — which fails SAFE for this guard,
// because a missing timestamp column means fewer constraints are claimed and a statement
// the guard would have passed anyway.
func timestampColumns(t *testing.T) map[string]bool {
	t.Helper()

	entries, err := os.ReadDir(filepath.Join(".", migrationFiles))
	if err != nil {
		t.Fatalf("reading the migration directory: %v", err)
	}

	out := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(migrationFiles, entry.Name()))
		if err != nil {
			t.Fatalf("reading %s: %v", entry.Name(), err)
		}
		inTable := false
		for line := range strings.SplitSeq(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			upper := strings.ToUpper(trimmed)
			if strings.HasPrefix(upper, "CREATE TABLE") {
				inTable = true
				continue
			}
			if !inTable {
				continue
			}
			if strings.HasPrefix(trimmed, ");") || trimmed == ")" {
				inTable = false
				continue
			}
			if trimmed == "" || strings.HasPrefix(trimmed, "--") {
				continue
			}
			name, rest, found := strings.Cut(trimmed, " ")
			if !found {
				continue
			}
			rest = strings.TrimSpace(rest)
			if kind, _, _ := strings.Cut(rest, " "); strings.EqualFold(kind, "timestamptz") {
				out[name] = true
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("the migrations declared no timestamptz column, so the guard proved nothing")
	}
	return out
}

// boundArgument is one argument a call passed after the SQL statement.
type boundArgument struct {
	text string // the expression, rendered, for the failure message
	kind string // "time", "text", or "" when no constraint is claimed
}

// insertSite is one call that hands a statement's column list an argument list.
type insertSite struct {
	stmt   string // the SQL constant's name
	sql    string // the statement's text, so pairs() can read its placeholders
	file   string
	line   int
	column []string // the column list, in order
	// bound is the highest $N in the VALUES clause. It is NOT len(column): a
	// column may be written with a SQL expression rather than a placeholder, and
	// the count arm compares against this.
	bound int
	args  []boundArgument
}

// TestInsertStatementsBindArgumentsToTheirOwnColumns is the guard named in the file
// header.
func TestInsertStatementsBindArgumentsToTheirOwnColumns(t *testing.T) {
	timestamps := timestampColumns(t)
	sites := insertCallSites(t)
	if len(sites) == 0 {
		t.Fatal("found no INSERT call sites, so this test proved nothing")
	}

	checked := 0
	for _, s := range sites {
		if len(s.column) == 0 {
			continue // no column list to line arguments up against
		}
		checked++

		// THE COUNT IS TAKEN AGAINST THE HIGHEST PLACEHOLDER NUMBER, NOT AGAINST THE
		// COLUMN LIST. Those two are not the same number, and pretending they are produces
		// six false positives in this package alone: deviceSQL generates its id with
		// gen_random_uuid()::text, firstPushSQL writes `1, now()` for version and
		// updated_at, and upsertUserSQL generates the user's id. Each names a column
		// with no argument, correctly. Comparing the highest placeholder number to
		// the argument count keeps the arm meaningful — an argument with no column, or a
		// bound column with no argument — without inventing a failure where the statement
		// is right.
		if s.bound != len(s.args) {
			t.Errorf("%s binds %d placeholders but its call site in %s:%d passes %d arguments. "+
				"pgx binds an argument to a placeholder by ORDER, so a count mismatch either "+
				"fails at Bind time or leaves a placeholder unbound.\nplaceholders: %d\narguments: %s",
				s.stmt, s.bound, s.file, s.line, len(s.args),
				s.bound, s.argTexts())
			continue
		}

		// THE PAIRING IS PLACEHOLDER-TO-COLUMN, NOT ARGUMENT-TO-COLUMN. Those differ
		// whenever a column is written with a SQL expression rather than a placeholder,
		// and the difference is an off-by-N that would either panic or, worse, compare
		// the right kind against the wrong column. deviceSQL is the case in this
		// package: `id` takes gen_random_uuid()::text, so $1 is `name` and not `id`.
		// The VALUES entry identifies its column; $N identifies its argument. Those are
		// separate indexes, and this walk trusts both rather than conflating them.
		for _, pair := range s.pairs() {
			arg := pair.arg
			if arg.kind == "" {
				continue // an untyped-as-far-as-this-walk-is-concerned argument
			}
			wantTime := timestamps[pair.column]
			if (arg.kind == "time") == wantTime {
				continue
			}
			why := "a Go time.Time cannot be bound to a text column"
			if wantTime {
				why = "a Go string cannot be bound to a timestamp column"
			}
			t.Errorf("%s binds the %s argument %s into the %s column via $%d, and %s. "+
				"The types come from go/types and the column types from migrations/, so this "+
				"is not a style complaint: PostgreSQL refuses a codec that does not match its "+
				"column type and the statement fails at RUNTIME with SQLSTATE 22007 — which is "+
				"how insertCodeSQL bound the scope string into expires_at and every mint in the "+
				"tree failed, invisible to every no-database test in it.\nstatement: %s\ncolumns:   %v\narguments: %s",
				s.stmt, arg.kind, arg.text, pair.column, pair.number, why, s.stmt,
				s.column, s.argTexts())
		}
	}

	if checked == 0 {
		t.Fatal("no site with a resolvable column list was checked, so the rule was never exercised")
	}
}

// columnPair is one column, the placeholder that feeds it, and the argument bound there.
type columnPair struct {
	column string
	number int // the $N
	arg    boundArgument
}

// pairs lines each plain $N value entry up with its column and argument. A
// placeholder's NUMBER is its argument index, not its column index:
// INSERT ... VALUES (gen_random_uuid()::text, $1, ...) has five columns but only
// four bound arguments, and $1 feeds name, not id. Complex value expressions are
// skipped rather than guessed at; the count arm still checks their arity.
func (s insertSite) pairs() []columnPair {
	bindings := insertValueBindings(s.sql, len(s.column))
	out := make([]columnPair, 0, len(bindings))
	for _, binding := range bindings {
		if binding.number < 1 || binding.number > len(s.args) {
			continue
		}
		out = append(out, columnPair{
			column: s.column[binding.column],
			number: binding.number,
			arg:    s.args[binding.number-1],
		})
	}
	return out
}

type valueBinding struct {
	column int // zero-based index in the INSERT's column list
	number int // the $N, and therefore the argument's one-based index
}

// insertValueBindings returns the plain $N entries in an INSERT's VALUES clause.
// It returns nil when the statement shape is not understood, so the caller checks
// nothing for that statement instead of inventing a pairing.
func insertValueBindings(sql string, columnCount int) []valueBinding {
	upper := strings.ToUpper(sql)
	values := strings.Index(upper, "VALUES")
	if values < 0 {
		return nil
	}
	start := values + len("VALUES")
	for start < len(sql) && strings.ContainsRune(" \t\r\n", rune(sql[start])) {
		start++
	}
	if start >= len(sql) || sql[start] != '(' {
		return nil
	}
	entries, ok := sqlValueEntries(sql, start)
	if !ok || len(entries) != columnCount {
		return nil
	}

	var out []valueBinding
	for column, entry := range entries {
		entry = strings.TrimSpace(entry)
		match := placeholderRE.FindStringSubmatch(entry)
		if match == nil || match[0] != entry {
			continue // a SQL expression, including one containing a placeholder
		}
		number, err := strconv.Atoi(match[1])
		if err != nil || number < 1 {
			continue
		}
		out = append(out, valueBinding{column: column, number: number})
	}
	return out
}

// sqlValueEntries splits the parenthesised VALUES list at top-level commas.
// Parentheses, quoted strings and SQL comments are respected; an unsupported or
// unterminated shape returns false rather than a partial parse.
func sqlValueEntries(sql string, open int) ([]string, bool) {
	entries := []string{}
	start, depth := open+1, 0
	var quote byte
	lineComment, blockComment := false, false
	for i := open + 1; i < len(sql); i++ {
		c := sql[i]
		if lineComment {
			if c == '\n' {
				lineComment = false
			}
			continue
		}
		if blockComment {
			if c == '*' && i+1 < len(sql) && sql[i+1] == '/' {
				blockComment = false
				i++
			}
			continue
		}
		if quote != 0 {
			if c == quote {
				if i+1 < len(sql) && sql[i+1] == quote {
					i++ // doubled quote inside a SQL string or identifier
				} else {
					quote = 0
				}
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '-':
			if i+1 < len(sql) && sql[i+1] == '-' {
				lineComment = true
				i++
			}
		case '/':
			if i+1 < len(sql) && sql[i+1] == '*' {
				blockComment = true
				i++
			}
		case '(':
			depth++
		case ')':
			if depth == 0 {
				entries = append(entries, sql[start:i])
				return entries, true
			}
			depth--
		case ',':
			if depth == 0 {
				entries = append(entries, sql[start:i])
				start = i + 1
			}
		}
	}
	return nil, false
}

// argTexts renders the argument list for a failure message.
func (s insertSite) argTexts() string {
	parts := make([]string, len(s.args))
	for i, a := range s.args {
		if a.kind == "" {
			parts[i] = a.text + " (?)"
			continue
		}
		parts[i] = a.text + " (" + a.kind + ")"
	}
	return strings.Join(parts, ", ")
}

// insertCallSites parses this package's non-test .go files and returns every method
// call on a pgx pool, transaction or connection whose first argument is a SQL constant
// naming an INSERT, paired with that constant's column list and the resolved kinds of
// its remaining arguments.
func insertCallSites(t *testing.T) []insertSite {
	t.Helper()

	dir := "." // the package directory is the test's working directory
	entries, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatalf("globbing the package directory: %v", err)
	}

	fset := token.NewFileSet()
	files := make([]*ast.File, 0, len(entries))
	sqlByText := map[string]string{} // statement name -> SQL text

	for _, path := range entries {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		// NO parser.ParseComments HERE, and that omission is load-bearing rather
		// than an economy. These files are type-checked below, and the checker keys
		// its results on the *ast.Ident and *ast.CallExpr POINTERS it was handed. A
		// second parse of the same path yields a second set of pointers, so every
		// info.Uses and info.Types lookup on this walk would silently miss and the
		// guard would find no call sites at all — an empty result that looks like
		// "nothing to check" rather than like the failure it is.
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		files = append(files, f)

		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, value := range vs.Values {
					lit, ok := value.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING || i >= len(vs.Names) {
						continue
					}
					text, err := strconv.Unquote(lit.Value)
					if err != nil {
						continue
					}
					sqlByText[vs.Names[i].Name] = text
				}
			}
		}
	}

	// Errors are collected and ignored: an identifier this walk cannot resolve leaves
	// that argument untyped, which the pairing loop already treats as "no
	// constraint". Refusing to run on an unresolvable package would make the guard
	// fail for reasons that have nothing to do with argument order.
	//
	// The importer is the one that reads from source, so the checker needs no built or
	// cached package archive and the guard stays a pure-source walk.
	conf := types.Config{
		Importer: importer.ForCompiler(fset, "source", nil),
		Error:    func(error) {},
	}
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Defs:  map[*ast.Ident]types.Object{},
		Uses:  map[*ast.Ident]types.Object{},
	}
	if _, err := conf.Check("store", fset, files, info); err != nil {
		t.Fatalf("type-checking the package: %v", err)
	}

	var out []insertSite
	for _, f := range files {
		path := fset.Position(f.Pos()).Filename
		name := filepath.Base(path)
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			// THREE arguments minimum: ctx, the statement, and at least one bound
			// value. A statement with no bound values has nothing to pair against the
			// column list and is skipped.
			if !ok || len(call.Args) < 3 || !executesStatement(info, call.Fun) {
				return true
			}
			// THE ARGUMENT OFFSET IS ctx, THE STATEMENT, THEN THE VALUES. A pgx call is
			// `Exec(ctx, stmt, value…)` and `QueryRow(ctx, stmt, value…)`, so the bound
			// arguments start at index 2.
			// Reading them from index 1 pairs the first bound column with the context
			// and shifts every later column by one — which is the very transposition
			// this file exists to catch, reproduced inside the detector.
			stmtName, ok := constNameOf(info, call.Args[1])
			if !ok {
				return true
			}
			sql, ok := sqlByText[stmtName]
			if !ok || !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(sql)), "INSERT ") {
				return true
			}
			columns := insertColumnList(sql)
			if len(columns) == 0 {
				return true
			}
			bound := 0
			for _, number := range boundPlaceholders(sql) {
				if number > bound {
					bound = number
				}
			}
			if bound == 0 {
				return true // nothing is bound, so there is nothing to pair
			}

			args := make([]boundArgument, 0, len(call.Args)-2)
			for _, arg := range call.Args[2:] {
				args = append(args, boundArgument{
					text: renderExpr(info, arg),
					kind: argKind(info, arg),
				})
			}
			out = append(out, insertSite{
				stmt:   stmtName,
				sql:    sql,
				file:   name,
				line:   fset.Position(call.Lparen).Line,
				column: columns,
				bound:  bound,
				args:   args,
			})
			return true
		})
	}
	return out
}

// executesStatement reports whether a callee is one of pgx's statement-executing
// methods — Exec, Query or QueryRow — by reading the RESOLVED signature of its
// receiver rather than the receiver's spelling. That matters: a bare `pool.Exec(…)`
// makes the call's Fun a two-part selector whose X is an identifier, and a name-based
// guess about the receiver type is exactly the kind of proxy this file exists to
// avoid. The check that survives both shapes is the one pgx itself publishes: the
// receiver must be a pgxpool.Pool, a pgx.Tx or a pgx.Conn, and all three declare these
// three methods with a context.Context first and a string query second.
func executesStatement(info *types.Info, fun ast.Expr) bool {
	// A nil Fun is a real node this walk meets, not a hypothetical: an ast.CallExpr
	// whose Fun is nil arises inside a COMPOSITE LITERAL, where the type is the Fun and
	// the element list is the Args (map keys are CallExprs with a nil Fun). Reading
	// Fun.Sel on one panics, and a panic in a guard reads as a crash rather than as
	// the miss it is.
	if fun == nil {
		return false
	}
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "Exec", "Query", "QueryRow":
	default:
		return false
	}

	tv, ok := info.Types[fun]
	if !ok {
		return false
	}
	sig, ok := tv.Type.(*types.Signature)
	if !ok || sig.Params() == nil || sig.Params().Len() < 2 {
		return false
	}
	// The first parameter must be an interface — every pgx method takes a
	// context.Context. It is a *types.Named whose UNDERLYING type is the interface, so
	// asserting on the named type is always false and rejects every call site in the
	// package; the check has to go through Underlying.
	if _, ok := sig.Params().At(0).Type().Underlying().(*types.Interface); !ok {
		return false // not a context.Context
	}
	basic, ok := sig.Params().At(1).Type().(*types.Basic)
	// The second parameter is the SQL text, so its Kind must be String.
	return ok && basic.Kind() == types.String
}

// constNameOf reports the name of a constant a call passed as its SQL argument. The
// argument is an IDENTIFIER, not a string literal — `p.pool.Exec(ctx, insertCodeSQL,
// …)` — so the name comes from the resolved object, and a statement built by anything
// else (a concatenation, a helper's return, a variable) is not resolvable here and is
// skipped rather than guessed at.
func constNameOf(info *types.Info, arg ast.Expr) (string, bool) {
	ident, ok := unwrapParens(arg).(*ast.Ident)
	if !ok {
		return "", false
	}
	obj, ok := info.Uses[ident]
	if !ok || obj == nil {
		return "", false
	}
	return obj.Name(), true
}

// insertColumnList returns the parenthesised column list of an INSERT's head, or nil
// when the statement has none (`INSERT INTO t DEFAULT VALUES`) or a compound
// expression the walk will not read as a plain list of names.
// boundPlaceholders returns the $N numbers in an INSERT's VALUES clause, in the order
// they appear and de-duplicated.
//
// THE VALUES CLAUSE AND NOT THE WHOLE STATEMENT, because an upsert's DO UPDATE arm
// repeats placeholders (`SET next_ver = sync_record_versions.next_ver + $2`) and counting
// those would inflate the number the count arm compares against. The VALUES clause is
// also the only part that says which ARGUMENT goes in which slot, which is the question
// this file asks.
func boundPlaceholders(sql string) []int {
	upper := strings.ToUpper(sql)
	start := strings.Index(upper, "VALUES ")
	if start < 0 {
		return nil
	}
	end := len(sql)
	for _, kw := range []string{"ON CONFLICT", "RETURNING", "WHERE"} {
		if i := strings.Index(upper[start:], kw); i > 0 && start+i < end {
			end = start + i
		}
	}

	seen := map[int]bool{}
	out := []int{}
	for _, m := range placeholderRE.FindAllStringSubmatch(sql[start:end], -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 1 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

func insertColumnList(sql string) []string {
	upper := strings.ToUpper(sql)
	into := strings.Index(upper, "INTO ")
	values := strings.Index(upper, "VALUES ")
	if into < 0 || values < 0 || values < into {
		return nil
	}
	open := strings.Index(sql[into:values], "(")
	if open < 0 {
		return nil
	}
	open += into
	closing := strings.Index(sql[open:values], ")")
	if closing < 0 {
		return nil
	}
	closing += open

	body := strings.TrimSpace(sql[open+1 : closing])
	if body == "" {
		return nil
	}
	parts := strings.Split(body, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		name := strings.TrimSpace(p)
		if name == "" || strings.ContainsAny(name, "( \t\n") {
			return nil // an expression or a qualified name: not a plain column list
		}
		out = append(out, name)
	}
	return out
}

// argKind classifies an argument's STATIC type: "time" for a time.Time, "text" for a
// Go string, "" when the type is unknown or is neither.
func argKind(info *types.Info, arg ast.Expr) string {
	tv, ok := info.Types[unwrapParens(arg)]
	if !ok {
		return ""
	}
	switch declared := tv.Type.(type) {
	case *types.Basic:
		if declared.Kind() == types.String {
			return "text"
		}
	case *types.Named:
		if declared.Obj().Pkg() != nil &&
			declared.Obj().Pkg().Name() == "time" &&
			declared.Obj().Name() == "Time" {
			return "time"
		}
	}
	return ""
}

// unwrapParens strips redundant parentheses.
func unwrapParens(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

// renderExpr renders an argument expression back to source, good enough for a message.
// A call's own argument list is elided so the message cannot carry a credential.
func renderExpr(info *types.Info, e ast.Expr) string {
	switch n := unwrapParens(e).(type) {
	case *ast.Ident:
		return n.Name
	case *ast.SelectorExpr:
		return renderExpr(info, n.X) + "." + n.Sel.Name
	case *ast.BasicLit:
		if n.Kind == token.STRING {
			return `""` // never echo a literal: a code hash or a scope is not worth printing
		}
		return n.Value
	case *ast.CallExpr:
		return renderExpr(info, n.Fun) + "(…)"
	case *ast.CompositeLit:
		return renderExpr(info, n.Type) + "{…}"
	case *ast.UnaryExpr:
		return n.Op.String() + renderExpr(info, n.X)
	}
	return "expr"
}
