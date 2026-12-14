// Every SQL statement in this package must number its placeholders $1..$N with no gap.
//
// WHY THIS IS A TEST AND NOT A REVIEW. rescheduleNotificationSQL shipped as $1/$3/$4
// — the numbering of a five-argument draft, kept after `attempts` was dropped from its
// SET list. pgx binds positional arguments by ORDER, so the third argument became $3
// and PostgreSQL was asked to type a $2 that no caller could ever supply, and refused
// the statement with SQLSTATE 42P18 ("could not determine data type of parameter $2").
//
// WHAT THAT COST, stated precisely, because the obvious version overstates it and this
// file is where the precise version belongs. EVERY reschedule failed, so the retry
// POLICY — QueueMaxAttempts, QueueBackoffBase, the jitter, the Retry-After floor — had
// no effect on any row while every unit test over it stayed green. But the row was NOT
// orphaned: the failed UPDATE left it at `sending` with its lease INTACT, and
// claimNotificationsSQL's second arm re-claims a `sending` row once the lease passes.
// Measured, not reasoned: such a row comes back at attempts = 2.
//
// So the damage is a LOST ATTEMPT and a DELAYED NOTIFICATION, on a 120s timer, with one
// ERROR line as the only evidence — not a silently dropped one. That is still a real
// defect worth a card, and it is still invisible to every no-database test in the tree;
// it is simply not the catastrophe "retry never happened" implies.
//
// NO NO-DATABASE TEST COULD HAVE CAUGHT IT. A placeholder's arity is a property of the
// SERVER's parser, not of the string: the existing tests read the statement as text and
// pin its clauses, and every one of those pins passes on a statement the server will
// not accept. store_notify_queue_test.go even carries a pin about "the lease clause,
// cast so the parameter's type is inferable" — the $2::interval in the claim — which is
// the same class of bug seen from the far side, and still did not cover this one.
//
// THE CHECK IS AN AST WALK, so it needs no database and runs in the default suite. It
// parses the package's own .go files rather than listing statement names, so a new
// statement cannot be forgotten in a registry the way a hand-maintained list can.
//
// WHAT IT COVERS, stated narrowly because the wide version of this sentence is false.
// It sees a statement declared as `const NAME = "a string literal"`. It does NOT see:
//   - a statement declared with `var` rather than `const`;
//   - one built by concatenation, `+`, `fmt.Sprintf` or a function call — none of those
//     is a BasicLit, so the walk skips it silently;
//   - one assembled at runtime in a helper;
//   - one in ANOTHER package (migrations/runner.go's own INSERT, for instance, is out of
//     reach by construction).
// All four are fine today — no statement in this package is declared that way — and the
// reason they are written down is that the next card should not read "covered the moment
// it is declared" into this file's name. Declaring the queue's SQL as a `var` would take
// it off the guard's list without failing anything.
//
// It also checks that the SET OF NUMBERS is contiguous, and de-duplicates first, so a
// repeated placeholder ($1 used twice) passes here. pgx rejects that at Bind time, so it
// is a loud failure rather than a silent one.
//
// WHAT IT DELIBERATELY DOES NOT CHECK: that the ARGUMENT COUNT matches. Counting the
// arguments at each call site means resolving the call expression, and a wrong count
// fails loudly on the first execution — whereas a GAP fails in a way a green test suite
// happily hides, because the statement is only parsed when it runs. The gap is the one
// worth spending a parser on.
//
// This file has no mirrored production file, which is the one departure from
// AGENTS.md's "tests mirror their production file" rule and is deliberate: the subject is
// every statement in the package at once, and pinning it to one file would imply it was
// about that file.

package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// placeholderRE matches one $N in a statement's text.
var placeholderRE = regexp.MustCompile(`\$(\d+)`)

// TestStoreStatementsUseContiguousPlaceholders is the guard named in the file header.
func TestStoreStatementsUseContiguousPlaceholders(t *testing.T) {
	stmts := goStyleStatements(t)
	if len(stmts) == 0 {
		t.Fatal("found no SQL constants, so this test proved nothing")
	}

	checked := 0
	for _, s := range stmts {
		nums := placeholderNumbers(s.sql)
		if len(nums) == 0 {
			continue // a literal statement takes no arguments
		}
		checked++

		want := make([]int, len(nums))
		for i := range want {
			want[i] = i + 1
		}
		if equalInts(nums, want) {
			continue
		}
		t.Errorf("%s is declared in %s:%d and uses placeholders %v, want %v. pgx binds "+
			"arguments by ORDER, so a gap asks PostgreSQL to type a parameter no caller "+
			"supplies and the statement fails with SQLSTATE 42P18 — at RUNTIME, which is "+
			"where rescheduleNotificationSQL's $1/$3/$4 went unnoticed.\n%s",
			s.name, s.file, s.line, nums, want, indentSQL(s.sql))
	}

	if checked == 0 {
		t.Fatal("every statement took no arguments, so the contiguity rule was never exercised")
	}
}

// goStyleStatement is one SQL constant found in the package's source.
type goStyleStatement struct {
	name string
	file string
	line int
	sql  string
}

// goStyleStatements parses this package's non-test .go files and returns every
// `const NAME = "..."` whose value looks like SQL.
func goStyleStatements(t *testing.T) []goStyleStatement {
	t.Helper()

	dir := "." // the package directory is the test's working directory
	entries, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatalf("globbing the package directory: %v", err)
	}

	fset := token.NewFileSet()
	var out []goStyleStatement
	for _, path := range entries {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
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
					if !ok || lit.Kind != token.STRING {
						continue
					}
					sql, err := strconv.Unquote(lit.Value)
					if err != nil {
						continue
					}
					if !looksLikeSQL(sql) {
						continue
					}
					if i >= len(vs.Names) {
						continue
					}
					name := vs.Names[i].Name
					out = append(out, goStyleStatement{
						name: name,
						file: filepath.Base(path),
						line: fset.Position(lit.Pos()).Line,
						sql:  sql,
					})
				}
			}
		}
	}
	return out
}

// looksLikeSQL reports whether a string constant is a statement rather than a DDL
// fragment or prose. The keyword list is deliberately loose: the test only reads the
// dollar-sign numbers, so a false positive costs a correct statement a check it would
// have passed, and a false negative is what this file exists to prevent.
func looksLikeSQL(s string) bool {
	upper := strings.ToUpper(s)
	for _, kw := range []string{"SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WITH "} {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return false
}

// placeholderNumbers returns the $N values in ascending, deduplicated order.
func placeholderNumbers(sql string) []int {
	matches := placeholderRE.FindAllStringSubmatch(sql, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(matches))
	nums := make([]int, 0, len(matches))
	for _, m := range matches {
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 1 {
			continue
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		nums = append(nums, n)
	}
	sort.Ints(nums)
	return nums
}

// equalInts compares two ascending slices.
func equalInts(a, b []int) bool {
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

// indentSQL prefixes each line so a failing statement reads as a block in the error.
func indentSQL(sql string) string {
	lines := strings.Split(strings.TrimRight(sql, "\n"), "\n")
	for i, l := range lines {
		lines[i] = "    " + l
	}
	return strings.Join(lines, "\n")
}
