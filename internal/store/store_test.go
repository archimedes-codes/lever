package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestDisabledIsUsableWithoutADatabase pins the property the whole skeleton
// rests on: with no LEVER_DATABASE_URL the server gets a working Store, boots,
// and answers /healthz. A Ping against it must fail loudly rather than lie.
func TestDisabledIsUsableWithoutADatabase(t *testing.T) {
	var s Store = NewDisabled()

	if err := s.Ping(t.Context()); !errors.Is(err, ErrDisabled) {
		t.Errorf("Ping() err = %v, want ErrDisabled", err)
	}
	if got := s.Driver(); got != "disabled" {
		t.Errorf("Driver() = %q, want %q", got, "disabled")
	}
	// Close must be safe, including twice: main defers Close and the signal
	// path may already have called it.
	s.Close()
	s.Close()
}

func TestDisabledReportsConnectedFalse(t *testing.T) {
	s := NewDisabled()
	if s.Connected() {
		t.Error("Disabled.Connected() = true, want false")
	}
}

// TestOpenWithoutDatabaseURLKeepsServerRunnable is the seam main relies on:
// an unconfigured database is not an error, it is the disabled store.
func TestOpenWithoutDatabaseURLKeepsServerRunnable(t *testing.T) {
	s, err := Open(t.Context(), config.Config{}, nil)
	if err != nil {
		t.Fatalf("Open() with no database URL returned an error: %v", err)
	}
	defer s.Close()

	if _, ok := s.(*Disabled); !ok {
		t.Fatalf("Open() returned %T, want *store.Disabled", s)
	}
	if err := s.Ping(t.Context()); !errors.Is(err, ErrDisabled) {
		t.Errorf("Ping() err = %v, want ErrDisabled", err)
	}
}

func TestOpenRejectsUnusableDatabaseURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{"unparseable", "not a url at all"},
		{"unsupported scheme", "mysql://localhost:3306/lever"},
		{"host that cannot resolve", "postgres://user@no-such-host.invalid:5432/lever?sslmode=disable"},
		{"port refused", "postgres://user@127.0.0.1:1/lever?sslmode=disable&connect_timeout=1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			s, err := Open(ctx, config.Config{DatabaseURL: tc.url}, nil)
			if err == nil {
				s.Close()
				t.Fatal("Open() returned no error, want a connection failure")
			}
			if errors.Is(err, ErrDisabled) {
				t.Errorf("Open() err = %v, want a connection error, not ErrDisabled", err)
			}
			if !strings.Contains(err.Error(), "database") {
				t.Errorf("Open() err = %q, want it to mention the database", err)
			}
			// The URL carries the password: it must never reach the error text.
			if strings.Contains(err.Error(), "user:pass@") {
				t.Errorf("Open() err = %q leaks the connection string", err)
			}
		})
	}
}

func TestOpenDoesNotLeakCredentialsInErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	const secret = "sup3rs3cret-pw"
	url := "postgres://lever:" + secret + "@127.0.0.1:1/lever?sslmode=disable&connect_timeout=1"

	_, err := Open(ctx, config.Config{DatabaseURL: url}, nil)
	if err == nil {
		t.Fatal("Open() returned no error, want a connection failure")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("Open() err = %q leaks the database password", err)
	}
}

// TestErrDisabledMessageExplainsTheFix covers the error an operator sees.
func TestErrDisabledMessageExplainsTheFix(t *testing.T) {
	// Nobody set the variable and a route needs the database, so the message
	// has to name the variable rather than just say "unavailable".
	if !strings.Contains(ErrDisabled.Error(), "LEVER_DATABASE_URL") {
		t.Errorf("ErrDisabled = %q, want it to name LEVER_DATABASE_URL", ErrDisabled)
	}
}

func TestStoreInterfaceIsSatisfiedByBothImplementations(t *testing.T) {
	// Compile-time proof: PG and Disabled are interchangeable behind Store, so
	// main can hand either to the server without a branch.
	var stores []Store
	stores = append(stores, NewDisabled(), &PG{})
	if len(stores) != 2 {
		t.Fatalf("got %d stores, want 2", len(stores))
	}
}

func TestPGZeroValueIsSafe(t *testing.T) {
	// A PG built without Open (no pool) must answer as disconnected rather than
	// nil-dereference inside a request goroutine.
	var p PG

	if p.Connected() {
		t.Error("PG{}.Connected() = true, want false")
	}
	if err := p.Ping(t.Context()); !errors.Is(err, ErrDisabled) {
		t.Errorf("PG{}.Ping() err = %v, want ErrDisabled", err)
	}
	if got := p.Driver(); got != "disabled" {
		t.Errorf("PG{}.Driver() = %q, want %q", got, "disabled")
	}
	// Close on a nil pool is a no-op, not a panic: main defers Close on every
	// path, including the ones where Open never got a pool.
	p.Close()
}

func TestPoolDefaultsAreApplied(t *testing.T) {
	// What these four knobs buy is stated in poolConfig's own doc comment: a
	// ceiling on the load lever moves onto Postgres, an empty pool so lever boots
	// with no database, recycling so a stale server-side session does not live
	// forever, and an idle-connection health check. They are NOT request timeouts
	// and none of them bounds a slow query — that is PostgreSQL's statement_timeout,
	// set per session in openPool from LEVER_DATABASE_TIMEOUT. This test's earlier
	// comment claimed otherwise ("a 30-second TCP timeout"), and no such default
	// exists in pgx v5.13.0: pgxpool clamps an unset ConnectTimeout to 2 minutes.
	cfg := poolConfig()
	if cfg.MaxConns < 1 {
		t.Errorf("MaxConns = %d, want at least 1", cfg.MaxConns)
	}
	if cfg.MinConns != 0 {
		t.Errorf("MinConns = %d, want 0 so lever boots without a database ready", cfg.MinConns)
	}
	if cfg.MaxConnLifetime <= 0 {
		t.Errorf("MaxConnLifetime = %v, want a positive lifetime so connections are recycled",
			cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime <= 0 {
		t.Errorf("MaxConnIdleTime = %v, want a positive idle timeout", cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod <= 0 {
		t.Errorf("HealthCheckPeriod = %v, want a positive interval", cfg.HealthCheckPeriod)
	}
}

// TestPoolConfigDeclaresNoQueryTimeout is the negative half of the pin, and it
// exists to stop a future reader "fixing" poolConfig's doc comment by adding a
// field to it. The comment says poolConfig declares no query-execution timeout;
// this asserts it, so the comment cannot quietly become a lie again in the other
// direction. A positive PingTimeout or a zero-then-clamped ConnectTimeout arriving
// here means somebody moved the statement bound into the pool knobs, where it
// bounds the idle-connection ping and the dial and nothing else.
func TestPoolConfigDeclaresNoQueryTimeout(t *testing.T) {
	cfg := poolConfig()

	if cfg.PingTimeout != 0 {
		t.Errorf("PingTimeout = %v, want 0: it bounds the acquire-time idle ping, not a query",
			cfg.PingTimeout)
	}
	if cfg.ConnConfig != nil {
		t.Errorf("ConnConfig = %v, want nil: poolConfig is a tuning source, and the statement "+
			"timeout belongs to the config ParseConfig returns (see applyStatementTimeout)",
			cfg.ConnConfig)
	}
}

// parsedPoolConfig is the only kind of *pgxpool.Config applyStatementTimeout can
// write to: ParseConfig initialises ConnConfig and its RuntimeParams map, a bare
// literal does not.
func parsedPoolConfig(t *testing.T) *pgxpool.Config {
	t.Helper()

	cfg, err := pgxpool.ParseConfig("postgres://u:p@localhost:5432/db?sslmode=disable")
	if err != nil {
		t.Fatalf("pgxpool.ParseConfig() returned an error: %v", err)
	}
	if cfg.ConnConfig == nil {
		t.Fatal("pgxpool.ParseConfig() returned a config with no ConnConfig")
	}
	return cfg
}

// TestApplyStatementTimeoutRendersMilliseconds pins the rendering, which is the
// part that can go wrong silently: PostgreSQL reads a bare number as MILLISECONDS,
// so a helper that wrote 5 (seconds) or "5s" would produce a bound of 5ms or a
// server-side error at connect time, and the pool would still look configured.
// A non-empty map proves nothing; these two rows are the proof.
func TestApplyStatementTimeoutRendersMilliseconds(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    time.Duration
		want string
	}{
		{"the default five seconds", 5 * time.Second, "5000"},
		{"a sub-second value keeps its milliseconds", 1500 * time.Millisecond, "1500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := parsedPoolConfig(t)

			if err := applyStatementTimeout(cfg, tc.d); err != nil {
				t.Fatalf("applyStatementTimeout(%v) returned an error: %v", tc.d, err)
			}
			got, ok := cfg.ConnConfig.RuntimeParams["statement_timeout"]
			if !ok {
				t.Fatalf("statement_timeout is absent from RuntimeParams, want %q", tc.want)
			}
			if got != tc.want {
				t.Errorf("statement_timeout = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestApplyStatementTimeoutZeroSetsNothing is the other half of "zero means
// unbounded": the key must be ABSENT, not present and empty. An empty value would
// be sent in the startup packet and PostgreSQL would reject it at connect time, so
// the pool would fail to open at all rather than run unbounded.
func TestApplyStatementTimeoutZeroSetsNothing(t *testing.T) {
	cfg := parsedPoolConfig(t)

	if err := applyStatementTimeout(cfg, 0); err != nil {
		t.Fatalf("applyStatementTimeout(0) returned an error: %v", err)
	}
	if _, ok := cfg.ConnConfig.RuntimeParams["statement_timeout"]; ok {
		t.Error("statement_timeout is present after a zero duration, want the key absent " +
			"so PostgreSQL's own unbounded default stands")
	}
}

// TestApplyStatementTimeoutOnADriverConfigWithNoRuntimeParamsIsAnError is the row
// that reaches the THIRD guard, and without it that guard is unreachable by any
// test in this package.
//
// WHY THE OTHER BARE-CONFIG TEST CANNOT REACH IT: TestApplyStatementTimeoutOnABare-
// ConfigIsAnError builds `&pgxpool.Config{}`, whose ConnConfig is nil, so it stops
// at the SECOND guard and never evaluates the third. Deleting the RuntimeParams
// guard entirely left internal/store green — the guard existed, was documented as
// not defensive noise, and nothing exercised it.
//
// The shape here is the one that gets past both earlier guards: a ConnConfig that
// EXISTS but whose RuntimeParams map is nil. pgx's own ParseConfig always
// initialises that map, so the only way to build this is a literal — which is
// exactly the case the guard is for, because writing into a nil map panics, and it
// panics in whatever goroutine is serving the request rather than at boot.
//
// It must return an ERROR rather than panic. A panic here is not a stylistic
// failure: AGENTS.md forbids panic outside main, and this runs on the path that
// opens the pool.
func TestApplyStatementTimeoutOnADriverConfigWithNoRuntimeParamsIsAnError(t *testing.T) {
	// pgx.ConnConfig EMBEDS pgconn.Config, which is where RuntimeParams lives, so
	// this literal has a non-nil ConnConfig and a nil map inside it — the one shape
	// that reaches the third guard. Note the embedded field is set by NAME here:
	// RuntimeParams is promoted through the embedding, so a composite literal has
	// to say pgconn.Config first.
	cfg := &pgxpool.Config{ConnConfig: &pgx.ConnConfig{
		Config: pgconn.Config{RuntimeParams: nil},
	}}
	if cfg.ConnConfig == nil {
		t.Fatal("the fixture lost its ConnConfig, so it would stop at the second guard and prove " +
			"nothing about the third")
	}
	if cfg.ConnConfig.RuntimeParams != nil {
		t.Fatal("the fixture's RuntimeParams is not nil, so the guard under test is not reached")
	}

	err := applyStatementTimeout(cfg, 5*time.Second)
	if err == nil {
		t.Fatal("applyStatementTimeout on a driver config with no RuntimeParams returned nil, " +
			"want an error: writing into a nil map panics")
	}
	if !strings.Contains(err.Error(), "runtime params are missing") {
		t.Errorf("error = %q, want it to name the missing runtime params", err.Error())
	}

	// Zero takes the early return, so it must not touch this config at all — the
	// same property TestApplyStatementTimeoutOnABareConfigIsAnError pins one guard
	// up, and it is the reason "zero sets nothing" cannot be broken by a missing map.
	if err := applyStatementTimeout(cfg, 0); err != nil {
		t.Errorf("applyStatementTimeout(0) on a driver config with no RuntimeParams returned %v, "+
			"want nil", err)
	}
}

// TestApplyStatementTimeoutRefusesNegative covers the arm config.Load cannot
// normally reach: openPool is unexported and takes the duration from its caller, so
// a future caller that skips config.Load can hand it a negative. Returning a
// sentinel is AGENTS.md's rule; the alternative is a negative statement_timeout
// PostgreSQL rejects per connection at an unpredictable moment.
func TestApplyStatementTimeoutRefusesNegative(t *testing.T) {
	cfg := parsedPoolConfig(t)

	err := applyStatementTimeout(cfg, -time.Second)
	if !errors.Is(err, errNegativeTimeout) {
		t.Fatalf("applyStatementTimeout(-1s) err = %v, want errNegativeTimeout", err)
	}
	if _, ok := cfg.ConnConfig.RuntimeParams["statement_timeout"]; ok {
		t.Error("statement_timeout was set even though the duration was negative")
	}
}

// TestApplyStatementTimeoutOnABareConfigIsAnError is the case that would
// otherwise panic in a request goroutine: a *pgxpool.Config built as a literal has
// a nil ConnConfig — poolConfig() returns exactly such a value — so writing into
// it has to be an error rather than a nil dereference.
func TestApplyStatementTimeoutOnABareConfigIsAnError(t *testing.T) {
	cfg := &pgxpool.Config{}

	if err := applyStatementTimeout(cfg, 5*time.Second); err == nil {
		t.Fatal("applyStatementTimeout on a config with no ConnConfig returned nil, want an error")
	} else if !strings.Contains(err.Error(), "driver config is missing") {
		t.Errorf("error = %q, want it to name the missing driver config", err.Error())
	}

	// Zero takes the early return, so it must not touch the nil config at all.
	if err := applyStatementTimeout(cfg, 0); err != nil {
		t.Errorf("applyStatementTimeout(0) on a config with no ConnConfig returned %v, want nil", err)
	}
}

// TestOpenPoolAppliesTheStatementTimeout is the pin the four tests above cannot be,
// and it is the most important test in this file.
//
// WHAT WAS MISSING. Every other applyStatementTimeout test calls the helper
// DIRECTLY, so together they prove the helper is correct and prove NOTHING about
// whether openPool calls it. openPool is unexported and database-bound, so no unit
// test can drive it: `grep -rn "openPool" --include='*_test.go'` found only a
// comment. Deleting the applyStatementTimeout(poolCfg, statementTimeout) call left
// the ENTIRE suite green while every SQL statement in the process ran unbounded —
// which is precisely the failure this card exists to prevent, and it would have
// shipped invisible.
//
// So the wiring is pinned as a SOURCE SHAPE, using the precedent already in this
// package: funcBody in store_pairing_test.go — the seam-shape half of that file
// after AGENTS.md's split moved the pairing tests to its siblings — which
// TestScopedLookupIsTheOneSiteThatStampsLastUsedAt uses for the same job on
// p.touchLastUsed. A text assertion over the production source is the only shape
// available for a call inside a function that needs a live PostgreSQL, and it is
// honest about being one: it sees no runtime call chain.
//
// THE ORDER IS THE HALF THAT MATTERS, and it is the half a bare "is the call
// there" check would miss. applyStatementTimeout's own doc says openPool calls it
// "between the five tuning assignments and pgxpool.NewWithConfig", and both halves
// of that are load-bearing:
//
//   - AFTER the tuning, because poolConfig()'s five fields are copied onto
//     poolCfg and a reader reordering those lines must not silently reorder the
//     statement bound with them.
//   - BEFORE NewWithConfig, because that call is what turns poolCfg into the pool:
//     every pooled connection is created from the config AS IT IS AT THAT LINE. A
//     statement_timeout written after it never reaches a connection, and the pool
//     still opens, still pings and still looks configured — the failure is silent
//     in exactly the way a wrong rendered value is.
func TestOpenPoolAppliesTheStatementTimeout(t *testing.T) {
	const (
		signature = "func openPool("
		call      = "applyStatementTimeout(poolCfg, statementTimeout)"
		// THE CALL LINE, and the leading "\n\t" is the whole point of this
		// constant. Anchored as code rather than as bare text because
		// applyStatementTimeout's OWN doc comment spells this exact call out
		// ("openPool calls it between the five tuning assignments and
		// pgxpool.NewWithConfig"), and funcBody returns openPool's body
		// INCLUDING its leading doc comment. A bare-text anchor therefore
		// matched the COMMENT about nine lines above the real call, which made
		// poolAt smaller than callAt no matter where the call stood: the
		// "applied AFTER the pool is built" arm below could not fire, and
		// moving the call after NewWithConfig left the test green. The tab and
		// the newline only occur at a statement at the body's top level.
		newWithCfg = "\n\tpool, err := pgxpool.NewWithConfig("
	)

	// The whole directory's PRODUCTION sources, not one named file: store.go is
	// where openPool lives today, but the subject is "the code that opens the
	// pool", and reading the directory means the function can move between files
	// without this test quietly finding nothing to say. Test files are skipped for
	// the reason store_pairing_test.go's version gives — counting them would be
	// counting the tests rather than the code.
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob the package's sources: %v", err)
	}
	var body string
	var found bool
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v — without the package's sources this test cannot say whether "+
				"openPool bounds its statements, and the property it exists for goes unproven "+
				"rather than merely untested", name, err)
		}
		if fn, ok := funcBody(string(src), signature); ok {
			body, found = fn, true
			break
		}
	}
	if !found {
		t.Fatalf("no production source in this package declares %s, so this test is asserting "+
			"about nothing: openPool was renamed, moved or deleted, and with it the only call "+
			"site that puts statement_timeout on every pooled connection", signature)
	}

	// EXACTLY ONE call site. Zero is the mutation this test exists to catch. Two is
	// not a harmless duplicate: the second call would re-render the same value onto
	// the same config, which is noise, and if it ever lands AFTER NewWithConfig it
	// is a statement bound that reaches no connection while looking applied.
	if got := strings.Count(body, call); got != 1 {
		t.Errorf("openPool contains %d call sites for %s, want exactly 1: zero means every SQL "+
			"statement in the process runs UNBOUNDED while config.Safe() reports LEVER_DATABASE_"+
			"TIMEOUT on the boot line as though it were set", got, call)
	}

	// THE ORDER, which is the assertion with teeth. Both offsets are taken relative
	// to the call so a failure names the pair that moved rather than two unrelated
	// positions.
	//
	// The body is TRIMMED TO CODE before any offset is taken, and that is a second
	// defence on top of the anchors being code-shaped: funcBody hands back the
	// doc comment that sits above the signature, and any literal a doc comment
	// happens to contain is otherwise indistinguishable from the line it describes.
	// Starting at the signature leaves nothing but the body behind.
	code := body
	if at := strings.Index(code, signature); at >= 0 {
		code = code[at:]
	}

	callAt := strings.Index(code, call)
	tuningAt := strings.Index(code, "poolCfg.HealthCheckPeriod = tuning.HealthCheckPeriod")
	poolAt := strings.Index(code, newWithCfg)
	switch {
	case tuningAt < 0:
		t.Errorf("openPool no longer ends its tuning with `poolCfg.HealthCheckPeriod = "+
			"tuning.HealthCheckPeriod`, so this test can no longer tell whether the statement "+
			"bound is applied after the tuning it belongs beside:\n%s", body)
	case poolAt < 0:
		t.Errorf("openPool no longer builds its pool with `%s`, so this test can no longer tell "+
			"whether the statement bound is applied BEFORE the config is consumed:\n%s",
			newWithCfg, body)
	case callAt < tuningAt:
		t.Errorf("applyStatementTimeout runs BEFORE the pool tuning is copied onto poolCfg, want "+
			"it after: a reordering of the tuning assignments must not be able to reorder the "+
			"statement bound with them\n%s", body)
	case callAt > poolAt:
		t.Errorf("applyStatementTimeout runs AFTER pgxpool.NewWithConfig, want it before: that "+
			"call is what turns poolCfg into the pool and every connection is created from the "+
			"config as it stands at that line, so a statement_timeout written after it reaches no "+
			"connection while the pool still opens, still pings and still looks configured\n%s",
			body)
	}

	// And the guard that makes the ordering safe to read: openPool must CHECK the
	// error rather than discard it. A dropped error would leave an unbounded pool
	// running after a failed bound, which is the same defect one line over.
	if !strings.Contains(body, "if err := applyStatementTimeout(") {
		t.Errorf("openPool does not branch on applyStatementTimeout's error, so a failed bound "+
			"would leave the pool unbounded and running anyway:\n%s", body)
	}
}
