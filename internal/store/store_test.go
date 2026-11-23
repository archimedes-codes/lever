package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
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
	// The pool knobs are chosen so a slow or dead database fails a request
	// quickly instead of piling up goroutines behind a 30-second TCP timeout.
	cfg := poolConfig()
	if cfg.MaxConns < 1 {
		t.Errorf("MaxConns = %d, want at least 1", cfg.MaxConns)
	}
	if cfg.MinConns != 0 {
		t.Errorf("MinConns = %d, want 0 so lever boots without a database ready", cfg.MinConns)
	}
	if cfg.MaxConnIdleTime <= 0 {
		t.Errorf("MaxConnIdleTime = %v, want a positive idle timeout", cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod <= 0 {
		t.Errorf("HealthCheckPeriod = %v, want a positive interval", cfg.HealthCheckPeriod)
	}
}
