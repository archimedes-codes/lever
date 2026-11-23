//go:build integration

package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// Behind the `integration` build tag AND skipped without LEVER_DATABASE_URL, so
// `go test ./...` needs no database. Run with `make test-integration`.

func openLive(t *testing.T) Store {
	t.Helper()

	url := os.Getenv("LEVER_DATABASE_URL")
	if url == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping database-backed store test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	s, err := Open(ctx, config.Config{DatabaseURL: url}, nil)
	if err != nil {
		t.Fatalf("Open() against the test database returned an error: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestOpenAgainstARealDatabase(t *testing.T) {
	s := openLive(t)

	if !s.Connected() {
		t.Error("Connected() = false against a live database, want true")
	}
	if got := s.Driver(); got != "postgres" {
		t.Errorf("Driver() = %q, want %q", got, "postgres")
	}
	if err := s.Ping(t.Context()); err != nil {
		t.Errorf("Ping() = %v, want nil against a live database", err)
	}
}

func TestOpenFailsWhenTheDatabaseGoesAway(t *testing.T) {
	// Open pings, so a URL that parses but points at nothing must fail rather
	// than hand back a Store that fails on first use. This is the difference
	// between a boot-time misconfiguration and a 500 at 3am.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	s, err := Open(ctx, config.Config{
		DatabaseURL: "postgres://nobody@127.0.0.1:1/nodb?sslmode=disable&connect_timeout=1",
	}, nil)
	if err == nil {
		s.Close()
		t.Fatal("Open() against an unreachable database returned nil, want an error")
	}
	if s != nil {
		t.Errorf("Open() returned a non-nil store alongside an error: %T", s)
	}
}

func TestCloseIsIdempotentAgainstARealDatabase(t *testing.T) {
	url := os.Getenv("LEVER_DATABASE_URL")
	if url == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping database-backed store test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	s, err := Open(ctx, config.Config{DatabaseURL: url}, nil)
	if err != nil {
		t.Fatalf("Open() returned an error: %v", err)
	}
	// main defers Close and the shutdown path may call it too: double Close must
	// not panic on an already-closed pool.
	s.Close()
	s.Close()

	if err := s.Ping(context.Background()); err == nil {
		t.Error("Ping() after Close() returned nil, want an error from the closed pool")
	}
}
