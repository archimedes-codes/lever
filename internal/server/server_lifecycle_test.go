package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The lifecycle methods are what an operator's Ctrl-C and systemd's SIGTERM
// actually reach, so they are exercised here over a real socket rather than
// through httptest. cmd/lever drives the same paths from outside the package;
// these are the in-package counterparts that pin the contract Server promises.

// listenEphemeral binds a loopback listener on a port the kernel chose.
func listenEphemeral(t *testing.T) net.Listener {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on 127.0.0.1:0: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// awaitAddr waits for Serve to record its listener, which happens on the
// goroutine running Serve and so is not observable the instant it is started.
func awaitAddr(t *testing.T, srv *Server) net.Addr {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if addr := srv.Addr(); addr != nil {
			return addr
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("Addr() stayed nil, so Serve never recorded its listener")
	return nil
}

// get issues a GET against a base URL with a short timeout, so a dead server
// fails the test rather than hanging it.
func get(t *testing.T, url string) (*http.Response, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", url, err)
	}
	return (&http.Client{Timeout: 2 * time.Second}).Do(req)
}

func TestServeAnswersAndAddrReportsTheBoundPort(t *testing.T) {
	srv, _ := newTestServer(t)

	// Addr is nil before anything is bound: the accessor must not invent an
	// address a caller could mistake for a live listener.
	if addr := srv.Addr(); addr != nil {
		t.Errorf("Addr() before Serve = %v, want nil", addr)
	}

	ln := listenEphemeral(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()

	// Addr() is documented to be nil until Serve has recorded the listener, and
	// Serve runs on the goroutine above, so a caller must wait for it rather
	// than assume the goroutine has been scheduled.
	addr := awaitAddr(t, srv)
	if addr.String() != ln.Addr().String() {
		t.Errorf("Addr() = %v, want the listener address %v", addr, ln.Addr())
	}
	// The ephemeral port is only meaningful if it is not the configured 0.
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil || port == "0" {
		t.Errorf("Addr() = %v (err %v), want a kernel-chosen port, not 0", addr, err)
	}

	resp, err := get(t, "http://"+ln.Addr().String()+"/healthz")
	if err != nil {
		t.Fatalf("GET /healthz over the real listener: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), `"ok"`) {
		t.Errorf("body = %q, want status ok", body)
	}

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Serve() = %v after cancellation, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve() did not return after cancellation")
	}
}

func TestServeReturnsOnceShutdownIsCalledDirectly(t *testing.T) {
	// Shutdown is exported for callers that manage the stop themselves (a
	// embedding host, a test). Serve must translate the resulting
	// http.ErrServerClosed into a clean nil, not an error.
	srv, _ := newTestServer(t)
	ln := listenEphemeral(t)

	served := make(chan error, 1)
	go func() { served <- srv.Serve(t.Context(), ln) }()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown() = %v, want nil", err)
	}

	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Serve() = %v after Shutdown, want nil (ErrServerClosed is a clean stop)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve() did not return after Shutdown")
	}
}

func TestShutdownIsIdempotentAndUsableBeforeServe(t *testing.T) {
	// systemd can stop a process that never finished starting. A second
	// Shutdown, or one before Serve, must be a no-op rather than a panic or a
	// confusing error.
	srv, _ := newTestServer(t)

	if err := srv.Shutdown(t.Context()); err != nil {
		t.Errorf("Shutdown() before Serve = %v, want nil", err)
	}
	if err := srv.Shutdown(t.Context()); err != nil {
		t.Errorf("second Shutdown() = %v, want nil", err)
	}
}

func TestStartReportsTheAddressItFailedToBind(t *testing.T) {
	// The commonest real failure is a port already in use, and the message has
	// to name the address so the operator knows which one to free.
	ln := listenEphemeral(t)

	cfg := testConfig()
	cfg.Address = ln.Addr().String()

	logger, _ := newTestLogger()
	srv, err := New(cfg, logger, testDeps())
	if err != nil {
		t.Fatalf("New() = %v, want success", err)
	}

	err = srv.Start(t.Context())
	if err == nil {
		t.Fatal("Start() on a busy address returned nil, want an error")
	}
	if !strings.Contains(err.Error(), cfg.Address) {
		t.Errorf("error %q does not name the address %q", err, cfg.Address)
	}
	// The cause is wrapped, so a caller can still branch on the OS condition.
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Errorf("error %q does not wrap the *net.OpError from the failed bind", err)
	}
}

func TestStartStopsWhenItsContextIsAlreadyCancelled(t *testing.T) {
	// A context cancelled before Start (an immediate SIGTERM during boot) must
	// not leave the process listening forever with no way to stop it.
	cfg := testConfig()
	cfg.Address = "127.0.0.1:0"

	logger, _ := newTestLogger()
	srv, err := New(cfg, logger, testDeps())
	if err != nil {
		t.Fatalf("New() = %v, want success", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Either the bind fails on the dead context, or the server binds and the
	// cancellation shuts it straight down. Both are clean; hanging is not.
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx) }()

	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "listen") {
			t.Errorf("Start() with a cancelled context = %v, want nil or a bind error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start() with an already-cancelled context did not return")
	}
}

func TestServerAccessorsReturnWhatNewWasGiven(t *testing.T) {
	// Deps(), Notifier() and Logger() are the seams handlers read. If any of
	// them returned a copy that drifted from what New received, a handler's
	// store would not be the store main opened.
	logger, _ := newTestLogger()
	deps := testDeps()
	st := deps.Store

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() = %v, want success", err)
	}

	if srv.Deps().Store != st {
		t.Error("Deps().Store is not the store New was handed")
	}
	if srv.Deps().Version != "v0.0.0-test" || srv.Deps().Commit != "abc1234" {
		t.Errorf("Deps() build identity = %q/%q, want the injected values",
			srv.Deps().Version, srv.Deps().Commit)
	}
	if srv.Logger() != logger {
		t.Error("Logger() is not the logger New was handed")
	}
	if srv.Notifier() == nil {
		t.Error("Notifier() = nil, want the defaulted log notifier")
	}
	if srv.Router() == nil {
		t.Error("Router() = nil, want the built handler")
	}
}

func TestNewRejectsAConfigWithNoAddress(t *testing.T) {
	// An empty address would make net.Listen bind every interface on a port
	// chosen by luck, so it is refused where the operator will see it.
	logger, _ := newTestLogger()
	cfg := testConfig()
	cfg.Address = ""

	if _, err := New(cfg, logger, testDeps()); err == nil {
		t.Error("New() with an empty Address returned nil, want an error")
	}
}

func TestShutdownTimeoutPrefersTheConfiguredValue(t *testing.T) {
	// The default exists for hand-built configs (tests). A deployment sets
	// LEVER_SHUTDOWN_TIMEOUT and expects that number, not ours.
	logger, _ := newTestLogger()

	cfg := testConfig()
	cfg.ShutdownTimeout = 3 * time.Second
	srv, err := New(cfg, logger, testDeps())
	if err != nil {
		t.Fatalf("New() = %v, want success", err)
	}
	if got := srv.shutdownTimeout(); got != 3*time.Second {
		t.Errorf("shutdownTimeout() = %v, want the configured 3s", got)
	}

	cfg.ShutdownTimeout = 0
	srv, err = New(cfg, logger, testDeps())
	if err != nil {
		t.Fatalf("New() with a zero timeout = %v, want success", err)
	}
	if got := srv.shutdownTimeout(); got != defaultShutdownTimeout {
		t.Errorf("shutdownTimeout() with no configured value = %v, want %v", got, defaultShutdownTimeout)
	}
}
