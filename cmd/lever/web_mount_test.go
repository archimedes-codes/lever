// The buildWeb mount pins: the session-store fixture and the tests that prove the
// ownership and preferences seams are actually mounted in buildWeb's WebsiteConfig
// literal, rather than only declared and adapted.

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// --- buildWeb mounts the ownership seam --------------------------------------

// pinSessionStore is the minimum web.SessionStore a buildWeb pin needs: the gate
// behind POST /control/decisions is only reachable with a signed-in session, and
// SessionByID answering a fixed user is all the session service asks of it.
//
// THE ZERO VALUE AUTHENTICATES NOBODY, and `SignIn` HAS TO RUN FIRST because
// `userID` is RECORDED by InsertSession rather than set by the caller: SessionByID
// answers ("", false, nil) until SignIn has stored a user, so a test that built
// web.NewSessionService(&pinSessionStore{}, …) and sent a request without signing in
// gets 401s from every gate and reads as a routing bug rather than an unset fixture.
// TestBuildWebMountsTheControlOwnershipSeam below mints first for exactly that reason.
type pinSessionStore struct{ userID string }

func (f *pinSessionStore) InsertSession(_ context.Context, _, userID string, _ time.Time) error {
	f.userID = userID
	return nil
}

func (f *pinSessionStore) SessionByID(_ context.Context, _ string) (string, bool, error) {
	if f.userID == "" {
		return "", false, nil
	}
	return f.userID, true, nil
}

func (f *pinSessionStore) DeleteSession(_ context.Context, _ string) error         { return nil }
func (f *pinSessionStore) DeleteSessionsForUser(_ context.Context, _ string) error { return nil }

func (f *pinSessionStore) DeleteExpiredSessions(_ context.Context, _ time.Time) (int, error) {
	return 0, nil
}

// TestBuildWebMountsTheControlOwnershipSeam is the pin whose absence let a real
// defect through: the ownership seam was declared, adapted, compile-time pinned and
// tested — and never MOUNTED, so the gate answered 503 for every caller in
// production. Every test passed, because each built its own WebsiteConfig and filled
// the field by hand. The composition root's literal was the one place that would have
// caught it, and nothing observed it.
//
// It pins buildWeb's OUTPUT rather than its source, which is the presence_test.go
// precedent: over a *store.PG the poolless adapter answers a miss, so a request for a
// device nobody owns must reach the gate and answer 404. A nil seam answers 503 on the
// gate's first line, before the relay, so the two cases cannot be confused.
func TestBuildWebMountsTheControlOwnershipSeam(t *testing.T) {
	cfg := &config.Config{BaseURL: "http://127.0.0.1:0", Env: config.EnvDev}
	sessions := web.NewSessionService(&pinSessionStore{}, web.SessionConfig{
		TTL: time.Hour, BaseURL: cfg.BaseURL, Env: cfg.Env,
	})
	minted, err := sessions.SignIn(t.Context(), "user-pin")
	if err != nil {
		t.Fatalf("SignIn() = %v, want a session id", err)
	}

	handler, err := buildWeb(&store.PG{}, sessions, nil, nil, nil, nil,
		server.NewControlStreams(), nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() = %v, want no error over a *store.PG", err)
	}
	if handler == nil {
		t.Fatal("buildWeb() over a *store.PG = nil, want the website")
	}

	req := httptest.NewRequest(http.MethodPost, "/control/decisions",
		strings.NewReader(`{"target_id":"d-1","request_id":"c-1","decision":"allow"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: minted})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("POST /control/decisions = %d (body %q), want 404: buildWeb's "+
			"WebsiteConfig literal must carry a non-nil ControlOwnership. A nil seam "+
			"answers 503 from the gate's first line, for EVERY caller rather than only "+
			"the unsafe ones.", rec.Code, rec.Body.String())
	}
}

// TestBuildWebMountsThePreferencesSeam is the pin whose absence would let a real
// defect through in the same shape as the control-ownership one: the preferences seam
// was declared, adapted, compile-time pinned and tested — and if it were never MOUNTED
// in buildWeb's WebsiteConfig literal, every test would pass because each built its
// own WebsiteConfig and filled the field by hand. The composition root's literal is
// the one place that would have caught it, and nothing observed it before this pin.
//
// It pins buildWeb's OUTPUT rather than its source, which is the presence_test.go and
// control-ownership precedent: over a *store.PG with a settings service and a
// configured master key, the preferences page must NOT answer 503 from a nil seam. A
// nil seam answers 503 from the handler's first line, before anything is read, so the
// two cases cannot be confused — a mounted seam answers 200 or a store error, a nil
// one answers 503 with the fixed unavailable message.
func TestBuildWebMountsThePreferencesSeam(t *testing.T) {
	cfg := &config.Config{
		BaseURL:           "http://127.0.0.1:0",
		Env:               config.EnvDev,
		SettingsMasterKey: strings.Repeat("k", 32),
	}
	sessions := web.NewSessionService(&pinSessionStore{}, web.SessionConfig{
		TTL: time.Hour, BaseURL: cfg.BaseURL, Env: cfg.Env,
	})
	minted, err := sessions.SignIn(t.Context(), "user-pin")
	if err != nil {
		t.Fatalf("SignIn() = %v, want a session id", err)
	}
	settings := buildSettingsService(&store.PG{}, cfg)
	if settings == nil {
		t.Fatal("buildSettingsService returned nil for a *store.PG and a 32-byte key")
	}

	handler, err := buildWeb(&store.PG{}, sessions, nil, nil, settings, nil,
		server.NewControlStreams(), nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() = %v, want no error over a *store.PG", err)
	}
	if handler == nil {
		t.Fatal("buildWeb() over a *store.PG = nil, want the website")
	}

	req := httptest.NewRequest(http.MethodGet, "/settings/notifications", nil)
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: minted})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusServiceUnavailable {
		t.Errorf("GET /settings/notifications = 503 (body %q): buildWeb's WebsiteConfig "+
			"literal must carry a non-nil Preferences seam. A nil seam answers 503 from "+
			"the handler's first line for EVERY caller rather than only the un-configured "+
			"ones. Over a *store.PG with a settings service and a configured master key, "+
			"the seam is built and the page renders (the pool-less store answers a wrapped "+
			"store error as a 500, which is the mounted-and-working answer).",
			rec.Body.String())
	}
	if rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed {
		t.Errorf("GET /settings/notifications = %d (body %q), want the route mounted: "+
			"buildWeb must register the preferences routes through web.NewRouter",
			rec.Code, rec.Body.String())
	}
}

// TestBuildWebMountsTheSyncSeam is the pin whose absence would let a real defect
// through in the same shape as the control-ownership and preferences ones: the
// sync seam was declared, adapted, compile-time pinned and tested — and if it
// were never MOUNTED in buildWeb's WebsiteConfig literal, every test would pass
// because each built its own WebsiteConfig and filled the field by hand. The
// composition root's literal is the one place that would have caught it, and
// nothing observed it before this pin.
//
// It pins buildWeb's OUTPUT rather than its source, which is the preferences and
// control-ownership precedent: over a *store.PG the poolless adapter answers a
// store error, so a request for the wrapped-key delivery must NOT answer 503
// from a nil seam. A nil seam answers 503 from the handler's first line, before
// anything is read, so the two cases cannot be confused — a mounted seam answers
// a store error as a 500 (the pool-less store answers ErrDisabled), a nil one
// answers 503 with the fixed unavailable message. The route must also not be a
// 404 or 405, which is what proves the mount rather than a neighbouring route.
func TestBuildWebMountsTheSyncSeam(t *testing.T) {
	cfg := &config.Config{BaseURL: "http://127.0.0.1:0", Env: config.EnvDev}
	sessions := web.NewSessionService(&pinSessionStore{}, web.SessionConfig{
		TTL: time.Hour, BaseURL: cfg.BaseURL, Env: cfg.Env,
	})
	minted, err := sessions.SignIn(t.Context(), "user-pin")
	if err != nil {
		t.Fatalf("SignIn() = %v, want a session id", err)
	}

	handler, err := buildWeb(&store.PG{}, sessions, nil, nil, nil, nil,
		server.NewControlStreams(), nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() = %v, want no error over a *store.PG", err)
	}
	if handler == nil {
		t.Fatal("buildWeb() over a *store.PG = nil, want the website")
	}

	req := httptest.NewRequest(http.MethodGet, "/sync/vault-key", nil)
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: minted})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusServiceUnavailable {
		t.Errorf("GET /sync/vault-key = 503 (body %q): buildWeb's WebsiteConfig literal must "+
			"carry a non-nil Sync seam. A nil seam answers 503 from the handler's first line for "+
			"EVERY caller rather than only the no-database ones. Over a *store.PG the seam is "+
			"built and the pool-less store answers a wrapped store error as a 500, which is the "+
			"mounted-and-working answer.", rec.Body.String())
	}
	if rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed {
		t.Errorf("GET /sync/vault-key = %d (body %q), want the route mounted: buildWeb must "+
			"register the delivery route through web.NewRouter", rec.Code, rec.Body.String())
	}
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("GET /sync/vault-key over a pool-less *store.PG = %d (body %q), want 500: the "+
			"mounted seam reaches the store, which answers ErrDisabled and the handler answers "+
			"its fixed 500 — not a 503 from a missing collaborator", rec.Code, rec.Body.String())
	}
}

// TestBuildWebMountsTheSyncSeamOnTheOtherSyncRoutes pins the same property on
// the two routes that already used the seam: the metadata table and the
// ciphertext export must not answer 503 merely because a collaborator was
// omitted from the literal. A nil seam would answer 503 from each handler's
// first line for EVERY caller; a mounted one reaches the pool-less store and
// answers a store error as a 500.
func TestBuildWebMountsTheSyncSeamOnTheOtherSyncRoutes(t *testing.T) {
	cfg := &config.Config{BaseURL: "http://127.0.0.1:0", Env: config.EnvDev}
	sessions := web.NewSessionService(&pinSessionStore{}, web.SessionConfig{
		TTL: time.Hour, BaseURL: cfg.BaseURL, Env: cfg.Env,
	})
	minted, err := sessions.SignIn(t.Context(), "user-pin")
	if err != nil {
		t.Fatalf("SignIn() = %v, want a session id", err)
	}

	handler, err := buildWeb(&store.PG{}, sessions, nil, nil, nil, nil,
		server.NewControlStreams(), nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() = %v, want no error over a *store.PG", err)
	}
	if handler == nil {
		t.Fatal("buildWeb() over a *store.PG = nil, want the website")
	}

	for _, path := range []string{"/sync", "/sync/export"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: "lever_session", Value: minted})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code == http.StatusServiceUnavailable {
			t.Errorf("GET %s = 503 (body %q): buildWeb's WebsiteConfig literal must carry a "+
				"non-nil Sync seam for this route too. A nil seam answers 503 from the handler's "+
				"first line for EVERY caller; over a *store.PG the seam is built and the pool-less "+
				"store answers a wrapped store error as a 500.", path, rec.Body.String())
		}
		if rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed {
			t.Errorf("GET %s = %d (body %q), want the route mounted through web.NewRouter",
				path, rec.Code, rec.Body.String())
		}
	}
}

// TestBuildWebLeavesThePreferencesSeamNilWithoutAKey pins the other half of the mount:
// a deployment with no LEVER_SETTINGS_MASTER_KEY cannot seal a credential, so the seam
// is a real nil and the page answers 503 — not a typed-nil interface that would panic
// on the first call. This is preferencesViewFor's nil branch seen through buildWeb.
func TestBuildWebLeavesThePreferencesSeamNilWithoutAKey(t *testing.T) {
	cfg := &config.Config{BaseURL: "http://127.0.0.1:0", Env: config.EnvDev}
	sessions := web.NewSessionService(&pinSessionStore{}, web.SessionConfig{
		TTL: time.Hour, BaseURL: cfg.BaseURL, Env: cfg.Env,
	})
	minted, err := sessions.SignIn(t.Context(), "user-pin")
	if err != nil {
		t.Fatalf("SignIn() = %v, want a session id", err)
	}

	handler, err := buildWeb(&store.PG{}, sessions, nil, nil, nil, nil,
		server.NewControlStreams(), nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() = %v, want no error over a *store.PG", err)
	}
	if handler == nil {
		t.Fatal("buildWeb() over a *store.PG = nil, want the website")
	}

	req := httptest.NewRequest(http.MethodGet, "/settings/notifications", nil)
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: minted})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET /settings/notifications with no master key = %d (body %q), want 503: "+
			"a keyless deployment cannot seal a credential, and preferencesViewFor must "+
			"return a real nil rather than a typed-nil interface that would panic",
			rec.Code, rec.Body.String())
	}
}
