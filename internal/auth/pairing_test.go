package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHashToken bounds HashToken against published SHA-256 vectors from OUTSIDE
// the code under test.
//
// The expected values are properties of SHA-256, not of this implementation.
// Each was computed on this box with `printf '%s' <input> | sha256sum` — note
// the printf, because a trailing newline changes the digest and a test that
// hashed a newline-terminated string would fail for the wrong reason. So the
// values are pinned rather than derived from the implementation: if the helper
// ever stops being a plain SHA-256 hex digest, stored hashes from a previous
// deploy stop matching and every device is locked out.
//
// THE FOURTH VECTOR IS A SHARED PIN, NOT A FOURTH OPINION. Its input and digest
// are asserted verbatim by TestHashShapeIsSHA256Hex in
// internal/store/store_pairing_test.go, which asserts them against the store's
// own local hashToken. internal/store may not import internal/auth and this
// package may not import internal/store, so neither can call the other; the
// shared literal is the strongest pin the dependency rule allows. If either
// implementation starts hashing twice, or otherwise diverges, the test on that
// side goes red — and because the expectation is a constant neither side
// computes, the pin cannot be satisfied by changing both sides together.
// docs/research/token-hash-parity.md records the invariant and what remains
// unproven.
func TestHashToken(t *testing.T) {
	// SHA-256 of the empty string, the canonical published vector.
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "empty",
			input: "",
			want:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name:  "abc",
			input: "abc",
			want:  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		},
		{
			name:  "device token shape",
			input: "lever_dev_deadbeef",
			want:  "af0f9cbcc8051911a20338353fbebc2909d61e2d32b1e9df7e31b143fc53e562",
		},
		{
			// The shared parity vector: identical input and digest in
			// TestHashShapeIsSHA256Hex in internal/store/store_pairing_test.go.
			// Do not edit one side of this pair alone.
			name:  "shared parity vector",
			input: "lever_dev_ParityVector00000000000000000000000000000000000000",
			want:  "b3bf065e16ad58d2d16f93d90c30a97810adfb2ba578489e62a7bf69d7ec9780",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := HashToken(tc.input)
			if len(got) != 64 {
				t.Fatalf("HashToken(%q) length = %d, want 64 hex chars", tc.input, len(got))
			}
			if _, err := hex.DecodeString(got); err != nil {
				t.Fatalf("HashToken(%q) = %q is not lowercase hex: %v", tc.input, got, err)
			}
			if tc.want != "" && got != tc.want {
				t.Errorf("HashToken(%q) = %s, want %s", tc.input, got, tc.want)
			}
		})
	}
}

func TestHashTokenIsStableAndDistinct(t *testing.T) {
	// Two separate calls, both bound to variables: comparing two identical
	// inline expressions would be a tautology a reader could not tell from a
	// real determinism check.
	first, second := HashToken("same"), HashToken("same")
	if first != second {
		t.Error("HashToken is not deterministic, lookups would never hit")
	}
	if HashToken("a") == HashToken("b") {
		t.Error("HashToken collides across different inputs")
	}
}

func TestConstantTimeEqual(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want bool
	}{
		{"equal", "token", "token", true},
		{"both empty", "", "", true},
		{"different", "token", "tokend", false},
		{"prefix", "token", "tok", false},
		{"case differs", "Token", "token", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := constantTimeEqual(tc.a, tc.b); got != tc.want {
				t.Errorf("constantTimeEqual(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

// fakeVerifier is the injected TokenVerifier the middleware is tested against.
type fakeVerifier struct {
	// tokens maps a raw token to the device it authenticates.
	tokens map[string]Device
	// err, when set, is returned for every call.
	err error
	// calls records the raw tokens the middleware passed in.
	calls []string
}

func (f *fakeVerifier) VerifyDeviceToken(_ context.Context, token string) (Device, error) {
	f.calls = append(f.calls, token)
	if f.err != nil {
		return Device{}, f.err
	}
	d, ok := f.tokens[token]
	if !ok {
		return Device{}, ErrInvalidToken
	}
	return d, nil
}

func TestRequireDeviceToken(t *testing.T) {
	const (
		valid   = "lever_dev_0123456789abcdef"
		revoked = "lever_dev_revoked0000000"
	)

	tests := []struct {
		name       string
		header     string // Authorization header value; "" means no header
		verifier   TokenVerifier
		resolver   ScopeResolver // nil means "the route wants ScopeDevice", see the loop
		wantStatus int
		wantDevice string // expected device id in context, "" means none
		wantErr    string // expected substring in the error body
	}{
		{
			name:       "missing header is unauthorized",
			header:     "",
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Name: "laptop", Scope: ScopeDevice}}},
			wantStatus: http.StatusUnauthorized,
			wantErr:    "missing bearer token",
		},
		{
			name:       "wrong scheme is unauthorized",
			header:     "Basic dXNlcjpwYXNz",
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Scope: ScopeDevice}}},
			wantStatus: http.StatusUnauthorized,
			wantErr:    "expected Authorization: Bearer",
		},
		{
			name:       "lowercase scheme is accepted",
			header:     "bearer " + valid,
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Name: "laptop", Scope: ScopeDevice}}},
			wantStatus: http.StatusOK,
			wantDevice: "dev-1",
		},
		{
			name:       "empty token is unauthorized",
			header:     "Bearer ",
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Scope: ScopeDevice}}},
			wantStatus: http.StatusUnauthorized,
			wantErr:    "missing bearer token",
		},
		{
			name:       "unknown token is invalid",
			header:     "Bearer not-a-real-token",
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Scope: ScopeDevice}}},
			wantStatus: http.StatusUnauthorized,
			wantErr:    "invalid token",
		},
		{
			name:       "revoked token is unauthorized",
			header:     "Bearer " + revoked,
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Scope: ScopeDevice}}},
			wantStatus: http.StatusUnauthorized,
			wantErr:    "invalid token",
		},
		{
			name:       "valid token authenticates",
			header:     "Bearer " + valid,
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Name: "laptop", Scope: ScopeDevice}}},
			wantStatus: http.StatusOK,
			wantDevice: "dev-1",
		},
		{
			name:       "verifier failure is service unavailable",
			header:     "Bearer " + valid,
			verifier:   &fakeVerifier{err: errors.New("database is unreachable")},
			wantStatus: http.StatusServiceUnavailable,
			wantErr:    "token lookup failed",
		},
		{
			name:       "extra whitespace around the token is trimmed",
			header:     "Bearer   " + valid + "  ",
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Scope: ScopeDevice}}},
			wantStatus: http.StatusOK,
			wantDevice: "dev-1",
		},
		{
			// The token authenticates — the verifier is satisfied — and the
			// route names a scope it does not carry. 403, not 401: who the
			// caller is was never in doubt.
			name:       "scope mismatch is forbidden",
			header:     "Bearer " + valid,
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Name: "laptop", Scope: ScopeDevice}}},
			resolver:   func(*http.Request) (ScopeSet, bool) { return ScopeSet{"devices:read"}, true },
			wantStatus: http.StatusForbidden,
			wantErr:    "insufficient scope",
		},
		{
			// ok == false: the route declared no requirement. That is a
			// server-side gap and answers 503, never a grant — treating it as
			// "nothing required" would make every undeclared protected route
			// public.
			name:       "undeclared route is unavailable",
			header:     "Bearer " + valid,
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Name: "laptop", Scope: ScopeDevice}}},
			resolver:   func(*http.Request) (ScopeSet, bool) { return ScopeSet{}, false },
			wantStatus: http.StatusServiceUnavailable,
			wantErr:    "route scope is not declared",
		},
		{
			// ok == true with an EMPTY set is a third thing, and it is not a
			// grant. Covers documents that an empty set covers nothing, so this
			// is a resolver table that declared a requirement it cannot satisfy:
			// a bug in the caller's table, and in an authorisation layer that
			// fails closed rather than serving. The device below carries
			// ScopeDevice, so a "nothing required means everything" reading
			// would wave it through with a 200.
			name:       "empty declared scope is forbidden, not granted",
			header:     "Bearer " + valid,
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Name: "laptop", Scope: ScopeDevice}}},
			resolver:   func(*http.Request) (ScopeSet, bool) { return ScopeSet{}, true },
			wantStatus: http.StatusForbidden,
			wantErr:    "insufficient scope",
		},
		{
			// The same fact through a nil set, which is the other spelling of
			// "declared and empty" Go lets a caller return. Covers covers nothing
			// either, so the arm must not special-case it.
			name:       "nil declared scope is forbidden, not granted",
			header:     "Bearer " + valid,
			verifier:   &fakeVerifier{tokens: map[string]Device{valid: {ID: "dev-1", Name: "laptop", Scope: ScopeDevice}}},
			resolver:   func(*http.Request) (ScopeSet, bool) { return nil, true },
			wantStatus: http.StatusForbidden,
			wantErr:    "insufficient scope",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotDevice Device
			var sawDevice bool

			// A case with no resolver means "this route wants the default
			// scope", which every authenticating fake above carries — so the
			// nine original cases keep the statuses they had before scopes
			// existed. An explicit resolver overrides it.
			resolver := tc.resolver
			if resolver == nil {
				resolver = func(*http.Request) (ScopeSet, bool) { return ScopeSet{ScopeDevice}, true }
			}

			handler := RequireDeviceToken(tc.verifier, resolver)(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					gotDevice, sawDevice = DeviceFrom(r.Context())
					w.WriteHeader(http.StatusOK)
				}))

			req := httptest.NewRequest(http.MethodGet, "/v1/anything", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d (body %q)", rec.Code, tc.wantStatus, rec.Body.String())
			}

			if tc.wantDevice != "" {
				if !sawDevice {
					t.Fatal("DeviceFrom found no device in the request context, want one injected")
				}
				if gotDevice.ID != tc.wantDevice {
					t.Errorf("context device id = %q, want %q", gotDevice.ID, tc.wantDevice)
				}
			} else if sawDevice {
				t.Errorf("device %v leaked into context for a rejected request", gotDevice)
			}

			if tc.wantErr != "" {
				if !strings.Contains(rec.Body.String(), tc.wantErr) {
					t.Errorf("body = %q, want it to mention %q", rec.Body.String(), tc.wantErr)
				}
			}
		})
	}
}

func TestRequireDeviceTokenPassesRawTokenToVerifier(t *testing.T) {
	// The verifier receives the raw token, not a hash: hashing is the store's
	// business inside the verifier, and the middleware must not pre-hash or the
	// lookup would be computed twice against different inputs.
	v := &fakeVerifier{tokens: map[string]Device{"tok": {ID: "d", Scope: ScopeDevice}}}
	handler := RequireDeviceToken(v, func(*http.Request) (ScopeSet, bool) {
		return ScopeSet{ScopeDevice}, true
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/v1/x", nil)
	req.Header.Set("Authorization", "Bearer tok")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if len(v.calls) != 1 || v.calls[0] != "tok" {
		t.Errorf("verifier saw %v, want exactly [\"tok\"]", v.calls)
	}
}

func TestRequireDeviceTokenDoesNotLeakTheTokenIntoResponse(t *testing.T) {
	// The token is a bearer secret: it must not be echoed back in the response
	// body or headers, and the injected device must not carry it.
	v := &fakeVerifier{tokens: map[string]Device{"secret-token-value": {ID: "d", Scope: ScopeDevice}}}

	var injected Device
	handler := RequireDeviceToken(v, func(*http.Request) (ScopeSet, bool) {
		return ScopeSet{ScopeDevice}, true
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		injected, _ = DeviceFrom(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/v1/x", nil)
	req.Header.Set("Authorization", "Bearer secret-token-value")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if strings.Contains(rec.Body.String(), "secret-token-value") {
		t.Errorf("response body %q echoes the bearer token", rec.Body.String())
	}
	for name, vals := range rec.Header() {
		for _, val := range vals {
			if strings.Contains(val, "secret-token-value") {
				t.Errorf("response header %s echoes the bearer token", name)
			}
		}
	}
	if strings.Contains(injected.String(), "secret-token-value") {
		t.Errorf("injected device %q carries the token, want identity only", injected)
	}
}

func TestNewDeviceTokenIsUnpredictable(t *testing.T) {
	seen := make(map[string]bool, 100)
	for range 100 {
		tok, err := NewDeviceToken()
		if err != nil {
			t.Fatalf("NewDeviceToken() returned an error: %v", err)
		}
		if !strings.HasPrefix(tok, TokenPrefix) {
			t.Errorf("NewDeviceToken() = %q, want the %q prefix", tok, TokenPrefix)
		}
		if len(tok) < 32 {
			t.Errorf("NewDeviceToken() = %q has %d chars, want at least 32", tok, len(tok))
		}
		if strings.ContainsAny(tok, "+/=") {
			t.Errorf("NewDeviceToken() = %q contains padding or non-URL-safe characters", tok)
		}
		if seen[tok] {
			t.Fatalf("NewDeviceToken() produced a duplicate: %q", tok)
		}
		seen[tok] = true
	}
}

func TestNewPairingCodeIsUnpredictable(t *testing.T) {
	seen := make(map[string]bool, 100)
	for range 100 {
		code, err := NewPairingCode()
		if err != nil {
			t.Fatalf("NewPairingCode() returned an error: %v", err)
		}
		if !strings.HasPrefix(code, PairingCodePrefix) {
			t.Errorf("NewPairingCode() = %q, want the %q prefix", code, PairingCodePrefix)
		}
		if seen[code] {
			t.Fatalf("NewPairingCode() produced a duplicate: %q", code)
		}
		seen[code] = true
	}
}

func TestErrNotImplementedMessagePointsAtTheCard(t *testing.T) {
	if !strings.Contains(ErrNotImplemented.Error(), "not implemented") {
		t.Errorf("ErrNotImplemented = %q, should say it is unimplemented", ErrNotImplemented)
	}
}

func TestDeviceFromOnEmptyContext(t *testing.T) {
	d, ok := DeviceFrom(context.Background())
	if ok {
		t.Errorf("DeviceFrom(context.Background()) = %v, want no device", d)
	}
	if d.ID != "" {
		t.Errorf("DeviceFrom returned a device with id %q, want the zero Device", d.ID)
	}
}

func TestDeviceRedactsNothingButCarriesNoSecret(t *testing.T) {
	// Device is what handlers read out of the context. It must carry identity
	// only — no token, no hash — so it is safe to log.
	d := Device{ID: "dev-1", Name: "laptop"}
	got := d.String()
	if !strings.Contains(got, "dev-1") {
		t.Errorf("Device.String() = %q, want it to name the device", got)
	}
	if strings.Contains(got, "token") {
		t.Errorf("Device.String() = %q, want no token-shaped field mentioned", got)
	}
}
