// The email half of the flow: the `email` scope the flow asks for, `Identity.Email`
// and `Identity.EmailVerified` as they reach the caller from flow.Complete, and
// the pin that widening Identity did not widen what an Identity renders as.
//
// WHY THIS IS A NEW FILE RATHER THAN ADDITIONS TO flow_test.go. That file was
// already at 593 lines when this card started, so the two tests it needed here
// took it past AGENTS.md's 600-line tripwire at 702 — and the rule for a file
// about to be grown is a split in the same commit, not a follow-up card: "a file
// you are about to grow past ~600 lines is split in the same commit that grows
// it". flow.go stays whole and its tests split along the same line, which is the
// line 4f78ce9 drew: flow_test.go keeps state, nonce, PKCE, the authorize URL, the
// callback controls and the labelled-identity contract; this file owns everything
// the email card added. verify_email_test.go is the same split one layer down, and
// these tests are its flow-level counterpart — the comment on
// TestCompleteCarriesTheEmailClaims below is what says so.
//
// The authorize URL is here rather than in flow_test.go for one reason, and it is
// a subject reason rather than a line count: the authorize URL is the ONLY place
// the email card changed anything on the way out, because the scope the URL
// carries is what makes a provider return an `email` claim at all. flowScope has
// exactly one build site — flow.go:308 — and TestAuthorizeURLCarriesEveryParameter
// is its only assertion, sitting beside state, nonce, PKCE and the redirect URI.
// Read the three tests here in order and they are one chain: the URL asks for the
// scope, Complete passes the claims that scope buys through, and Identity.String
// refuses to log the address. Moving the whole test and its only helper,
// mustParseQuery, is what lets flow.go's authorize-URL construction and this chain
// be read in two passes instead of one.
//
// The tests in this file were MOVED from flow_test.go, not written here: the
// bodies are byte-for-byte what they were, and only this header is new.

package oidc

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestAuthorizeURLCarriesEveryParameter is the union of controls 1, 2 and 5: the
// URL the browser is sent to carries state, nonce, the S256 code challenge, the
// method, and lever's exact redirect URI.
//
// The scope is `openid email` and not `openid` alone, which is the one row here
// that a card changed rather than a control it added: under `openid` by itself no
// major provider returns an `email` claim at all, so there was no address for
// lever to notify. ADR 0008 records the cost — it changes the provider consent
// screen for EVERY deployment at once, because no per-provider scope config
// exists.
func TestAuthorizeURLCarriesEveryParameter(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	rawURL, err := f.AuthorizeURL(pending)
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}

	query := mustParseQuery(t, rawURL)
	for name, want := range map[string]string{
		"response_type":         "code",
		"client_id":             testClientID,
		"redirect_uri":          testRedirectURI,
		"scope":                 "openid email",
		"state":                 pending.State,
		"nonce":                 pending.Nonce,
		"code_challenge":        pending.Challenge,
		"code_challenge_method": "S256",
	} {
		if got := query.Get(name); got != want {
			t.Errorf("authorize URL %s = %q, want %q", name, got, want)
		}
	}
}

// TestAuthorizeURLIsBuiltFromTheConfiguredIssuer checks the URL goes to the
// provider the operator configured, and not to anything a token or a callback
// proposed.
//
// It also pins the two query parameters the flow puts on that URL. They are what
// the browser carries to the provider, and TestCompleteReturnsTheLabelledIdentity
// signs its ID token with pending.Nonce — so a token that verifies is proof the
// nonce the flow minted is the nonce the URL carried and the nonce the token came
// back with, which is the whole of the nonce control.
func TestAuthorizeURLIsBuiltFromTheConfiguredIssuer(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	rawURL, err := f.AuthorizeURL(pending)
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}
	if !strings.HasPrefix(rawURL, fx.authURL()+"?") {
		t.Errorf("authorize URL %q does not start at the configured authorization endpoint %q", rawURL, fx.authURL())
	}

	query, err := url.ParseQuery(strings.TrimPrefix(rawURL, fx.authURL()+"?"))
	if err != nil {
		t.Fatalf("parse the authorize URL's query: %v", err)
	}
	if got := query.Get("nonce"); got != pending.Nonce {
		t.Errorf("authorize nonce = %q, want the flow's own %q", got, pending.Nonce)
	}
	if got := query.Get("state"); got != pending.State {
		t.Errorf("authorize state = %q, want the flow's own %q", got, pending.State)
	}
}

// mustParseQuery parses a URL and returns its query, failing the test otherwise.
func mustParseQuery(t *testing.T, rawURL string) url.Values {
	t.Helper()

	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	return u.Query()
}

// TestCompleteCarriesTheEmailClaims is the same happy path with the two claims
// present, and it is the assertion that the flow — not just Verify — passes the
// address through.
//
// Every layer between here and the database has its own test (Verify's in
// verify_email_test.go, the store's in internal/store, the adapter's in
// cmd/lever/web_test.go). This one covers the layer that could silently drop the
// claim while every other layer was green: flow.Complete builds its Identity
// from a claims value by hand, and adding a field to `claims` without adding it
// to that literal compiles cleanly and yields a permanently empty address.
func TestCompleteCarriesTheEmailClaims(t *testing.T) {
	for _, tc := range []struct {
		name         string
		extra        map[string]any
		wantEmail    string
		wantVerified bool
	}{
		{
			name:         "verified, as a JSON boolean",
			extra:        map[string]any{"email": "u@example.com", "email_verified": true},
			wantEmail:    "u@example.com",
			wantVerified: true,
		},
		{
			name:         "verified, as a JSON string",
			extra:        map[string]any{"email": "u@example.com", "email_verified": "true"},
			wantEmail:    "u@example.com",
			wantVerified: true,
		},
		{
			name:         "unverified, which Task 3's delivery gate must then refuse",
			extra:        map[string]any{"email": "u@example.com", "email_verified": false},
			wantEmail:    "u@example.com",
			wantVerified: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := newRSAKeyPair(t, "rsa-1")
			fx := newIdP(t, pair)
			f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

			fx.setToken("")
			pending, err := f.Begin(context.Background())
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}

			claims := baseClaims()
			claims.Nonce = pending.Nonce
			claims.Issuer = fakeIssuer
			claims.ExtraClaims = tc.extra
			fx.setToken(pair.sign(t, claims.claims(time.Now())))

			identity, err := f.Complete(context.Background(), pending, "the-authorization-code")
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if identity.Email != tc.wantEmail {
				t.Errorf("Email = %q, want %q", identity.Email, tc.wantEmail)
			}
			if identity.EmailVerified != tc.wantVerified {
				t.Errorf("EmailVerified = %v, want %v", identity.EmailVerified, tc.wantVerified)
			}
		})
	}
}

// TestIdentityStringCarriesNoEmail pins that widening Identity did not widen
// what an Identity logs as.
//
// Identity.String's own doc says it exists "so an identity can never be logged
// as a raw struct that a future field could turn into a leak", and an email
// address is the first field this type carries that is closer to personal data
// than an issuer label and a `sub` are. Adding the address to String would undo
// the one thing the method is for, so the assertion is that the rendering is
// byte-for-byte what it was before the field existed.
func TestIdentityStringCarriesNoEmail(t *testing.T) {
	id := Identity{
		Label:         "authentik",
		Subject:       "sub-1",
		Issuer:        "https://id.example.com",
		Email:         "someone@example.com",
		EmailVerified: true,
	}
	want := "identity authentik/sub-1"
	if got := id.String(); got != want {
		t.Errorf("Identity.String() = %q, want %q: the address is not identity-for-logging "+
			"and must not appear in a rendered identity", got, want)
	}
}
