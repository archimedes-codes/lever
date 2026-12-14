// The flow half: state, nonce and PKCE generation, the authorize URL, and the
// callback exchange.
//
// go-oidc does discovery — reached through discoverProviderViaLibrary, the one
// place this package imports it. It does NOT do the signature check lever runs,
// `state`, PKCE enforcement or `nonce` — its own doc says so for the nonce, and
// its RemoteKeySet.VerifySignature doc says the caller "MUST NOT call this
// method directly" — and those are where the CVE record actually lives:
//
//   - fastify/oauth2 CVE-2026-110008: the state cookie survived the callback, so
//     "the documented single-use guarantee … does not hold".
//   - x/oauth2 provides S256ChallengeOption but nothing enforces its presence,
//     and RFC 9700 says a public client MUST use PKCE.
//   - go-oidc's doc: "Verify does NOT do nonce validation, which is the caller's
//     responsibility."
//
// # Who consumes a flow
//
// This package mints a PendingFlow, hands it to the caller to serialise into its
// own cookie, and verifies it when handed back. It holds no cookies and no HTTP
// state, so SINGLE USE IS THE CALLER'S JOB: a caller that keeps a PendingFlow
// after a callback has answered it has rebuilt CVE-2026-110008. The state is
// never bound to a client address — ADR 0003 records why: the binding is void
// against a renamer, and its presence invites the false confidence that a CSRF
// check exists when it only looks like one.

package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// randomValueBytes is the entropy behind state, nonce and the PKCE verifier.
// 32 bytes is 256 bits: past the 128-bit floor RFC 7636 §4.1 sets for a code
// verifier, and past the >80-bit floor gitea documents for a session id.
const randomValueBytes = 32

// pkceMethod is the only PKCE method lever sends. RFC 7636 also permits "plain",
// which sends the secret it is meant to protect, so "plain" is never constructed
// and never accepted.
const pkceMethod = "S256"

// flowScope is the scope every flow asks for: "openid" and "email".
//
// "openid" is what makes the response an OIDC response at all. "email" is what
// makes an `email` claim arrive, and it is a SEPARATE scope because under
// "openid" alone no major provider returns one — Google documents `email` as
// "provided only if you included the `email` scope", Keycloak needs its built-in
// `email` client scope, Entra ID needs an optional claim, and GitHub's OIDC token
// carries none. lever notifies the owning human, so an address has to exist
// somewhere, and the OIDC email of record is where it comes from (ADR 0008).
//
// IT WIDENS GLOBALLY, AND THAT IS A STATED COST RATHER THAN AN OVERSIGHT. There
// is no per-provider scope configuration — ProviderConfig has no scope field — so
// one constant here changes the provider consent screen for EVERY deployment at
// once, including the ones that never notify anybody. Per-provider scope is 6+
// sites and is not this card; the widening is one line and zero plumbing, because
// this constant is the only build site (grep flowScope returns the comment, the
// const, and the one query.Set).
//
// What the flow asks for is not what lever ACTS on: `email_verified` is the gate,
// it is decoded by stringAsBool at the claim boundary, and it is enforced at
// DELIVERY rather than at login. A provider that sends an unverified address
// yields a row nobody is mailed to, which is a silent no-op by design and not a
// login failure.
const flowScope = "openid email"

// flowInput is what a flow needs from configuration. It is a struct of plain
// values rather than a *config.Config for the reason ProviderConfig gives: this
// package imports nothing of ours.
type flowInput struct {
	// label is the provider namespace this flow belongs to.
	label string
	// issuer is the configured issuer URL, used for discovery and for the exact
	// `iss` match.
	issuer string
	// clientID is the RP's OAuth2 client id.
	clientID string
	// clientSecret is the RP's secret, empty for a public client. It is never
	// logged and never echoed in an error.
	clientSecret string
	// redirectURI is lever's own callback URL. It is the one constant the exact
	// redirect match compares against.
	redirectURI string
	// discovery fetches the provider's metadata. It is a field so a test can
	// stand up a fixture IdP without a network.
	discovery discoveryFunc
	// httpClient is the client every outbound call goes through.
	httpClient *http.Client
}

// discoveryFunc fetches a provider's metadata. Production is
// discoverProviderViaLibrary, which reaches go-oidc's NewProvider; a test points
// the seam at a fixture.
type discoveryFunc func(ctx context.Context, issuer string) (*providerMetadata, error)

// flow is one configured provider's client: the endpoints discovery found, the
// credentials, and the redirect URI lever sends the browser back to.
//
// It is built once, at startup, and read concurrently afterwards, so it holds no
// per-request state beyond the last Begin's state and nonce. The caller owns the
// per-request state, which is a PendingFlow.
type flow struct {
	label        string
	issuer       string
	clientID     string
	clientSecret string
	redirectURI  string

	// authURL is the provider's authorization endpoint, from discovery.
	authURL string
	// tokenURL is the provider's token endpoint, from discovery.
	tokenURL string
	// verifier checks the ID token the token endpoint returns.
	verifier *idTokenVerifier
	// client is the HTTP client every outbound call goes through.
	client *http.Client

	// issuedState is the state the flow's most recent Begin minted, and
	// issuedNonce the nonce it minted alongside it. Complete compares the caller's
	// copy against THESE, in constant time.
	//
	// They are the flow's own values rather than the caller's on purpose:
	// comparing the caller's copy against itself would always pass, and the point
	// of the check is that the value came back from the browser rather than from
	// the party being checked.
	issuedState string
	issuedNonce string
	// issuedVerifier is the PKCE verifier the flow's most recent Begin minted.
	// Exchange needs it because Exchange takes only a code; a caller that goes
	// through Complete directly supplies its own copy.
	issuedVerifier string
}

// PendingFlow is the state of one authorization attempt, and it is the whole
// surface the HTTP layer needs in order to store and consume a flow.
//
// # The caller MUST consume it once
//
// A caller stores the serialised form in an HttpOnly cookie at initiation and
// DELETES that cookie when the callback is answered, whether or not the callback
// succeeded. Keeping it is fastify/oauth2's CVE-2026-110008: the state cookie
// survived the callback and "the documented single-use guarantee … does not
// hold".
//
// The fields are exported so the caller can serialise them. None of them may be
// logged: state, nonce and the PKCE verifier are all credentials for one flow.
type PendingFlow struct {
	// State is the CSRF token, unpadded base64url from 32 random bytes.
	State string
	// Nonce is the replay token bound into the ID token, unpadded base64url from
	// 32 random bytes.
	Nonce string
	// Verifier is the PKCE code verifier. It never leaves the server: only its
	// S256 challenge is sent to the provider.
	Verifier string
	// Challenge is BASE64URL(SHA256(Verifier)), the value the provider sees. It
	// is carried for the caller's convenience; AuthorizeURL and exchange both
	// recompute it from Verifier rather than trusting it.
	Challenge string
	// Method is the PKCE method, always "S256".
	Method string
}

// newFlow builds one provider's client, fetching discovery.
//
// Discovery happens HERE and not per request, so a hit on /auth/login cannot
// trigger an outbound fetch. The production fetch is go-oidc's NewProvider,
// reached through discoverProviderViaLibrary; the JWKS key set underneath the
// verifier is lever's own and is miss-driven with a single refetch, which is the
// shape the spec recommends for keys that rotate.
func newFlow(ctx context.Context, in flowInput) (*flow, error) {
	if strings.TrimSpace(in.label) == "" {
		return nil, fmt.Errorf("oidc: build flow: %w", errMissingLabel)
	}
	if in.issuer == "" || in.clientID == "" {
		return nil, fmt.Errorf("oidc: build flow for %s: %w", in.label, ErrNotConfigured)
	}
	if in.redirectURI == "" {
		// The redirect URI is the one constant the exact match compares against.
		// A flow with none cannot be checked, and an unchecked redirect is the
		// whole of CVE-2021-21291.
		return nil, fmt.Errorf("oidc: build flow for %s: %w", in.label, ErrRedirectMismatch)
	}
	// The HTTP client is defaulted BEFORE the discovery closure is built, because
	// the closure captures it: capturing a nil client would hand the library a
	// nil client through ClientContext, and go-oidc's doRequest would then fall
	// back to http.DefaultClient anyway — the same client, but by accident rather
	// than by construction, and a reader could not tell which was meant.
	if in.httpClient == nil {
		in.httpClient = http.DefaultClient
	}
	if in.discovery == nil {
		// Production discovery is go-oidc's NewProvider, reached through the
		// wrapper that converts its errors and re-checks its gaps. The seam
		// stays a discoveryFunc so a test can point it at a fixture.
		label, issuer, client := in.label, in.issuer, in.httpClient
		in.discovery = func(ctx context.Context, _ string) (*providerMetadata, error) {
			return discoverProviderViaLibrary(ctx, label, issuer, client)
		}
	}

	metadata, err := in.discovery(ctx, in.issuer)
	if err != nil {
		// The error is wrapped and adds no secret: an error message is a log
		// line, and a startup error gets pasted into an issue tracker.
		return nil, fmt.Errorf("oidc: discover %s: %w", in.label, err)
	}

	verifier, err := newIDTokenVerifier(in.issuer, in.clientID, metadata, in.httpClient)
	if err != nil {
		return nil, fmt.Errorf("oidc: verifier for %s: %w", in.label, err)
	}

	return &flow{
		label:        in.label,
		issuer:       in.issuer,
		clientID:     in.clientID,
		clientSecret: in.clientSecret,
		redirectURI:  in.redirectURI,
		authURL:      metadata.AuthorizationEndpoint,
		tokenURL:     metadata.TokenEndpoint,
		verifier:     verifier,
		client:       in.httpClient,
	}, nil
}

// Label returns the provider namespace this flow belongs to.
//
// It is configuration rather than a claim, which is the whole of ADR 0003's
// subject-scoping decision, and it is exported on the unexported type so a test
// can prove two providers did not cross over.
func (f *flow) Label() string { return f.label }

// Issuer returns the configured issuer this flow verifies against.
func (f *flow) Issuer() string { return f.issuer }

// RedirectURI returns lever's callback URL, the constant the exact match uses.
func (f *flow) RedirectURI() string { return f.redirectURI }

// Begin mints the state, nonce and PKCE pair for one authorization attempt.
//
// Every value comes from crypto/rand, so two flows never share one and an
// attacker who has seen a previous state cannot reuse it.
func (f *flow) Begin(_ context.Context) (PendingFlow, error) {
	state, err := randomBytes()
	if err != nil {
		return PendingFlow{}, fmt.Errorf("oidc: begin flow for %s: %w", f.label, err)
	}
	nonce, err := randomBytes()
	if err != nil {
		return PendingFlow{}, fmt.Errorf("oidc: begin flow for %s: %w", f.label, err)
	}
	verifier, err := randomBytes()
	if err != nil {
		return PendingFlow{}, fmt.Errorf("oidc: begin flow for %s: %w", f.label, err)
	}

	pending := PendingFlow{
		State:     encodeRandom(state),
		Nonce:     encodeRandom(nonce),
		Verifier:  encodeRandom(verifier),
		Challenge: s256Challenge(encodeRandom(verifier)),
		Method:    pkceMethod,
	}

	// The flow remembers what it issued, because that is what Complete compares
	// the caller's copy against.
	f.issuedState = pending.State
	f.issuedNonce = pending.Nonce
	f.issuedVerifier = pending.Verifier
	return pending, nil
}

// AuthorizeURL builds the URL the browser is sent to.
//
// It carries state, nonce, the S256 code challenge, the method, and lever's exact
// redirect URI. The nonce is sent as an authorization parameter so the ID token
// comes back carrying it, which is what makes the nonce check possible at all.
func (f *flow) AuthorizeURL(pending PendingFlow) (string, error) {
	if f.authURL == "" {
		return "", fmt.Errorf("oidc: authorize url for %s: %w", f.label, ErrNotConfigured)
	}
	if pending.State == "" || pending.Nonce == "" || pending.Verifier == "" {
		return "", fmt.Errorf("oidc: authorize url for %s: %w", f.label, ErrStateMismatch)
	}

	built, err := url.Parse(f.authURL)
	if err != nil {
		return "", fmt.Errorf("oidc: authorize url for %s: %w", f.label, err)
	}

	query := url.Values{}
	query.Set("response_type", "code")
	query.Set("client_id", f.clientID)
	query.Set("redirect_uri", f.redirectURI)
	query.Set("scope", flowScope)
	query.Set("state", pending.State)
	query.Set("nonce", pending.Nonce)
	// The challenge is recomputed from the verifier rather than read off the
	// struct, so a caller that tampered with the Challenge field cannot weaken
	// the PKCE binding.
	query.Set("code_challenge", s256Challenge(pending.Verifier))
	query.Set("code_challenge_method", pkceMethod)

	built.RawQuery = query.Encode()
	return built.String(), nil
}

// Complete runs the callback half of the flow: it checks `state` against the
// value the flow issued, exchanges the code, verifies the ID token, checks the
// nonce against the value the flow issued, and returns the identity.
//
// The state check runs FIRST and before the token endpoint is contacted, so a
// forged callback costs the provider nothing. Every error carries no secret and
// no token: oauth2-proxy's GHSA-hhqp-vx7f-5c6m dumped full requests WITH
// credentials into logs from a callback error path.
//
// `pending` is the caller's copy of the flow it stored at initiation. Comparing
// it here is this package's half of the CSRF check; the other half — deleting the
// caller's cookie when the callback is answered — is the caller's, and a caller
// that skips it has rebuilt CVE-2026-110008.
func (f *flow) Complete(ctx context.Context, pending PendingFlow, code string) (Identity, error) {
	if code == "" || pending.State == "" || pending.Nonce == "" || pending.Verifier == "" {
		// An empty pending flow is a caller that lost its cookie, and an empty
		// code is a callback the provider never issued. Both are refusals under
		// the same sentinel, because from the server's side they are the same
		// fact: this callback does not complete a flow lever started.
		return Identity{}, fmt.Errorf("oidc: complete flow for %s: %w", f.label, ErrStateMismatch)
	}
	// The state is compared in constant time: it authorises one flow, so for the
	// length of that flow it is a credential even though it is not a long-lived
	// secret.
	if !constantTimeEqual(pending.State, f.issuedState) {
		return Identity{}, fmt.Errorf("oidc: complete flow for %s: %w", f.label, ErrStateMismatch)
	}

	token, err := f.exchange(ctx, pending, code)
	if err != nil {
		return Identity{}, err
	}

	claims, err := f.verifier.Verify(ctx, token, f.issuedNonce)
	if err != nil {
		return Identity{}, err
	}

	// The label is configuration and the subject is the provider's claim, verbatim.
	// The raw `iss` rides along for audit only and is never a key: ADR 0003.
	//
	// Email and EmailVerified are carried through unchanged. This literal is the
	// layer that could drop the claim while every other layer stayed green —
	// adding a field to `claims` without adding it here compiles cleanly and yields
	// a permanently empty address — which is why TestCompleteCarriesTheEmailClaims
	// in flow_test.go asserts it rather than leaving it to the layers either side.
	return Identity{
		Label:         f.label,
		Subject:       claims.Subject,
		Issuer:        claims.Issuer,
		Email:         derefEmail(claims.Email),
		EmailVerified: claims.EmailVerified,
	}, nil
}

// derefEmail collapses the verified claims' *string onto the Identity's string.
//
// The direction is one-way ON PURPOSE and the reverse conversion — back to a
// pointer — happens at the callback in internal/web, which is the one site that
// knows whether the provider sent a claim at all. See oidc.Identity.Email.
func derefEmail(email *string) string {
	if email == nil {
		return ""
	}
	return *email
}

// Exchange completes one authorization-code flow for this provider: it validates
// `state` and `nonce`, verifies the ID token, and returns the identity.
//
// This is the Verifier interface the HTTP layer branches on, and it exists so the
// caller can hold a Verifier without holding a PendingFlow. The caller still owns
// the cookie: Exchange consumes the state the flow last issued, so a caller that
// wants single-use enforcement must delete its cookie when the callback is
// answered. That is the caller's half, and PendingFlow documents it.
func (f *flow) Exchange(ctx context.Context, code string) (Identity, error) {
	return f.Complete(ctx, PendingFlow{
		State:    f.issuedState,
		Nonce:    f.issuedNonce,
		Verifier: f.issuedVerifier,
		Method:   pkceMethod,
	}, code)
}

// exchange posts the code to the token endpoint and returns the raw ID token.
//
// It carries the PKCE verifier, the client credentials and lever's exact redirect
// URI, and it echoes nothing back into an error.
func (f *flow) exchange(ctx context.Context, pending PendingFlow, code string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", f.redirectURI)
	form.Set("client_id", f.clientID)
	// The verifier is recomputed's challenge partner for the same reason
	// AuthorizeURL recomputes the challenge: what reaches the token endpoint must
	// be the value the flow minted, not one the caller supplied.
	form.Set("code_verifier", pending.Verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("oidc: exchange code for %s: %w", f.label, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if f.clientSecret != "" {
		// The secret goes in the Authorization header, which is what x/oauth2 does
		// and what keeps it out of the request body and out of any log that
		// renders a form.
		req.SetBasicAuth(f.clientID, f.clientSecret)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		// The request itself is never rendered: it carries the client secret in
		// its Authorization header and the code in its body.
		return "", fmt.Errorf("oidc: exchange code for %s: %w", f.label, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxTokenResponseBytes))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err != nil {
		return "", fmt.Errorf("oidc: exchange code for %s: %w", f.label, err)
	}
	if resp.StatusCode != http.StatusOK {
		// The status and the body are both withheld. A token endpoint's error body
		// can echo the request, and the body is never logged anywhere else either.
		return "", fmt.Errorf("oidc: exchange code for %s: token endpoint returned %s", f.label, resp.Status)
	}

	var payload struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("oidc: exchange code for %s: %w", f.label, err)
	}
	if payload.IDToken == "" {
		return "", fmt.Errorf("oidc: exchange code for %s: %w", f.label, errNoIDToken)
	}
	return payload.IDToken, nil
}

// maxTokenResponseBytes bounds the token response read. A token endpoint is a
// remote party, and an unbounded read is a memory exhaust.
const maxTokenResponseBytes = 1 << 20

// errNoIDToken means the token endpoint answered 200 with no id_token.
var errNoIDToken = errors.New("oidc: token response carried no id_token")

// errMissingLabel means a provider was configured with no label.
var errMissingLabel = errors.New("oidc: provider has no label")

// randomBytes returns 32 bytes from crypto/rand.
func randomBytes() ([]byte, error) {
	buf := make([]byte, randomValueBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("oidc: read random bytes: %w", err)
	}
	return buf, nil
}

// encodeRandom renders random bytes as unpadded base64url, which is what a cookie
// value and a query parameter can both carry unambiguously.
func encodeRandom(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// s256Challenge is RFC 7636 §4.2's code challenge: BASE64URL(SHA256(verifier)),
// unpadded.
func s256Challenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// timeNow is the wall clock. It is a variable so the skew tests can move it.
var timeNow = time.Now
