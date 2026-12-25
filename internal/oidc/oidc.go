// Package oidc is lever's OpenID Connect client: discovery, the
// authorization-code flow with PKCE, and ID-token verification for a
// pluggable set of federated providers.
//
// It is a package of its own rather than part of internal/auth because
// internal/auth imports no package of ours and has no dependencies at all,
// and an OIDC library there would drag go-jose and x/oauth2 into the one
// clean package in the tree. See ADR 0003.
//
// # What go-oidc does and does not do
//
// go-oidc owns DISCOVERY: newFlow's production default reaches its NewProvider
// through discoverProviderViaLibrary in discovery_library.go, which is the one
// place this package imports the library. The wrapper keeps the controls the
// library does not have — it converts every library discovery error into a lever
// error that carries no provider body (the library embeds the response body in
// its errors, and an error message is a log line), re-checks the endpoints the
// library hands back without checking them, and passes the issuer trimmed of a
// trailing slash, which is the one normalisation lever's discovery tolerates.
//
// go-oidc does NOT own the signature check, the algorithm allow-list, `state`,
// PKCE enforcement or `nonce`: its own documentation says "Verify does NOT do
// nonce validation, which is the caller's responsibility", and its
// RemoteKeySet.VerifySignature doc says the caller "MUST NOT call this method
// directly" because it skips the alg check. Those are implemented here, because
// the CVE record this package answers is mostly about them — fastify/oauth2
// CVE-2026-110008 is a state cookie that survived the callback, and
// oauth2-proxy CVE-2021-21291 is a redirect URI that matched by suffix. The
// algorithm allow-list in particular runs BEFORE any key lookup, proved by the
// counting key set in verify_test.go: delegating verification to go-oidc would
// make that proof impossible, because its allow-list is whatever the provider
// advertises and its key fetch is miss-driven from inside its own Verify.
//
// # What this package imports
//
// Nothing of ours. The registry takes []ProviderConfig rather than a
// *config.Config for exactly that reason, so a test can build a provider without
// a Config and so ARCHITECTURE.md's "imports nothing of ours" rule keeps one
// exception rather than two. The composition root does the mapping.
package oidc

import (
	"context"
	"errors"
	"fmt"
)

// Identity is a verified federated identity.
//
// NO FIELD IS A CREDENTIAL, AND THAT IS ALL THIS TYPE CLAIMS. It was once
// described as "safe to log" outright, and that stopped being true when Email
// arrived: an issuer label and a `sub` are identity, an email address is personal
// data, and the two do not belong in the same log line by default. String below
// is the rendering a caller may log, and it deliberately renders no address —
// which is the whole reason it exists, and the reason widening this type did not
// widen what an Identity prints.
//
// It is also what internal/auth's UserService.Provision is handed, field by field
// rather than as a struct: auth imports no package of ours, so an auth -> oidc
// edge is the one edge ARCHITECTURE.md's dependency rule forbids even though it
// would compile. Do not pass an Identity through that seam.
type Identity struct {
	// Label is the configured provider namespace, never derived from a token.
	// It is the key half of users.(oidc_issuer_label, oidc_subject), chosen once
	// in configuration, which is why it is stable across proxy re-hosting,
	// trailing-slash drift and Google's scheme variance in a way the raw `iss`
	// is not.
	Label string
	// Subject is the verified `sub` claim, verbatim. Never trimmed, case-folded
	// or otherwise normalised: RFC 7519 §4.1.2 makes `sub` only locally unique
	// per issuer, and one IdP in the survey arrived with a subject in a
	// different case, so normalising would split one human in two or merge two.
	Subject string
	// Issuer is the raw `iss` claim, for audit only. Never a key.
	Issuer string
	// Email is the verified `email` claim, or "" when the provider sent none.
	//
	// IT IS A PLAIN string HERE AND A *string ON THE WAY OUT, and the conversion
	// happens at exactly ONE site — the callback in internal/web, which passes
	// &identity.Email when it is non-empty and nil when it is not. That is
	// deliberate rather than lazy: the distinction the store needs is "the
	// provider sent no claim", and the empty string is how a struct field says it.
	// ADR 0008 records where the conversion lives and why there is no *bool
	// anywhere in this chain.
	//
	// Nothing here bounds its length; auth.UserService.Provision does.
	Email string
	// EmailVerified is the `email_verified` claim, normalised at the claim
	// boundary by stringAsBool. false covers both "false" and "absent", which is
	// the one answer the delivery gate needs.
	//
	// It is NOT enforced here and must not become a login check: a login refusal
	// would have to arrive as the callback's indistinguishable failure response,
	// which would leak which humans have verified addresses through a
	// timing-and-count side channel. The gate is a DELIVERY decision, and ADR 0008
	// says so at length.
	EmailVerified bool
}

// String renders the identity for logging. It exists so an identity can never be
// logged as a raw struct that a future field could turn into a leak, and it
// carries no token, no state and no nonce.
//
// IT ALSO CARRIES NO EMAIL ADDRESS, AND THAT CLAUSE IS LOAD-BEARING. Identity
// grew an Email field, and adding it here would undo the one thing this method is
// for: an address in a log line is personal data on every login, and the method's
// job is to be the rendering that is safe when somebody reaches for it. An
// assertion in flow_test.go pins the rendering byte for byte so a future field
// cannot widen it by accident.
func (i Identity) String() string {
	return fmt.Sprintf("identity %s/%s", i.Label, i.Subject)
}

// DefaultRedirectURI is lever's callback URL, the one constant the exact
// redirect-URI match compares against.
//
// There is exactly one valid value and it is not configurable per provider,
// because lever is simultaneously the relying party and the origin of the redirect
// target. RFC 9700 §2.1 says "authorization servers MUST utilize exact string
// matching"; oauth2-proxy's CVE-2021-21291 is what a suffix match buys. There is
// deliberately no table, no prefix match and no suffix match anywhere in this
// package.
const DefaultRedirectURI = "/auth/login/callback"

// Verifier exchanges an authorization code for a verified Identity.
type Verifier interface {
	// Exchange completes one authorization-code flow: it validates `state`
	// and `nonce`, verifies the ID token, and returns the identity.
	Exchange(ctx context.Context, code string) (Identity, error)
}

// The sentinels a caller branches on. Each is returned wrapped with %w, so
// errors.Is stays transparent through the layers above and no caller ever
// compares an error by string.
var (
	// ErrNotConfigured means there is no provider by that name — which covers
	// both an un-configured deployment and a login page posting a label that is
	// not in the list, because from the caller's side those are the same fact.
	ErrNotConfigured = errors.New("oidc: no provider is configured")

	// ErrStateMismatch means the callback's `state` did not match the pending
	// flow. This is a CSRF or a stale tab, and it is refused before the token
	// endpoint is contacted.
	//
	// The single-use guarantee belongs to the caller: this package mints the
	// state, verifies it when handed back, and documents that the caller must
	// consume the pending flow once. A state cookie that survives the callback
	// is fastify/oauth2's CVE-2026-110008.
	ErrStateMismatch = errors.New("oidc: state does not match the pending flow")

	// ErrNonceMismatch means the ID token's `nonce` did not match the one the
	// flow minted, or was absent. go-oidc explicitly does not make this check,
	// so it is lever's, and the comparison is constant time.
	ErrNonceMismatch = errors.New("oidc: nonce does not match the pending flow")

	// ErrUnusableIssuer means the token's `iss` is not the configured issuer.
	// RFC 9207 makes this a MUST with simple string comparison, and the one
	// carve-out is go-oidc's documented Google scheme variance.
	ErrUnusableIssuer = errors.New("oidc: id token issuer is not the configured issuer")

	// ErrUnusableAlgorithm means the token's `alg` is not on lever's
	// allow-list. It is refused before any key lookup, because every CVE in the
	// 2022-2024 record was a validation-policy bug whose failure was silent.
	ErrUnusableAlgorithm = errors.New("oidc: id token algorithm is not allowed")

	// ErrRedirectMismatch means a redirect URI is not exactly lever's callback
	// URL. RFC 9700 §2.1 requires exact string matching; oauth2-proxy's
	// CVE-2021-21291 is what a suffix match buys you.
	ErrRedirectMismatch = errors.New("oidc: redirect URI is not lever's callback")
)

// ProviderConfig is one provider, already parsed. internal/oidc takes this
// rather than a *config.Config so the package imports nothing of ours — the
// same purity internal/auth has — and so a test can build one without a Config.
type ProviderConfig struct {
	// Label is the namespace this provider's subjects are scoped under. It is
	// the registry key and the key half of users.(oidc_issuer_label,
	// oidc_subject), it is chosen by the operator, and it is never derived from
	// a token. Policy: ONE LABEL PER TRUST ROOT.
	Label string
	// Name is the operator-facing display name shown on the login page.
	Name string
	// Issuer is the provider's issuer URL, used for discovery.
	Issuer string
	// ClientID and ClientSecret are the RP credentials. ClientSecret is a
	// secret: it is never logged and never echoed in an error. It may be empty,
	// because lever uses PKCE and a public client needs no secret.
	ClientID     string
	ClientSecret string
}
