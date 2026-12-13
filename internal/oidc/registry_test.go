// The registry: one client per configured provider, keyed by the operator's label.
//
// The label is the key and the raw `iss` is not, which is ADR 0003's central
// decision and the reason ProviderConfig exists at all rather than a *config.Config:
// discovery URLs and `iss` claims diverge across proxy re-hosting, trailing-slash
// drift and Google's scheme variance, so a key built from either would be a key
// built on a value that moves.
//
// The registry also re-checks the duplicate label that internal/config already
// rejects, so the package is safe on its own rather than safe only when wired
// through the composition root.

package oidc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// testProvider builds a ProviderConfig for the fixture IdP.
func testProvider(label, issuer string) ProviderConfig {
	return ProviderConfig{
		Label:        label,
		Name:         "Fixture " + label,
		Issuer:       issuer,
		ClientID:     testClientID,
		ClientSecret: "fixture-secret",
	}
}

// newFixtureRegistry builds a registry whose discovery and JWKS fetches go to the
// given fixture IdPs rather than to the network.
//
// It exists because a registry is built with discovery at construction, and a test
// that let New reach for a real provider would be a test that needs the internet.
// Each provider's issuer picks the fixture, so two providers can point at two
// different IdPs and the test can prove the clients did not cross over.
func newFixtureRegistry(t *testing.T, logger *slog.Logger, providers ...ProviderConfig) (*Registry, error) {
	t.Helper()

	fixtures := make(map[string]*idp, len(providers))
	for _, provider := range providers {
		fixtures[provider.Issuer] = newIdP(t, newRSAKeyPair(t, "rsa-"+provider.Label))
	}

	return NewWithDiscovery(t.Context(), providers, logger, func(ctx context.Context, issuer string) (*providerMetadata, error) {
		fixture, ok := fixtures[issuer]
		if !ok {
			return nil, fmt.Errorf("no fixture for issuer %q", issuer)
		}
		return fixture.discover(ctx, issuer)
	}, testRedirectURI)
}

// newQuietRegistry builds a registry whose logger discards everything, so a test
// that asserts on log output is not disturbed by startup lines.
func newQuietRegistry() *slog.Logger {
	return slog.New(slog.NewTextHandler(discardWriter{}, nil))
}

// discardWriter drops everything written to it.
type discardWriter struct{}

// Write implements io.Writer.
func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// TestNewWithNoProvidersYieldsErrNotConfigured is the un-configured case, which is
// the safe one: a deployment with no LEVER_OIDC_PROVIDERS must fail loudly at the
// login route rather than fall back to a provider.
func TestNewWithNoProvidersYieldsErrNotConfigured(t *testing.T) {
	registry, err := New(t.Context(), nil, newQuietRegistry())
	if err != nil {
		t.Fatalf("New(nil): %v", err)
	}

	if _, err := registry.Verifier("anything"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Verifier err = %v, want errors.Is ErrNotConfigured", err)
	}
	if labels := registry.Labels(); len(labels) != 0 {
		t.Errorf("Labels() = %v, want no labels", labels)
	}
}

// TestNewRejectsADuplicateLabel is the configuration error at load time. Two
// providers under one label would resolve the second's subjects to the first's
// users, and no constraint downstream can tell them apart — so this is refused at
// startup rather than discovered at a login. internal/config rejects it first;
// this re-checks it so the package is safe on its own.
func TestNewRejectsADuplicateLabel(t *testing.T) {
	_, err := New(t.Context(), []ProviderConfig{
		testProvider("authentiK", fakeIssuer),
		testProvider("authentiK", "https://other.test"),
	}, newQuietRegistry())

	if err == nil {
		t.Fatal("New accepted two providers under one label")
	}
	if !strings.Contains(err.Error(), "authentiK") {
		t.Errorf("error does not name the duplicated label: %v", err)
	}
	// A label is configuration, not a secret, so naming it is right. A client
	// secret is not, and none of the fixture's may appear.
	if strings.Contains(err.Error(), "fixture-secret") {
		t.Errorf("error echoes a client secret: %v", err)
	}
}

// TestNewRejectsAnEmptyLabel covers the other half of the same policy: an empty
// label dedupes in users' unique index rather than erroring, so a provider with no
// label would silently share a namespace with every other providerless one.
func TestNewRejectsAnEmptyLabel(t *testing.T) {
	if _, err := New(t.Context(), []ProviderConfig{testProvider("", fakeIssuer)}, newQuietRegistry()); err == nil {
		t.Fatal("New accepted a provider with an empty label")
	}
}

// TestNewRejectsAProviderWithNoIssuerOrClientID covers the incomplete-provider
// case. Discovery cannot run without both, and failing at startup is cheaper than
// failing at the first login.
func TestNewRejectsAProviderWithNoIssuerOrClientID(t *testing.T) {
	for name, provider := range map[string]ProviderConfig{
		"no issuer":   {Label: "a", Name: "A", ClientID: testClientID},
		"no clientID": {Label: "b", Name: "B", Issuer: fakeIssuer},
		"empty":       {},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(t.Context(), []ProviderConfig{provider}, newQuietRegistry()); err == nil {
				t.Fatalf("New accepted %+v", provider)
			}
		})
	}
}

// TestNewReportsAnUnreachableIssuer is the discovery-at-construction control. The
// fixture is shut down before New runs, so discovery fails and the failure is
// reported at startup rather than on the first request.
func TestNewReportsAnUnreachableIssuer(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	issuer := fx.issuerURL()
	fx.server.Close()

	_, err := New(t.Context(), []ProviderConfig{testProvider("gone", issuer)}, newQuietRegistry())
	if err == nil {
		t.Fatal("New succeeded against an unreachable issuer")
	}
	if strings.Contains(err.Error(), "fixture-secret") {
		t.Errorf("error echoes a client secret: %v", err)
	}
}

// TestTwoProvidersYieldTwoVerifiersUnderTwoLabels is the multi-provider case: one
// client per provider, keyed by label, with no cross-talk between them.
func TestTwoProvidersYieldTwoVerifiersUnderTwoLabels(t *testing.T) {
	first := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	second := newIdP(t, newECDSAKeyPair(t, "ec-1"))

	registry, err := newFixtureRegistry(t, newQuietRegistry(),
		testProvider("first", first.issuerURL()),
		testProvider("second", second.issuerURL()),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, label := range []string{"first", "second"} {
		verifier, err := registry.Verifier(label)
		if err != nil {
			t.Fatalf("Verifier(%q): %v", label, err)
		}
		if verifier == nil {
			t.Fatalf("Verifier(%q) returned nil", label)
		}
	}

	// Each verifier is bound to ITS OWN provider's issuer, which is what makes two
	// providers safe to run side by side. The label and the issuer are read off
	// the concrete client rather than off the Verifier interface, because the
	// interface is the whole surface the HTTP layer is allowed to see.
	firstVerifier, err := registry.Verifier("first")
	if err != nil {
		t.Fatalf("Verifier(first): %v", err)
	}
	client, ok := firstVerifier.(*flow)
	if !ok {
		t.Fatalf("Verifier(first) is %T, want the package's own flow", firstVerifier)
	}
	if client.Label() != "first" {
		t.Errorf("first client label = %q, want %q", client.Label(), "first")
	}
	if client.Issuer() != first.issuerURL() {
		t.Errorf("first client issuer = %q, want %q", client.Issuer(), first.issuerURL())
	}

	secondVerifier, err := registry.Verifier("second")
	if err != nil {
		t.Fatalf("Verifier(second): %v", err)
	}
	secondClient := secondVerifier.(*flow)
	if secondClient.Issuer() != second.issuerURL() {
		t.Errorf("second client issuer = %q, want %q", secondClient.Issuer(), second.issuerURL())
	}
	if secondClient.Label() == client.Label() {
		t.Error("two providers resolved to one label")
	}
	// The redirect URI is ONE value for the whole registry rather than a
	// per-provider one: lever is simultaneously the relying party and the origin of
	// the redirect target, so there is exactly one valid value and no table to get
	// wrong. This registry is built over the fixture's callback URL, so the
	// assertion is that both clients agree on it and that New's own default is the
	// same constant when nothing overrides it.
	if client.RedirectURI() != secondClient.RedirectURI() {
		t.Errorf("the two clients were built with different redirect URIs (%q and %q); it is one value",
			client.RedirectURI(), secondClient.RedirectURI())
	}
	if client.RedirectURI() != testRedirectURI {
		t.Errorf("client redirect URI = %q, want the fixture's %q", client.RedirectURI(), testRedirectURI)
	}
	if DefaultRedirectURI == "" {
		t.Error("DefaultRedirectURI is empty; New would build a flow that cannot be checked")
	}
}

// TestVerifierForAnUnknownLabelYieldsErrNotConfigured covers the login page
// posting a label that is not configured. It is the same sentinel as the
// un-configured deployment, because from the caller's side those are the same
// fact: there is no provider by that name.
func TestVerifierForAnUnknownLabelYieldsErrNotConfigured(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))

	registry, err := newFixtureRegistry(t, newQuietRegistry(), testProvider("known", fx.issuerURL()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := registry.Verifier("unknown"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Verifier err = %v, want errors.Is ErrNotConfigured", err)
	}
}

// TestLabelsReturnsTheOperatorFacingNames is what the login page renders: the
// display names, in configuration order, so the page does not reshuffle between
// boots.
func TestLabelsReturnsTheOperatorFacingNames(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))

	registry, err := newFixtureRegistry(t, newQuietRegistry(),
		testProvider("a", fx.issuerURL()),
		testProvider("b", fx.issuerURL()),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	labels := registry.Labels()
	if len(labels) != 2 {
		t.Fatalf("Labels() = %v, want two entries", labels)
	}
	if labels[0] != "a" || labels[1] != "b" {
		t.Errorf("Labels() = %v, want configuration order [a b]", labels)
	}
}

// TestRegistryIsSafeForConcurrentReads is the race-detector test. The registry is
// built once at startup and read from every request goroutine, and the login page
// lists it while a callback verifies against it.
func TestRegistryIsSafeForConcurrentReads(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))

	registry, err := newFixtureRegistry(t, newQuietRegistry(), testProvider("only", fx.issuerURL()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const readers = 32
	var wg sync.WaitGroup
	wg.Add(readers)

	for range readers {
		go func() {
			defer wg.Done()
			for range 16 {
				if _, err := registry.Verifier("only"); err != nil {
					t.Errorf("Verifier: %v", err)
					return
				}
				if len(registry.Labels()) == 0 {
					t.Error("Labels() returned nothing")
					return
				}
			}
		}()
	}
	wg.Wait()
}

// TestNewNeverLogsAClientSecret is control 9 at the startup path. The registry
// logs what it built, and a client secret must not be in any of it.
func TestNewNeverLogsAClientSecret(t *testing.T) {
	const secret = "registry-secret-never-logged"

	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	var buffer strings.Builder
	registry, err := newFixtureRegistry(t, slog.New(slog.NewTextHandler(&buffer, nil)), ProviderConfig{
		Label:        "leaky",
		Name:         "Leaky",
		Issuer:       fx.issuerURL(),
		ClientID:     testClientID,
		ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := registry.Verifier("leaky"); err != nil {
		t.Fatalf("Verifier: %v", err)
	}

	if strings.Contains(buffer.String(), secret) {
		t.Errorf("log output contains the client secret: %s", buffer.String())
	}
}

// TestNewWithDiscoveryConsumesTheCallerContext pins the one promise the registry
// makes in prose and made for nothing but prose until now: ctx is the CALLER's
// cancellation scope over the boot-time discovery fetch, and a cancelled ctx stops
// the constructor instead of letting it block on a provider that will never be
// reachable.
//
// WHY A TEST HAD TO BE WRITTEN FOR THIS. Both registry.go's doc comments and
// cmd/lever/web.go's call site say so, and `grep -n 'WithCancel\|Cancel()'
// internal/oidc/*_test.go` found nothing — so a reviewer had to build a throwaway
// probe to confirm the context is consumed at all. It is: an already-cancelled ctx
// yields "oidc: discover corp: context canceled" wrapping context.Canceled, because
// newFlow hands ctx straight to the discoveryFunc. But nothing in the suite said
// so, and the base code carried `ctx := context.Background()` on a line that has
// since been deleted, which makes "the parameter is shadowed or dropped" one edit
// away from being true and invisible.
//
// The fake discovery BLOCKS on <-ctx.Done() rather than returning immediately, so
// the test proves the context REACHED the fetch: a constructor that manufactured
// its own context.Background() would hang here, and the watchdog below turns that
// hang into a failure rather than a stuck suite. A double that answered without
// looking at ctx at all would pass either way, which is the shape this avoids.
func TestNewWithDiscoveryConsumesTheCallerContext(t *testing.T) {
	fetched := make(chan struct{})
	blocking := func(ctx context.Context, issuer string) (*providerMetadata, error) {
		close(fetched)
		<-ctx.Done()
		return nil, ctx.Err()
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() {
		_, err := NewWithDiscovery(ctx, []ProviderConfig{testProvider("corp", "https://corp.test")},
			newQuietRegistry(), blocking, testRedirectURI)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("NewWithDiscovery succeeded against an already-cancelled context: the " +
				"cancellation promise in its doc comment is not being kept")
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want one wrapping context.Canceled: the caller cancelled, so "+
				"the fetch has to report the cancellation rather than swallow it", err)
		}
		// The label is named, which is what makes a boot failure actionable — and
		// the error stays wrapped rather than replaced, so errors.Is above is not
		// the only thread an operator has.
		if !strings.Contains(err.Error(), "corp") {
			t.Errorf("err = %v, want it to name the provider it was fetching for", err)
		}
	case <-fetched:
		// The fetch was reached, so the context really is the one handed down; if
		// the call has not returned yet by the time the next select runs, the
		// watchdog below is what catches a constructor that ignored ctx.
		select {
		case err := <-done:
			_ = err
		case <-time.After(5 * time.Second):
			t.Fatal("NewWithDiscovery did not return after its context was cancelled: the " +
				"discovery fetch is not bounded by the caller's scope")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("NewWithDiscovery never reached the discovery fetch: the constructor is not " +
			"running discovery at boot, or it never called the seam it was handed")
	}
}

// TestVerifierSatisfiesTheVerifierInterface pins the interface the task text
// specifies. A later task's HTTP layer branches on Verifier, so the method set is
// asserted here rather than discovered at the call site.
func TestVerifierSatisfiesTheVerifierInterface(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))

	registry, err := newFixtureRegistry(t, newQuietRegistry(), testProvider("only", fx.issuerURL()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	verifier, err := registry.Verifier("only")
	if err != nil {
		t.Fatalf("Verifier: %v", err)
	}

	// The assignment is the compile-time assertion, and the type is left to be
	// inferred (QF1011) rather than written out: `verifier` already has the type
	// registry.Verifier returns, so naming Verifier here would assert nothing the
	// assignment does not. What makes the assertion MEAN something is the signature
	// check below, and Verifier has exactly one method — so there is no wider method
	// set for the named form to pin.
	//
	// The unused-parameter form keeps that check honest about the signature:
	// Exchange takes a context and an authorization code, and returns an Identity.
	var _ = verifier
	if _, ok := any(verifier).(interface {
		Exchange(context.Context, string) (Identity, error)
	}); !ok {
		t.Error("Verifier does not have the Exchange(ctx, code) (Identity, error) signature")
	}
}

// TestProviderFallsBackToTheLabelForAnEmptyName covers the login page rendering:
// an operator who configured no display name still gets a button, rather than a
// blank one. An empty Name is legal configuration, so the fallback is load-bearing.
func TestProviderFallsBackToTheLabelForAnEmptyName(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))

	registry, err := newFixtureRegistry(t, newQuietRegistry(), ProviderConfig{
		Label:    "unnamed",
		Name:     "",
		Issuer:   fx.issuerURL(),
		ClientID: testClientID,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	name, ok := registry.Provider("unnamed")
	if !ok {
		t.Fatal("Provider(unnamed) reported the label as unconfigured")
	}
	if name != "unnamed" {
		t.Errorf("Provider(unnamed) = %q, want the label as the fallback", name)
	}

	if _, ok := registry.Provider("nope"); ok {
		t.Error("Provider(nope) reported an unconfigured label as configured")
	}
}
