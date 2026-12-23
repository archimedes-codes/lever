package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// The shared fixtures every channel test drives: one loopback HTTPS server, one
// scripted-response queue, and one call recorder.
//
// WHY A LOOPBACK FAKE AND NOT A SANDBOX. No channel publishes one. Pushover comes
// closest with two NON-CONSUMING credential checks (apps/limits.json and
// users/validate.json) — perfect for a probe that must not burn quota, and not
// delivery checks — so httptest is the only way to test any of the three. That is
// also why no channel test carries //go:build integration: the repo's integration
// tag means "needs Postgres", and gating a loopback listener behind it would make
// `go test ./...` silently skip the one test that proves the send path, which is
// the failure email_smtp_test.go's own header warns about. The precedent for an
// untagged loopback listener is that file and internal/server's
// server_lifecycle_test.go.
//
// THE SERVER SPEAKS HTTPS, because that is what production speaks and because a
// test that only ever exercised http:// would not catch a client handed an
// insecure transport. httptest.NewTLSServer serves a certificate for 127.0.0.1, and
// the fixture's transport adds the TEST SERVER's own certificate to its trust
// store — the fixture's root, and nothing else.
//
// THE PIN RUNS IN EVERY TEST THAT DRIVES A CHANNEL, AND THE TEST SEAM IS BELOW IT.
// A channel test does NOT re-point a channel at the loopback URL: that would put
// 127.0.0.1 in front of hostAllowed and the pin would (correctly) refuse it, so
// every happy-path test would be proving a refusal instead of a send. Instead
// driveChannel installs the channel's PRODUCTION URL — https://<pinned host>/… —
// and swaps only the client's DialContext, which dials the loopback server whatever
// name the URL carries. The hostname the pin compares is therefore the real
// discord.com / hooks.slack.com / api.pushover.net in every channel test, the pin
// genuinely runs, and the refusal arm is proved by the newUnpinned* channels, whose
// URL carries a host that is not the constant. TLS stays honest too: ServerName is
// set to the loopback literal so the fixture's certificate — the one the trust
// store holds — verifies against it, with no InsecureSkipVerify anywhere.

// fakeChannelResponse is one scripted answer.
type fakeChannelResponse struct {
	// status is the HTTP status. Zero means 200.
	status int
	// body is the raw response body, sent verbatim — no JSON encoding is applied,
	// because the three traps in httpclassify.go are all about bodies that are NOT
	// what a naive test would send.
	body string
	// headers are set on the response, and Retry-After lives here.
	headers http.Header
}

// recordedCall is what the server actually received, kept for the assertions a
// channel test makes about the request rather than the response.
type recordedCall struct {
	method      string
	path        string
	rawQuery    string
	contentType string
	body        string
}

// fakeChannel is the scripted server plus the recorder.
type fakeChannel struct {
	server   *httptest.Server
	client   *http.Client
	scripted []fakeChannelResponse

	mu       sync.Mutex
	calls    []recordedCall
	hangUp   bool
	hangOnce bool
}

// newFakeChannel returns a server that answers each request with the next scripted
// response, repeating the last one once the script runs out.
//
// The last response REPEATS rather than the server hanging, because a test that
// drives a redirect has to be able to observe that NO SECOND REQUEST was made —
// and a fake that blocked would turn that assertion into a timeout rather than a
// count.
func newFakeChannel(t *testing.T, scripted ...fakeChannelResponse) *fakeChannel {
	t.Helper()
	if len(scripted) == 0 {
		scripted = []fakeChannelResponse{{status: http.StatusOK, body: "ok"}}
	}
	f := &fakeChannel{scripted: scripted}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1<<16)
		n, _ := r.Body.Read(buf)
		f.mu.Lock()
		f.calls = append(f.calls, recordedCall{
			method:      r.Method,
			path:        r.URL.Path,
			rawQuery:    r.URL.RawQuery,
			contentType: r.Header.Get("Content-Type"),
			body:        string(buf[:n]),
		})
		idx := len(f.calls) - 1
		resp := scripted[min(idx, len(scripted)-1)]
		hang := f.hangUp && (!f.hangOnce || idx == 0)
		f.mu.Unlock()
		if hang {
			// Hijack and NEVER answer: this is the "no reply" case Pushover
			// documents, and the only way to produce it is to not reply. The
			// client's own QueueHTTPTimeout is what ends it — which is only true
			// if the connection STAYS OPEN. Closing the hijacked conn here would
			// hand the client an instant EOF and classify as a refused
			// connection, which is a different fact and a different Cause: the
			// timeout arm of the classifier would never run. The connection is
			// therefore held until the request's context is done — the client's
			// timeout cancels it, which is the moment the fake lets go.
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				return
			}
			<-r.Context().Done()
			_ = conn.Close()
			return
		}
		for key, values := range resp.headers {
			for _, v := range values {
				w.Header().Add(key, v)
			}
		}
		status := resp.status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(resp.body))
	}))
	t.Cleanup(f.server.Close)
	// The fixture's client is the TEST SERVER's own, so the loopback certificate is
	// trusted and nothing else is. It carries the same three properties a channel
	// client does — QueueHTTPTimeout, a CheckRedirect that refuses every hop, and
	// no insecure transport — so a test that drives it is driving the shape
	// production uses, only pointed at a host the pin would refuse.
	f.client = f.server.Client()
	return f
}

// callCount returns how many requests the server received. It is the assertion
// behind "a redirect produced no second request".
func (f *fakeChannel) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// lastCall returns the most recent request, or a zero value when none arrived.
func (f *fakeChannel) lastCall() recordedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return recordedCall{}
	}
	return f.calls[len(f.calls)-1]
}

// hangUp makes the server accept and never answer, which is the "no reply" case
// Pushover documents. once limits it to the first request, which is what a test
// that then asserts a retry works needs.
func (f *fakeChannel) hangUpOnce(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	f.hangUp = true
	f.hangOnce = true
	f.mu.Unlock()
}

// secretFixture is the credential-shaped string every leak sweep asserts is
// ABSENT from an error's text. It is deliberately long and deliberately
// token-shaped, because a real webhook token is a 68-character path segment and a
// sweep that only looked for the word "token" would pass on a leak of the value.
const secretFixture = "AAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBBBBBBBBBBBBBB_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"

// userKeyFixture is the Pushover-shaped secret: a 30-character user key. It
// travels in the POST body rather than the URL, which is why Pushover is immune to
// the url.Error leak — and the sweep still asserts its absence, because immunity
// is a property of that API and not of this code.
const userKeyFixture = "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuu"

// loopbackHost is the fixture server's host. It is in the sweep's secret list
// because a URL that leaks carries the host too: a log line with a host in it told
// an attacker where lever posts. httptest's TLS server always listens on the
// IPv4 loopback literal, so this is the address every fixture request dials.
const loopbackHost = "127.0.0.1"

// assertNoSecrets fails the test when any given error's text carries one of the
// fixture secrets, the fixture's host, or any of the three pinned production
// hosts. It is the credential-leak sweep, per channel, and it is this card's
// equivalent of internal/server's notifications_log_test.go.
//
// THE NEGATIVE CONTROL IS THE CALLER'S JOB AND EVERY CALLER CARRIES ONE: each
// sweep passes an error whose text QUOTED the secret, so a sweep that passed
// because nothing was ever constructed would fail.
func assertNoSecrets(t *testing.T, errs []error) {
	t.Helper()
	secrets := []string{secretFixture, userKeyFixture, loopbackHost, discordHost, slackHost, pushoverHost}
	for _, err := range errs {
		if err == nil {
			continue
		}
		text := err.Error()
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("an error's text carries %q: %q", secret, text)
			}
		}
	}
}

// fixtureClient returns the client a test drives httpPostWith with: newChannelClient's
// own three properties — QueueHTTPTimeout, the redirect refusal, no insecure
// transport — with two test-only swaps: a DialContext that dials the loopback
// server whatever name the URL carries, and the fixture's root certificate added to
// the trust store so the loopback certificate verifies.
//
// THE URL STILL CARRIES THE PINNED HOST, so the pin runs against production's
// hostname even in these tests; what changes is only where the dial lands. The
// refusal path is proved by TestHTTPPostRefusesAnUnpinnedHost, which never reaches
// the network.
func fixtureClient(t *testing.T, f *fakeChannel) *http.Client {
	t.Helper()
	transport := loopbackTransport(t, f)
	return &http.Client{
		Timeout:       QueueHTTPTimeout,
		Transport:     transport,
		CheckRedirect: noRedirect,
	}
}

// loopbackTransport builds the fixture's transport: the production client's shape —
// the stdlib's verifying default, cloned — with a DialContext that dials the
// loopback server for any hostname, and a TLS config that trusts ONLY the test
// server's certificate and presents the loopback literal as the ServerName.
//
// WHY ServerName IS THE LOOPBACK LITERAL AND NOT THE PINNED HOST. httptest's
// certificate covers 127.0.0.1, so a handshake that verified the URL's real
// hostname would fail on the name — and the two ways to make it pass are
// InsecureSkipVerify (forbidden, and a hole in the one property the client's doc
// argues for) or a test CA. Neither is needed: the seam under test is the HOST PIN,
// which runs before any socket opens, and the TLS seam is the transport's job —
// production verifies the vendor's certificate against the vendor's name and that
// path is the stdlib's own default. Setting ServerName to the literal the
// certificate actually covers keeps verification ON (a forged certificate still
// fails: the trust store holds exactly one certificate) while letting the dial
// land where the test needs it.
func loopbackTransport(t *testing.T, f *fakeChannel) *http.Transport {
	t.Helper()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Dial the loopback server whatever the URL's host says. The address comes from
	// the server itself, so the port stays the server's own.
	host, port := loopbackHostPort(t, f)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	transport.DialContext = dial
	transport.TLSClientConfig = &tls.Config{
		// The fixture's root certificate, and nothing else: verification stays ON
		// and no other authority is trusted.
		RootCAs:    fixtureCertPool(f),
		MinVersion: tls.VersionTLS12,
		// The name the certificate is verified against: the loopback literal the
		// certificate actually covers.
		ServerName: host,
	}
	return transport
}

// fixtureCertPool builds the trust store holding exactly the test server's
// certificate. Server.Certificate() hands back the certificate itself, not DER
// bytes, so there is nothing to ParseCertificate and nothing to range over.
func fixtureCertPool(f *fakeChannel) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(f.server.Certificate())
	return pool
}

// loopbackHostPort returns the fixture server's host and port, split. It is the
// test's own helper and keeps the URL-parsing knowledge in one place.
func loopbackHostPort(t *testing.T, f *fakeChannel) (string, string) {
	t.Helper()
	raw := strings.TrimPrefix(f.server.URL, "https://")
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		t.Fatalf("the fixture server's URL %q has no host:port: %v", f.server.URL, err)
	}
	return host, port
}

// driveChannel wires a channel to the fixture WITHOUT touching the channel's
// destination: the channel keeps its production URL — the pinned host and the
// configured path — and the returned client carries newChannelClient's three
// properties plus the two test-only swaps (a DialContext that lands on the
// loopback server, and the fixture's certificate in the trust store). The channel
// then installs it on its own client field, so the Timeout, the CheckRedirect and
// the classifier are the production ones.
//
// WHAT THIS PROVES, AND WHAT THE PIN'S PROOF IS INSTEAD. The URL a test-driven
// Send carries is the PRODUCTION hostname, so hostAllowed genuinely runs against
// the pinned constant in every channel test and the pin is never what a test has
// to work around. The refusal arm — a host that is not the constant — is proved by
// the newUnpinned* channels in each channel's own _test.go, whose URLs carry a
// host that is not the pin and whose Send must produce CauseConfig without a
// request leaving the process.
//
// THE SEAM IS THE CLIENT, NOT THE DESTINATION. A destination the test re-points
// would put 127.0.0.1 in front of the pin and every happy-path test would prove a
// refusal instead; a client whose dial is redirected keeps the URL — and with it
// the pin — exactly as production spells it.
func driveChannel(t *testing.T, f *fakeChannel) *http.Client {
	t.Helper()
	return fixtureClient(t, f)
}

// packageFiles parses the package's NON-TEST files, once, and hands back their
// declarations. It is how a test asserts the absence of an identifier without
// grepping a file's text: the parse is the compiler's, so a declaration in any
// form — const, var, type or func — is seen, in any file.
//
// The working directory of a test binary is its package directory, which is what
// makes "." the package. go/parser's ParseDir is deprecated as of Go 1.25 because
// it associates files with packages without consulting build tags; this package
// has no tagged non-test file, so the same view is built here with ReadDir plus
// one ast.ParseFile per file and the tag question never arises.
var (
	packageFilesOnce sync.Once
	packageFilesVal  []*ast.File
)

func packageFiles() []*ast.File {
	packageFilesOnce.Do(func() {
		entries, err := os.ReadDir(".")
		if err != nil {
			return
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
			if err != nil {
				continue
			}
			packageFilesVal = append(packageFilesVal, file)
		}
	})
	return packageFilesVal
}
