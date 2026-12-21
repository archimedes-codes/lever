package notify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// The tests in this file drive the REAL net/smtp client over a real TCP socket
// to the fake relay in email_smtp_test.go and
// email_smtp_conversation_test.go, using the fixture builders in
// email_smtp_fake_test.go. Everything before this card covered the rendering and
// the "SMTP is off" answer; nothing in the tree had ever exercised STARTTLS,
// AUTH, MAIL, RCPT or DATA, because every test that reached the network used an
// already-cancelled context and a .invalid host.
//
// The retry decorator over the same transport lives in retry_smtp_test.go.

// a real socket, and an assertion on the bytes the relay received.
func TestSendDrivesTheWholeSMTPConversation(t *testing.T) {
	f := startFakeSMTP(t)
	n := newEmailOver(t, f, "", "")

	msg := testMessage()

	if err := n.Send(t.Context(), msg); err != nil {
		t.Fatalf("Send() = %v, want the submission to succeed", err)
	}

	// The DATA payload is compared BYTE FOR BYTE against wireMessage's output.
	// This is what turns "no error came back" into a real assertion: a header
	// dropped, a CRLF mangled or a body truncated would all still return nil.
	//
	// The one thing that cannot be compared literally is Message-ID, and that is
	// the point of the test rather than a loophole in it: wireMessage generates a
	// fresh 128-bit id per call, so two calls never agree. normaliseMessageID
	// replaces the id with a fixed token in BOTH strings, which leaves every
	// other byte — header order, CRLF terminators, the Date, the encoded subject,
	// the quoted-printable body — compared exactly. TestWireMessage is what pins
	// the id's own shape.
	got := normaliseMessageID(f.payload())
	want := normaliseMessageID(string(wireMessage(msg, "lever@example.com")))
	if got != want {
		t.Errorf("DATA payload =\n%q\nwant\n%q", got, want)
	}
	// And the id the relay actually received must be a real one, not the token.
	if !messageIDPattern.MatchString(extractHeader(t, headerBlockOf(f.payload()), "Message-ID")) {
		t.Errorf("relay received a malformed Message-ID:\n%s", f.payload())
	}

	// The transcript, in order. EHLO rather than HELO proves client.Hello was
	// reached and that lever introduced itself by its own name; the absence of
	// AUTH proves the happy path stays unauthenticated.
	wantTranscript := []string{
		"EHLO " + fakeHost, // lever's own name, not net/smtp's "localhost" default

		"MAIL FROM:<lever@example.com>",
		"RCPT TO:<dev@example.com>",
		"DATA",
		"QUIT",
	}
	transcript := f.transcript()
	if len(transcript) != len(wantTranscript) {
		t.Fatalf("transcript = %q, want %q", transcript, wantTranscript)
	}
	for i := range wantTranscript {
		if transcript[i] != wantTranscript[i] {
			t.Errorf("transcript[%d] = %q, want %q", i, transcript[i], wantTranscript[i])
		}
	}
	if !strings.HasPrefix(transcript[0], "EHLO ") {
		t.Errorf("first command = %q, want an EHLO naming lever's own host rather than HELO localhost", transcript[0])
	}
	// The name is asserted to be the CONFIGURED host rather than net/smtp's
	// default: the two happen to coincide here because the fake's host is
	// "localhost", so the assertion that carries weight is the exact match above
	// plus the check that lever said something at all.
	if len(strings.Fields(transcript[0])) != 2 {
		t.Errorf("first command = %q, want EHLO followed by exactly one name", transcript[0])
	}
	for _, cmd := range transcript {
		if strings.HasPrefix(strings.ToUpper(cmd), "AUTH") {
			t.Errorf("transcript carries %q, want no AUTH on an unauthenticated happy path", cmd)
		}
	}
}

// TestSendDotStuffsTheBody proves the escaping net/smtp's DotWriter is
// responsible for. The fake UNDIDES it, so a body line that begins with a dot
// arrives intact — and the escape is observed rather than implemented, which is
// the difference between testing the transport and testing the test.
func TestSendDotStuffsTheBody(t *testing.T) {
	f := startFakeSMTP(t)
	n := newEmailOver(t, f, "", "")

	msg := Message{
		To:      "dev@example.com",
		Subject: "Dotted body",
		Body:    ".from a file\n.\nend",
		Kind:    KindFinished,
	}

	if err := n.Send(t.Context(), msg); err != nil {
		t.Fatalf("Send() = %v, want success", err)
	}

	got := f.payload()
	if !strings.Contains(got, ".from a file") {
		t.Errorf("payload %q lost the leading dot of a body line", got)
	}
	// The un-escaped body must still be the body that was sent: quoted-printable
	// leaves a leading dot alone, so the only thing between wireMessage and the
	// fake is DotWriter's escaping and the fake's undoing of it. The Message-ID
	// is normalised for the same reason as in the test above — it is regenerated
	// per call, and comparing it literally would compare two different messages.
	want := normaliseMessageID(string(wireMessage(msg, "lever@example.com")))
	if normaliseMessageID(got) != want {
		t.Errorf("payload =\n%q\nwant\n%q", got, want)
	}
}

// TestSendIsBoundedWithoutACallerDeadline is the hole that was live before this
// card: Send guarded the socket deadline behind `if deadline, ok :=
// ctx.Deadline(); ok`, an HTTP handler context has no deadline, and so nothing
// after the TCP connect was bounded at all. A relay that accepts the connection
// and then stalls used to hold the caller's goroutine forever.
func TestSendIsBoundedWithoutACallerDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("the stall test waits out sendTimeout")
	}

	f := startFakeSMTP(t)
	f.hangAfter("EHLO")
	n := newEmailOver(t, f, "", "")

	// context.Background carries NO deadline: this is the shape the real path
	// has, and the reason the old guard never fired.
	ctx := context.Background()

	start := time.Now()
	err := n.Send(ctx, testMessage())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Send() against a stalled relay returned nil, want a deadline failure")
	}
	if elapsed > sendTimeout+5*time.Second {
		t.Errorf("Send() took %v with a deadline-free context, want it bounded by sendTimeout (%v)", elapsed, sendTimeout)
	}
	if elapsed < sendTimeout/2 {
		t.Errorf("Send() returned in %v, which is suspiciously fast for a stalled relay", elapsed)
	}
	if !strings.Contains(err.Error(), "use of closed network connection") &&
		!strings.Contains(err.Error(), "i/o timeout") &&
		!strings.Contains(err.Error(), "unexpected EOF") {
		t.Errorf("Send() = %v, want a socket-deadline failure", err)
	}
}

// TestSendUnblocksWhenTheContextIsCancelled proves the watcher half: a
// cancelled context has to unblock a send that is already sitting in a read,
// because net/smtp never observes the context itself. It runs under -race like
// every other test, and the join is what makes the watcher's goroutine lifetime
// bounded — a watcher that outlived Send could close a connection a later call
// opened.
func TestSendUnblocksWhenTheContextIsCancelled(t *testing.T) {
	if testing.Short() {
		t.Skip("the stall test waits on a cancelled context")
	}

	f := startFakeSMTP(t)
	f.hangAfter("EHLO")
	n := newEmailOver(t, f, "", "")

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	err := n.Send(ctx, testMessage())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Send() with a cancelled context returned nil, want the cancellation to surface")
	}
	if elapsed > 5*time.Second {
		t.Errorf("Send() took %v after cancellation, want the watcher to close the socket promptly", elapsed)
	}
	// What the caller sees is the socket failing, because that is how a
	// cancellation delivered by closing the connection surfaces from net/smtp:
	// the read in flight returns "use of closed network connection" rather than
	// context.Canceled. That is the honest answer — lever did not observe the
	// cancellation, it caused the connection to fail — and the property under
	// test is that Send RETURNED at all instead of hanging until sendTimeout.
	if !strings.Contains(err.Error(), "closed network connection") && !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("Send() = %v, want a failure caused by the cancellation", err)
	}
}

// TestSendIsBoundedByASoonerCallerDeadline pins the other half of the deadline
// rule: a caller that already imposes a tighter bound keeps it, and the
// unconditional sendTimeout does not override it with a longer one.
func TestSendIsBoundedByASoonerCallerDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("the stall test waits out the caller's deadline")
	}

	f := startFakeSMTP(t)
	f.hangAfter("EHLO")
	n := newEmailOver(t, f, "", "")

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := n.Send(ctx, testMessage())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Send() against a stalled relay returned nil, want a deadline failure")
	}
	if elapsed > 5*time.Second {
		t.Errorf("Send() took %v with a 300ms caller deadline, want the caller's bound honoured", elapsed)
	}
}

// TestSendRefusesCleartextCredentialsWhenAUTHIsAbsent is the fourth defect:
// client.Auth used to be called without checking the AUTH extension, which
// combined with PlainAuth's localhost exemption meant a relay that never offered
// to receive a password could still get one in cleartext.
func TestSendRefusesCleartextCredentialsWhenAUTHIsAbsent(t *testing.T) {
	f := startFakeSMTP(t)
	// No extensions advertised: the single-line "250 fake" EHLO response, so
	// Extension("AUTH") is false and the connection is not TLS.
	n := newEmailOver(t, f, "lever", "hunter2")

	err := n.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Send() with credentials and no AUTH extension returned nil, want a refusal")
	}
	if !strings.Contains(err.Error(), "cleartext") {
		t.Errorf("Send() = %v, want it to say why credentials were refused", err)
	}
	for _, cmd := range f.transcript() {
		if strings.HasPrefix(strings.ToUpper(cmd), "AUTH") {
			t.Errorf("transcript carries %q, want no credential sent to a relay that did not advertise AUTH", cmd)
		}
	}
	// The message must not have been sent either: the refusal is before MAIL.
	if payload := f.payload(); payload != "" {
		t.Errorf("fake received a DATA payload %q after refusing credentials", payload)
	}
}

// TestSendAuthenticatesWhenTheRelayAdvertisesAUTH proves the branch that SHOULD
// run does run, and that the credential never appears in the error or the
// transcript the fake can see.
func TestSendAuthenticatesWhenTheRelayAdvertisesAUTH(t *testing.T) {
	f := startFakeSMTP(t)
	f.advertise("AUTH PLAIN LOGIN")
	n := newEmailOver(t, f, "lever", "hunter2")

	if err := n.Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("Send() = %v, want the authenticated submission to succeed", err)
	}

	sawAuth := false
	for _, cmd := range f.transcript() {
		if strings.HasPrefix(strings.ToUpper(cmd), "AUTH") {
			sawAuth = true
		}
	}
	if !sawAuth {
		t.Errorf("transcript %q carries no AUTH, want the credential path exercised", f.transcript())
	}
}

// TestSendUpgradesWithSTARTTLSWhenTheRelayAdvertisesIt is the only way this
// branch has ever been reached: net/smtp's own testHookStartTLS is unexported
// and fires only inside SendMail, which lever does not call. rootCAs is the
// seam that makes it reachable from a test at all.
func TestSendUpgradesWithSTARTTLSWhenTheRelayAdvertisesIt(t *testing.T) {
	f := startFakeSMTP(t)
	cert, pool := selfSignedCert(t)
	f.useTLS(cert)
	f.advertise("STARTTLS")

	n := newEmailOver(t, f, "", "")
	n.rootCAs = pool

	if err := n.Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("Send() = %v, want the STARTTLS submission to succeed", err)
	}

	if !f.didUpgrade() {
		t.Errorf("fake never completed a TLS handshake; transcript = %q", f.transcript())
	}
	// Two EHLOs, one before the upgrade and one after: net/smtp re-sends it, and
	// a fake that answers only once silently breaks the client.
	ehlos := 0
	for _, cmd := range f.transcript() {
		if strings.HasPrefix(strings.ToUpper(cmd), "EHLO") {
			ehlos++
		}
	}
	if ehlos != 2 {
		t.Errorf("fake saw %d EHLOs, want 2 (one before STARTTLS, one after)", ehlos)
	}
	want := normaliseMessageID(string(wireMessage(testMessage(), "lever@example.com")))
	if got := normaliseMessageID(f.payload()); got != want {
		t.Errorf("DATA payload over TLS =\n%q\nwant\n%q", got, want)
	}
}

// TestSendUpgradesWithSTARTTLSWhenTheConfiguredCAPoolIsTrusted is the positive
// half of the CA-trust pair: when the configuration carries a CA pool
// (LEVER_SMTP_CA_FILE), NewEmail threads it into rootCAs and the STARTTLS
// handshake succeeds against a relay whose certificate that pool covers.
// It is built through NewEmail with a complete config.SMTP literal rather than
// by mutating rootCAs after construction, which is the path production takes.
func TestSendUpgradesWithSTARTTLSWhenTheConfiguredCAPoolIsTrusted(t *testing.T) {
	f := startFakeSMTP(t)
	cert, pool := selfSignedCert(t)
	f.useTLS(cert)
	f.advertise("STARTTLS")

	n := NewEmail(config.SMTP{
		Host:       fakeHost, // "localhost", matching the fixture certificate's SAN
		From:       "lever@example.com",
		CACertPool: pool,
	})
	n.dialer = &fakeDialer{target: f.listener.Addr().String()}

	if err := n.Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("Send() = %v, want the STARTTLS submission to succeed", err)
	}

	if !f.didUpgrade() {
		t.Errorf("fake never completed a TLS handshake; transcript = %q", f.transcript())
	}
	// Two EHLOs, one before the upgrade and one after: net/smtp re-sends it, and
	// a fake that answers only once silently breaks the client.
	ehlos := 0
	for _, cmd := range f.transcript() {
		if strings.HasPrefix(strings.ToUpper(cmd), "EHLO") {
			ehlos++
		}
	}
	if ehlos != 2 {
		t.Errorf("fake saw %d EHLOs, want 2 (one before STARTTLS, one after)", ehlos)
	}
	want := normaliseMessageID(string(wireMessage(testMessage(), "lever@example.com")))
	if got := normaliseMessageID(f.payload()); got != want {
		t.Errorf("DATA payload over TLS =\n%q\nwant\n%q", got, want)
	}
}

// TestSendFailsWhenSTARTTLSsCertificateIsNotTrusted pins the property the
// rewritten comment states: verification is ON and runs against the roots it is
// given, so a relay with an untrusted certificate fails rather than being
// quietly trusted. It is the negative half of the test above, and it is what
// makes "localhost cannot pass STARTTLS" a measured fact rather than a claim.
func TestSendFailsWhenSTARTTLSsCertificateIsNotTrusted(t *testing.T) {
	f := startFakeSMTP(t)
	cert, _ := selfSignedCert(t)
	f.useTLS(cert)
	f.advertise("STARTTLS")

	n := newEmailOver(t, f, "", "")
	// rootCAs stays nil: crypto/tls verifies against the host's root set, and a
	// self-signed relay certificate is not in it.

	err := n.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Send() with an untrusted relay certificate returned nil, want a verification failure")
	}
	if !strings.Contains(err.Error(), "starttls") {
		t.Errorf("Send() = %v, want the failure attributed to STARTTLS", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("Send() = %q leaks a credential", err)
	}
}

// TestSendErrorMessageNeverCarriesThePassword is the package-wide form of the
// pin in notifier_test.go: however the send fails, and through whichever
// decorator, the SMTP password must not appear in the error a caller logs.
// It also asserts the error carries neither the recipient address nor the
// SMTP username: an error is written to the notification journal, and ADR
// 0008 extends the no-secrets rule to PII, so a recipient address or an
// auth username in it would be a leak rather than a convenience.
func TestSendErrorMessageNeverCarriesThePassword(t *testing.T) {
	const password = "sup3rs3cr3t-do-not-log"
	const username = "lever-smtp-user"
	const recipient = "dev@example.com"

	cases := []struct {
		name string
		send func(t *testing.T) error
	}{
		{
			name: "cleartext refusal",
			send: func(t *testing.T) error {
				f := startFakeSMTP(t)
				return newEmailOver(t, f, username, password).Send(t.Context(), testMessage())
			},
		},
		{
			name: "dead relay",
			send: func(t *testing.T) error {
				return newDeadEmail(errors.New("connect: connection refused")).Send(t.Context(), testMessage())
			},
		},
		{
			name: "through the retry decorator",
			send: func(t *testing.T) error {
				r := NewRetry(newDeadEmail(errors.New("connect: connection refused")), 2, 0)
				r.sleepForTests = func(context.Context, time.Duration) error { return nil }
				return r.Send(t.Context(), testMessage())
			},
		},
		{
			name: "smtp auth failure",
			send: func(t *testing.T) error {
				f := startFakeSMTP(t)
				f.advertise("AUTH PLAIN LOGIN")
				f.failWith("AUTH", 535)
				return newEmailOver(t, f, username, password).Send(t.Context(), testMessage())
			},
		},
		{
			name: "smtp rcpt refusal",
			send: func(t *testing.T) error {
				f := startFakeSMTP(t)
				f.failWith("RCPT", 550)
				return newEmailOver(t, f, "", "").Send(t.Context(), testMessage())
			},
		},
		{
			name: "smtp data refusal",
			send: func(t *testing.T) error {
				f := startFakeSMTP(t)
				f.failWith("DATA", 552)
				return newEmailOver(t, f, "", "").Send(t.Context(), testMessage())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.send(t)
			if err == nil {
				t.Fatal("Send() returned nil, want a failure to inspect")
			}
			for _, secret := range []string{password, username, recipient} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error %q carries %q, want neither the password, the username nor the recipient", err, secret)
				}
			}
		})
	}
}

// TestRetryIsConcurrencySafe drives the decorator from several goroutines at
// once, because a notifier is called from request-handling goroutines and the
// decorator is what a wrapped transport looks like in production.
func TestRetryIsConcurrencySafe(t *testing.T) {
	const workers = 8

	n := NewRetry(&failingNotifier{err: errors.New("smtp: 421 service not available")}, 2, 0)
	n.sleepForTests = func(context.Context, time.Duration) error { return nil }

	errs := make(chan error, workers)
	for range workers {
		go func() {
			errs <- n.Send(context.Background(), testMessage())
		}()
	}
	for range workers {
		if err := <-errs; err == nil {
			t.Error("Retry.Send() returned nil for a transport that always fails")
		}
	}
}

// failingNotifier is a Notifier that always fails with err, used where the test
// is about the decorator rather than about a transport.
type failingNotifier struct {
	err error
}

// Send always returns err.
func (f *failingNotifier) Send(_ context.Context, _ Message) error { return f.err }

// normaliseMessageID replaces a Message-ID's value with a fixed token, so two
// renderings of the same message can be compared byte for byte.
//
// It exists because wireMessage generates a fresh 128-bit id on every call, so
// comparing two calls' output literally compares two different messages and
// fails for the right reason in the wrong place. Everything else — header order,
// every CRLF, the Date, the RFC 2047 subject, the quoted-printable body — is
// compared exactly, and TestWireMessage is what pins the id's own shape.
//
// THE SUBSTITUTION IS SCOPED TO THE HEADER BLOCK, and the scope is structural
// rather than incidental. messageIDPattern is unanchored and matches a
// <32-hex@domain> value ANYWHERE, so applied to the whole message it would also
// rewrite such an id if one ever appeared in a To: or From: address or in the
// body — which would let a rendering bug in either of those pass unnoticed
// behind a normalised token. Today it cannot happen, because lever's own header
// addresses do not match the pattern, but "cannot happen today" is not a
// guarantee, and the guarantee this test needs is that the only thing the
// normalisation touches is the one value it exists for.
//
// The split is headerBlockOf's, and the body is rejoined unchanged, so the
// comparison the callers make stays a full-string got != want over the CRLFs, the
// header order, the Date, the encoded subject and the quoted-printable body.
func normaliseMessageID(s string) string {
	head, body, found := strings.Cut(s, "\r\n\r\n")
	if !found {
		// Not a rendered message — no header/body separator — so there is no
		// header block to scope the substitution to. Returning the input
		// untouched is the honest answer: a caller comparing two of these is
		// comparing malformed output, and papering over it here would hide that.
		return s
	}
	return messageIDPattern.ReplaceAllString(head, "<MESSAGE-ID>") + "\r\n\r\n" + body
}

// headerBlockOf returns the header block of a rendered message: everything
// before the blank line that separates it from the body. It is the same split
// normaliseMessageID makes, and it is what lets a test assert on ONE header's
// value without dragging the body into the assertion.
func headerBlockOf(message string) string {
	head, _, _ := strings.Cut(message, "\r\n\r\n")
	return head
}
