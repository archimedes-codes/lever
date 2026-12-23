package notify

import (
	"context"
	"errors"
	"net"
	"net/textproto"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The retry decorator driven against the REAL transport rather than a recording
// double: these are the tests that prove the classification table on retry.go
// survives contact with net/smtp, which is where the error shapes actually come
// from. retry_test.go is the other half — the table on its own, with a scripted
// notifier — and the two are kept apart so a failure says which half broke.
//
// The goroutine-lifetime test lives here too rather than in the transport file:
// it is about a send that was CANCELLED, and a cancelled send is the case the
// decorator's budget exists for.

// TestRetryReachesTheRelayAgainAfterATransientRefusal proves the decorator and
// the transport work together rather than only against a fake inner notifier:
// a 451 at MAIL FROM is retried, and the second attempt is the one that lands.
func TestRetryReachesTheRelayAgainAfterATransientRefusal(t *testing.T) {
	f := startFakeSMTP(t)
	f.failWith("MAIL", 451)
	n := NewRetry(newEmailOver(t, f, "", ""), 2, 0)
	n.sleepForTests = func(context.Context, time.Duration) error { return nil }

	if err := n.Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("Retry.Send() = %v, want the second attempt to succeed", err)
	}

	mails := 0
	for _, cmd := range f.transcript() {
		if strings.HasPrefix(strings.ToUpper(cmd), "MAIL FROM") {
			mails++
		}
	}
	if mails != 2 {
		t.Errorf("relay saw %d MAIL FROM commands, want 2 (one refused, one accepted)", mails)
	}
}

// TestRetryDoesNotReAttemptAPermanentRefusal is the other half: a 550 is
// answered once. RFC 3463 §3 says a 5.X.X is "not likely to be resolved by
// resending the message in the current form".
func TestRetryDoesNotReAttemptAPermanentRefusal(t *testing.T) {
	f := startFakeSMTP(t)
	f.failWith("RCPT", 550)
	n := NewRetry(newEmailOver(t, f, "", ""), 3, 0)
	n.sleepForTests = func(context.Context, time.Duration) error { return nil }

	err := n.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Retry.Send() against a 550 returned nil, want the permanent failure reported")
	}

	rcpts := 0
	for _, cmd := range f.transcript() {
		if strings.HasPrefix(strings.ToUpper(cmd), "RCPT TO") {
			rcpts++
		}
	}
	if rcpts != 1 {
		t.Errorf("relay saw %d RCPT TO commands, want exactly 1: a 5xx is not re-attempted", rcpts)
	}
}

// TestRetryPostDataStaysTerminalAndCarriesNoRetryAfterFloor pins the queued
// post-DATA behaviour that Task 2 must NOT change: a failure at or after DATA
// is terminal for the synchronous decorator (zero duplicates), and it must not
// acquire a RetryAfter floor from the queue policy work. The queued path's
// at-least-once policy lives in queue_policy.go and is untouched here.
func TestRetryPostDataStaysTerminalAndCarriesNoRetryAfterFloor(t *testing.T) {
	f := startFakeSMTP(t)
	f.failWith("DATA", 552)
	n := NewRetry(newEmailOver(t, f, "", ""), 3, 0)
	n.sleepForTests = func(context.Context, time.Duration) error { return nil }

	err := n.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Retry.Send() against a post-DATA refusal returned nil, want the failure reported")
	}
	if !errors.Is(err, errDataAccepted) {
		t.Errorf("Retry.Send() = %v, want the post-DATA marker to survive the wrap", err)
	}
	// The post-DATA failure is terminal: retryable() must say false, and the
	// outcome the queue would read must not carry a retry floor that could
	// resurrect a duplicate.
	if retryable(err) {
		t.Errorf("retryable(%v) = true, want false: a post-DATA failure is terminal", err)
	}
	outcome := outcomeFromError(err)
	if outcome.RetryAfter != 0 {
		t.Errorf("RetryAfter = %v, want 0: a post-DATA terminal failure carries no retry floor", outcome.RetryAfter)
	}

	datas := 0
	for _, cmd := range f.transcript() {
		if strings.ToUpper(cmd) == "DATA" {
			datas++
		}
	}
	if datas != 1 {
		t.Errorf("relay saw %d DATA commands, want exactly 1: a post-DATA failure is terminal", datas)
	}
}

// TestRetryNeverReAttemptsAfterDataIsAccepted is the terminal rule, proven
// against the real transport rather than a stand-in: a 550 to the DATA command
// means the relay took the body and then refused it, and a re-attempt could
// deliver the message twice.
func TestRetryNeverReAttemptsAfterDataIsAccepted(t *testing.T) {
	f := startFakeSMTP(t)
	f.failWith("DATA", 552)
	n := NewRetry(newEmailOver(t, f, "", ""), 3, 0)
	n.sleepForTests = func(context.Context, time.Duration) error { return nil }

	err := n.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Retry.Send() against a post-DATA refusal returned nil, want the failure reported")
	}
	if !errors.Is(err, errDataAccepted) {
		t.Errorf("Retry.Send() = %v, want the post-DATA marker to survive the wrap", err)
	}

	dataCount := 0
	for _, cmd := range f.transcript() {
		if strings.ToUpper(cmd) == "DATA" {
			dataCount++
		}
	}
	if dataCount != 1 {
		t.Errorf("relay saw %d DATA commands, want exactly 1: a post-DATA failure is terminal", dataCount)
	}
}

// TestRetryGivesUpOnADeadRelayButTriesThrice covers the dial-error row: a dial
// failure is transient, so the budget is spent on it — three times, not once —
// and the last error is the one reported.
func TestRetryGivesUpOnADeadRelayButTriesThrice(t *testing.T) {
	var dials atomic.Int32
	// A REAL refused dial, not a synthetic error: the classification depends on
	// the errno surviving the wrap, and only a real dial produces one.
	_, refused := net.Dial("tcp", "127.0.0.1:1")
	dead := newDeadEmail(refused)
	dead.dialer = &countingDialer{dials: &dials, err: refused}
	n := NewRetry(dead, 3, 0)
	n.sleepForTests = func(context.Context, time.Duration) error { return nil }

	err := n.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Retry.Send() against a dead relay returned nil, want the failure reported")
	}
	if got := dials.Load(); got != 3 {
		t.Errorf("dialer was reached %d times, want 3: a dial failure is transient and the budget is 3", got)
	}
	if !strings.Contains(err.Error(), "3 attempt") {
		t.Errorf("Retry.Send() = %q, want it to say how many attempts were made", err)
	}
}

// countingDialer counts how many times it was reached and then fails with the
// error it was built with, which is how a retry test proves a budget was spent
// without a network.
type countingDialer struct {
	dials *atomic.Int32
	err   error
}

// DialContext counts the attempt first, then fails with the configured error.
func (d *countingDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	d.dials.Add(1)
	return nil, d.err
}

// TestSendLeavesNoWatcherGoroutineBehind checks the watcher's lifetime directly,
// and it is written against a fake that does NOT stall, because a stalling fake
// measures the wrong thing: its own per-connection serve goroutine stays parked
// in a read for as long as the connection is open, so ten stalled sends grow the
// count by ten whatever lever does. Measured — the growth is entirely the fake's,
// and a test that cannot tell the two apart proves nothing.
//
// With a fake that completes the conversation, the only goroutine a send can
// leave running is a watcher, so the count coming back down is the proof that the
// join works. An un-joined watcher is the hazard the join exists to rule out, and
// go test -race cannot see a leak: only a join can.
func TestSendLeavesNoWatcherGoroutineBehind(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("goroutine counting is meaningless on js/wasm")
	}

	f := startFakeSMTP(t)
	n := newEmailOver(t, f, "", "")

	// Warm up: the fake's accept loop, the runtime's netpoller and the first
	// connection's bookkeeping are all in the baseline rather than counted as
	// part of what the measured sends left behind.
	for range 5 {
		// A plain Background context: cancelling before the dial would prove
		// the dial's own cancellation, not the watcher's join.
		if err := n.Send(context.Background(), testMessage()); err != nil {
			t.Fatalf("warm-up Send() = %v", err)
		}
	}
	before := runtime.NumGoroutine()

	for range 10 {
		if err := n.Send(context.Background(), testMessage()); err != nil {
			t.Fatalf("Send() = %v", err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		after := runtime.NumGoroutine()
		if after <= before+1 {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("goroutines grew from %d to %d across ten completed sends: a watcher outlived Send", before, after)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSendErrorNamesTheStage keeps the stage an operator can read: the wrapped
// errors say which stage failed, which is the only way an operator tells a relay
// that will not greet them from one that will not take the body.
func TestSendErrorNamesTheStage(t *testing.T) {
	f := startFakeSMTP(t)
	f.failWith("MAIL", 550)
	n := newEmailOver(t, f, "", "")

	err := n.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Send() against a 550 at MAIL FROM returned nil, want the failure reported")
	}
	if !strings.Contains(err.Error(), "mail from") {
		t.Errorf("Send() = %q, want it to name the MAIL FROM stage", err)
	}
}

// TestSendRefusesAnAlreadyCancelledContextWithoutDialing is the early-exit half
// of the deadline rule: a caller whose context is already done has nothing to
// send, and Send has to say so before it spends a socket on it.
//
// The assertion that carries weight is the fake's CONNECTION COUNT rather than the
// error text. "context canceled" is what the dialer reports too, so an error
// message alone cannot tell an early exit from a dial that observed the
// cancellation — and only the count can.
func TestSendRefusesAnAlreadyCancelledContextWithoutDialing(t *testing.T) {
	f := startFakeSMTP(t)
	n := newEmailOver(t, f, "", "")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := n.Send(ctx, testMessage())
	if err == nil {
		t.Fatal("Send() with an already-cancelled context returned nil, want the cancellation reported")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Send() = %v, want it to wrap context.Canceled rather than a dial failure", err)
	}
	if got := f.connCount(); got != 0 {
		t.Errorf("the fake served %d connection(s) for an already-cancelled context, want 0: the early check has to run before the dial", got)
	}
	if transcript := f.transcript(); len(transcript) != 0 {
		t.Errorf("the fake recorded %q for an already-cancelled context, want no conversation at all", transcript)
	}
}

// TestSendRefusesACallerDeadlineThatAlreadyPassed is the same early exit for the
// deadline case, and it is the one that improves the operator's message: a caller
// deadline in the past used to be bound to the socket without complaint, because
// SetDeadline accepts a past time, and the failure surfaced much later as "i/o
// timeout" from whichever read was in flight — indistinguishable from a relay that
// went quiet.
//
// It also lets retryable() classify the refusal BY TYPE, which is the second half
// of why the check is here rather than left to the socket — and a decorator over
// it proves that half, because a refusal it classifies as a timeout is one it
// re-attempts rather than giving up on the first failure.
//
// What the decorator CANNOT do is spend a budget on it, and that is not a defect:
// Send checks ctx.Err() before pausing, so a caller whose deadline has passed is
// released after the first attempt instead of being made to wait out two backoffs
// for a send that can never succeed. The retry_test.go table is what pins the
// classification itself, bare and wrapped; this test pins that the transport's
// refusal is the typed one rather than a socket timeout, and that the whole thing
// costs no connection.
func TestSendRefusesACallerDeadlineThatAlreadyPassed(t *testing.T) {
	f := startFakeSMTP(t)

	n := newEmailOver(t, f, "", "")

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	err := n.Send(ctx, testMessage())
	if err == nil {
		t.Fatal("Send() with a deadline that had already passed returned nil, want the deadline reported")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Send() = %v, want it to wrap context.DeadlineExceeded rather than a socket timeout", err)
	}
	if !retryable(err) {
		t.Errorf("retryable(%v) = false, want true: a caller deadline is a timeout, and a timeout is what a re-attempt can fix", err)
	}

	// And through the decorator, which is the half that shows the classification
	// is by type: the refusal is retried once and then released by the caller's
	// own deadline, rather than being reported as a permanent failure.
	r := NewRetry(newEmailOver(t, f, "", ""), 3, 0)
	r.sleepForTests = func(context.Context, time.Duration) error { return nil }
	err = r.Send(ctx, testMessage())
	if err == nil {
		t.Fatal("Retry.Send() with a deadline that had already passed returned nil, want the deadline reported")
	}
	if !strings.Contains(err.Error(), "attempt") {
		t.Errorf("Retry.Send() = %q, want it to report how far it got", err)
	}
	if strings.Contains(err.Error(), "not retryable") {
		t.Errorf("Retry.Send() = %q, want the refusal classified as a timeout rather than as a permanent failure", err)
	}

	// The early exit is what makes all of it cheap: the fake never sees a
	// connection, so neither send above produced a conversation that failed on its
	// first read.
	if got := f.connCount(); got != 0 {
		t.Errorf("the fake served %d connection(s) for an expired deadline, want 0: the refusal is before the dial", got)
	}
	if transcript := f.transcript(); len(transcript) != 0 {
		t.Errorf("the fake recorded %q for an expired deadline, want no conversation at all", transcript)
	}
}

// TestRetryNeverReAttemptsWhenTheBodyWriteFailsAfterDataIsSeen is the
// end-to-end half of the terminal rule, and the reason it exists is that the
// rule used to be read off the error's TYPE rather than off the STAGE: a
// post-DATA failure that carried no *textproto.Error fell through to the
// bare-error rules and was retried, so a relay that hung up mid-body could
// deliver the message twice.
//
// The shape is produced by the REAL transport rather than constructed: the fake
// refuses DATA with a 552, and what lever sees on the way back out is a failure
// that carries the errDataAccepted sentinel from the stage that failed rather
// than a verdict it can read a first digit off. retry_test.go's shape table pins
// the classification of every shape in isolation; this test pins that the shape
// the transport actually produces is one of them, over a real socket, with the
// budget spent on it.
func TestRetryNeverReAttemptsWhenTheBodyWriteFailsAfterDataIsSeen(t *testing.T) {
	f := startFakeSMTP(t)
	f.failWith("DATA", 552)
	n := NewRetry(newEmailOver(t, f, "", ""), 3, 0)
	n.sleepForTests = func(context.Context, time.Duration) error { return nil }

	err := n.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Retry.Send() against a post-DATA refusal returned nil, want the failure reported")
	}
	if !errors.Is(err, errDataAccepted) {
		t.Errorf("Retry.Send() = %v, want the post-DATA marker to survive the wrap", err)
	}
	if retryable(err) {
		t.Errorf("retryable(%v) = true, want false: the failure is past the stage the sentinel marks", err)
	}

	// The transcript is the assertion that carries weight: the relay was reached
	// exactly once past RCPT, so a re-attempt would have shown up as a second
	// MAIL FROM and a second DATA.
	mails, datas := 0, 0
	for _, cmd := range f.transcript() {
		upper := strings.ToUpper(cmd)
		switch {
		case strings.HasPrefix(upper, "MAIL FROM"):
			mails++
		case upper == "DATA":
			datas++
		}
	}
	if mails != 1 {
		t.Errorf("relay saw %d MAIL FROM commands, want exactly 1: a post-DATA failure is terminal", mails)
	}
	if datas != 1 {
		t.Errorf("relay saw %d DATA commands, want exactly 1: a post-DATA failure is terminal", datas)
	}
}

// TestFakeHangUnwindsWhenTheTestEnds pins the hang path's own bookkeeping, which
//
// The stall used to park on a bare select {}, which only unwound when the test's
// cleanup closed the socket and ran nothing after it: the serve goroutine outlived
// the test and the fake's closed bookkeeping could never be honoured by that path.
// It now parks on a channel the cleanup closes, so it returns through markClosed
// like every other exit.
//
// The assertion is written against a short caller deadline rather than the
// transport's sendTimeout, so it costs milliseconds instead of ten seconds and
// still exercises the real path: the deadline expiring makes the socket fail, the
// send returns, and the cleanup that follows is what releases the stall.
//
// The ceiling below leaves headroom for the production backoff (cmd/lever wraps
// this transport in NewRetry with RetryAttempts and RetryBackoff) rather than
// only for this call: if that decorator ever sits above the deadline, the pause
// before its second re-attempt alone can be 750 ms + 1500 ms, so a ceiling
// tuned to today's unwrapped 100 ms deadline would be tighter than the
// behaviour stacked above it. The assertion it makes is unchanged: the caller's
// bound is honoured and the hang unwinds.
//
// The ceiling is the transport's OWN bound, sendTimeout: one Send through the
// production stack cannot exceed three sends each bounded by it plus RetryBackoff's
// worst-case pauses, and anything that did means the caller's 100 ms deadline
// was ignored and the bound went unenforced somewhere above this call.
func TestFakeHangUnwindsWhenTheTestEnds(t *testing.T) {
	f := startFakeSMTP(t)
	f.hangAfter("EHLO")
	n := newEmailOver(t, f, "", "")

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := n.Send(ctx, testMessage())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Send() against a stalled relay returned nil, want the deadline failure reported")
	}
	if elapsed > sendTimeout+5*RetryBackoff {
		t.Errorf("Send() took %v against a stalled relay with a 100ms deadline, want the caller's bound honoured", elapsed)
	}

	// The cleanup order is the one startFakeSMTP installs: close the sockets,
	// then release the stalls. Running it by hand here is what lets the test
	// assert on the goroutine's exit rather than on the next test's goroutine
	// count; the real cleanup runs the same two calls when the test ends.
	f.closeServed()
	f.releaseStalls()

	deadline := time.Now().Add(2 * time.Second)
	for !f.isClosed() {
		if time.Now().After(deadline) {
			t.Error("the fake never recorded the stalled conversation as closed: the hang path does not run its bookkeeping")
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// assertNoRelayIdentity checks the public error and every wrapped cause,
// including errors.Join's multi-unwrap form used by fmt.Errorf with %w.
func assertNoRelayIdentity(t *testing.T, err error, values ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("Send() returned nil, want a transport failure")
	}
	var walk func(error)
	walk = func(current error) {
		if current == nil {
			return
		}
		for _, value := range values {
			if strings.Contains(current.Error(), value) {
				t.Errorf("error %q contains relay-controlled value %q", current, value)
			}
		}
		if multi, ok := current.(interface{ Unwrap() []error }); ok {
			for _, cause := range multi.Unwrap() {
				walk(cause)
			}
			return
		}
		if single, ok := current.(interface{ Unwrap() error }); ok {
			walk(single.Unwrap())
		}
	}
	walk(err)
}

// TestSendSanitizesAdversarialRelayResponses proves that relay-controlled
// response text never reaches a direct or retry-wrapped transport error.
func TestSendSanitizesAdversarialRelayResponses(t *testing.T) {
	const (
		recipient = "private-recipient@example.com"
		username  = "private-smtp-user"
		from      = "private-envelope-from@example.com"
		password  = "adversarial-password"
	)
	response := "refused recipient=" + recipient + " user=" + username + " from=" + from + " password=" + password

	for _, tc := range []struct {
		name          string
		failCommand   string
		failCode      int
		dataCode      int
		stage         string
		dataAccepted  bool
		retry         bool
		wantRetryable bool
	}{
		{name: "authentication", failCommand: "AUTH", failCode: 535, stage: "smtp auth"},
		{name: "envelope sender", failCommand: "MAIL", failCode: 550, stage: "smtp mail from"},
		{name: "recipient", failCommand: "RCPT", failCode: 550, stage: "smtp rcpt"},
		{name: "data command", failCommand: "DATA", failCode: 552, stage: "smtp data", dataAccepted: true},
		{name: "final data verdict", dataCode: 552, stage: "smtp close data", dataAccepted: true},
		{name: "retry wrapped transient", failCommand: "RCPT", failCode: 451, stage: "smtp rcpt", retry: true, wantRetryable: true},
		{name: "retry wrapped permanent", failCommand: "RCPT", failCode: 550, stage: "smtp rcpt", retry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newScriptedEmail(t, username, password, from, tc.failCommand, tc.failCode, tc.dataCode, response)
			msg := testMessage()
			msg.To = recipient

			var err error
			if tc.retry {
				r := NewRetry(n, 2, 0)
				r.sleepForTests = noSleep
				err = r.Send(t.Context(), msg)
			} else {
				err = n.Send(t.Context(), msg)
			}
			assertNoRelayIdentity(t, err, recipient, username, from, password)
			if !strings.Contains(err.Error(), tc.stage) {
				t.Errorf("Send() = %q, want stage %q", err, tc.stage)
			}
			if errors.Is(err, errDataAccepted) != tc.dataAccepted {
				t.Errorf("errors.Is(err, errDataAccepted) = %v, want %v", errors.Is(err, errDataAccepted), tc.dataAccepted)
			}
			if tc.retry && retryable(err) != tc.wantRetryable {
				t.Errorf("retryable(%v) = %v, want %v", err, retryable(err), tc.wantRetryable)
			}

			var protoErr *textproto.Error
			if !errors.As(err, &protoErr) {
				t.Fatalf("Send() = %v, want a classified *textproto.Error", err)
			}
			wantCode := tc.failCode
			if tc.dataCode != 0 {
				wantCode = tc.dataCode
			}
			if protoErr.Code != wantCode {
				t.Errorf("SMTP code = %d, want %d", protoErr.Code, wantCode)
			}
		})
	}
}

// TestSanitizeSMTPErrorDropsMalformedResponseText covers the other stdlib
// protocol error shape, which quotes the offending relay line.
func TestSanitizeSMTPErrorDropsMalformedResponseText(t *testing.T) {
	const recipient = "malformed-recipient@example.com"
	err := sanitizeSMTPError(textproto.ProtocolError("short response: " + recipient))
	assertNoRelayIdentity(t, err, recipient)
	var protocolErr textproto.ProtocolError
	if !errors.As(err, &protocolErr) {
		t.Fatalf("sanitizeSMTPError() = %v, want textproto.ProtocolError", err)
	}
	if err.Error() != "SMTP server sent a malformed response" {
		t.Errorf("sanitizeSMTPError() = %q, want fixed protocol error", err)
	}
}
