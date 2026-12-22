package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests pin the classification table on retry.go's type doc: which
// failures are retried at all, and which are terminal. They use a recording
// inner notifier rather than the fake relay, because the question here is what
// the DECORATOR decides, not what a transport reports — email_smtp_e2e_test.go
// is what pins the transport half, and the two are kept apart so a failure says
// which half broke. HOW the decorator retries once it has decided — the pause
// between attempts, the documented production budget, backoffFor — is retry_timing
// _test.go.

// recordingNotifier is a Notifier double that fails with a scripted error and
// records how often it was reached.
type recordingNotifier struct {
	mu    sync.Mutex
	err   error
	calls int
	msgs  []Message
	// perCall, when set, returns the error for call n (1-based) instead of err.
	perCall func(call int) error
}

// Send records the attempt and returns the scripted error.
func (r *recordingNotifier) Send(_ context.Context, msg Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	call := r.calls + 1
	r.calls = call
	r.msgs = append(r.msgs, msg)
	if r.perCall != nil {
		return r.perCall(call)
	}
	return r.err
}

// calls returns how many times Send was reached.
func (r *recordingNotifier) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

// noSleep makes the backoff free, so a test asserts on the number of pauses
// rather than waiting for them.
func noSleep(context.Context, time.Duration) error { return nil }

// newTestRetry returns a decorator over inner with the budget spelled out and
// the backoff made free.
func newTestRetry(inner Notifier, attempts int) *Retry {
	r := NewRetry(inner, attempts, 50*time.Millisecond)
	r.sleepForTests = noSleep
	return r
}

// TestRetryRetriesAFourXXReply pins the 4xx row: RFC 3463 §3 names 4.X.X a
// persistent transient failure, and RFC 5321 §4.2 says to read the FIRST digit
// only, so 421, 450, 451 and 452 are all retryable.
func TestRetryRetriesAFourXXReply(t *testing.T) {
	for _, code := range []int{421, 450, 451, 452} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			inner := &recordingNotifier{err: &textproto.Error{Code: code, Msg: "try again later"}}
			r := newTestRetry(inner, 3)

			err := r.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatalf("Retry.Send() with a %d returned nil, want the budget spent and the last error reported", code)
			}
			if got := inner.count(); got != 3 {
				t.Errorf("inner was reached %d times with a %d, want 3: a 4xx is transient", got, code)
			}
			if !strings.Contains(err.Error(), "3 attempt") {
				t.Errorf("Retry.Send() = %q, want it to report the attempts spent", err)
			}
		})
	}
}

// TestRetryStopsOnAFourXXWhenALaterAttemptSucceeds is the positive half: the
// budget is spent only because the transport keeps failing, and a 451 that
// clears on the second attempt ends the loop there.
func TestRetryStopsOnAFourXXWhenALaterAttemptSucceeds(t *testing.T) {
	inner := &recordingNotifier{perCall: func(call int) error {
		if call == 1 {
			return &textproto.Error{Code: 451, Msg: "greylisted"}
		}
		return nil
	}}
	r := newTestRetry(inner, 3)

	if err := r.Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("Retry.Send() = %v, want the second attempt to end the loop", err)
	}
	if got := inner.count(); got != 2 {
		t.Errorf("inner was reached %d times, want 2: a success ends the budget", got)
	}
}

// TestRetryNeverRepeatsAFiveXXReply pins the other side of the first-digit rule:
// RFC 3463 §3 says a 5.X.X is "not likely to be resolved by resending the
// message in the current form", so one attempt is the whole budget.
func TestRetryNeverRepeatsAFiveXXReply(t *testing.T) {
	for _, code := range []int{500, 530, 535, 550, 552, 553} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			inner := &recordingNotifier{err: &textproto.Error{Code: code, Msg: "no"}}
			r := newTestRetry(inner, 3)

			err := r.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatalf("Retry.Send() with a %d returned nil, want the permanent failure reported", code)
			}
			if got := inner.count(); got != 1 {
				t.Errorf("inner was reached %d times with a %d, want 1: a 5xx is permanent", got, code)
			}
			if !strings.Contains(err.Error(), "not retryable") {
				t.Errorf("Retry.Send() = %q, want it to say the failure is not retryable", err)
			}
		})
	}
}

// TestRetryNeverRepeatsAfterDataIsAccepted is the terminal rule, and the reason
// the classification is not simply the first digit: a 451 AT THE DATA STAGE is
// transient by code and terminal by what the relay may already hold. The owner's
// decision is zero duplicates, so the terminal reading wins.
//
// Its cases are all synthetic *textproto.Error, which is exactly why the rule
// used to hide a hole: an error carrying a protocol code took the errors.As
// branch, and the stage was only ever read inside it. The next test covers the
// shapes that carry no protocol error at all.
func TestRetryNeverRepeatsAfterDataIsAccepted(t *testing.T) {
	codes := []int{421, 450, 451, 452, 552}
	for _, code := range codes {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			inner := &recordingNotifier{err: fmt.Errorf("notify: smtp close data for dev@example.com: %w: %w", errDataAccepted, &textproto.Error{Code: code, Msg: "no"})}
			r := newTestRetry(inner, 3)

			err := r.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatalf("Retry.Send() with a post-DATA %d returned nil, want the failure reported", code)
			}
			if got := inner.count(); got != 1 {
				t.Errorf("inner was reached %d times after DATA with a %d, want 1: re-attempting could deliver twice", got, code)
			}
			if !errors.Is(err, errDataAccepted) {
				t.Errorf("Retry.Send() = %v, want the post-DATA marker to survive the wrap", err)
			}
		})
	}
}

// postDataShapes returns the post-DATA failures in the shapes they actually
// arrive in, each as (name, error wrapped by Send's real post-DATA form).
//
// email.go wraps THREE failures with errDataAccepted and only one of them carries
// a *textproto.Error: client.Data() failing does, and w.Write / w.Close failing
// do not. The six shapes a reviewer's probe measured are what those two writes
// produce — a reset or a broken pipe seen as a *net.OpError, an abrupt hang-up as
// a bare io.EOF, a truncated reply as io.ErrUnexpectedEOF, a socket deadline as a
// net.Error whose Timeout() is true, and a socket already gone as net.ErrClosed.
// Two real-socket shapes are added, because a constructed error proves less than
// a produced one:
//
//   - a write on a TCP connection whose peer closed is a *net.OpError whose
//     errors.Is reaches net.ErrClosed — the TCP form of the "already gone" row.
//   - a write on a closed net.Pipe is *errors.errorString and NOT a *net.OpError:
//     net.Pipe is synchronous and reports the closed end itself, where a TCP
//     connection wraps it. That makes it the stronger of the two rows, because it
//     proves the rule does not depend on the error carrying a net.Error either.
//
// The reset and broken-pipe rows stay constructed: no test can produce an
// ECONNRESET or an EPIPE on demand. The end-to-end half of this rule, over a real
// socket with the failure produced by the relay rather than by a double, lives in
// retry_smtp_test.go's fail-after-DATA test.
//
// The names of the first six are the ones the reviewer's probe printed, so its
// output and this table can be read side by side.
type postDataShape struct {
	name string
	// err is Send's real wrap of it: two %w verbs, so the sentinel and the inner
	// error both survive errors.Is and errors.As, which is what makes a failure
	// here a claim about the transport rather than about this table.
	err error
}

func postDataShapes(t *testing.T) []postDataShape {
	t.Helper()

	pipeA, pipeB := net.Pipe()
	_ = pipeB.Close()
	_, pipeWriteErr := pipeA.Write([]byte("x"))
	if pipeWriteErr == nil {
		_ = pipeA.Close()
		t.Fatal("write to a closed net.Pipe returned nil, want the shape the table is about")
	}
	_ = pipeA.Close()
	if errors.Is(pipeWriteErr, io.EOF) {
		t.Fatal("the closed-pipe write is io.EOF; the table's rows are meant to be distinct shapes")
	}

	return []postDataShape{
		{"*net.OpError (ECONNRESET)", &net.OpError{Op: "write", Net: "tcp", Err: syscall.ECONNRESET}},
		{"*net.OpError (EPIPE)", &net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE}},
		{"bare io.EOF", io.EOF},
		{"io.ErrUnexpectedEOF", io.ErrUnexpectedEOF},
		{"deadline expiry (i/o timeout)", &timeoutError{}},
		{"net.ErrClosed", net.ErrClosed},
		{"real write on a closed TCP conn", closedTCPWriteErr(t)},
		{"real write on a closed pipe", pipeWriteErr},
	}
}

// closedTCPWriteErr returns the error a write to a TCP connection whose peer has
// closed produces, from a real socket rather than a constructed one.
func closedTCPWriteErr(t *testing.T) error {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on 127.0.0.1:0: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial the fake peer: %v", err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept the fake peer: %v", err)
	}
	// Close BOTH ends, which is what makes the write fail with net.ErrClosed
	// rather than succeed into the kernel's buffer: a half-closed peer can still
	// accept bytes, and the row would then be measuring nothing.
	if err := conn.Close(); err != nil {
		t.Fatalf("close the client end: %v", err)
	}
	if err := peer.Close(); err != nil {
		t.Fatalf("close the peer end: %v", err)
	}

	if _, err := conn.Write([]byte("x")); err != nil {
		return err
	}
	t.Fatal("write to a closed TCP connection returned nil, want the shape the table is about")
	return nil
}

// TestRetryNeverRepeatsAfterDataIsAcceptedForAnyErrorShape is the regression pin
// for the hole the synthetic-error test above could not see: the stage check has
// to precede the first-digit rule AND the shape matching, or a post-DATA io.EOF,
// timeout or net.ErrClosed is retried and the message is delivered twice.
//
// Every row is asserted twice — once on retryable() directly and once through
// Send, counting how often the transport was reached — because the bug this
// replaces was invisible to retryable()'s callers and visible only as three
// sends. The inner error is kept apart from its wrap so the wrap itself is
// built once per row instead of three times, and so a failure says whether the
// shape or the stage reading of it is wrong.
func TestRetryNeverRepeatsAfterDataIsAcceptedForAnyErrorShape(t *testing.T) {
	for _, shape := range postDataShapes(t) {
		t.Run(shape.name, func(t *testing.T) {
			// Send's real post-DATA wrap: two %w verbs, so both the sentinel and
			// the inner error survive errors.Is and errors.As.
			wrapped := fmt.Errorf("notify: smtp write body for dev@example.com: %w: %w", errDataAccepted, shape.err)

			if !dataAccepted(wrapped) {
				t.Fatalf("dataAccepted(%v) = false, want true: this row is meant to carry the marker", shape.err)
			}
			if retryable(wrapped) {
				t.Errorf("retryable(post-DATA %v) = true, want false: the bare-error rules below the stage check must not be reached", shape.err)
			}

			inner := &recordingNotifier{err: wrapped}
			r := newTestRetry(inner, 3)

			err := r.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatalf("Retry.Send() with a post-DATA %v returned nil, want the failure reported", shape.err)
			}
			if got := inner.count(); got != 1 {
				t.Errorf("inner was reached %d times for a post-DATA %v, want 1: the relay may already hold the message", got, shape.err)
			}
			if !errors.Is(err, errDataAccepted) {
				t.Errorf("Retry.Send() = %v, want the post-DATA marker to survive the wrap", err)
			}
			if !strings.Contains(err.Error(), "not retryable") {
				t.Errorf("Retry.Send() = %q, want it to say the post-DATA failure is terminal", err)
			}
		})
	}
}

// TestRetryNeverRepeatsErrNotConfigured pins the configuration row: it is
// "this channel is off", and TestEmailNotConfigured is what says so.
func TestRetryNeverRepeatsErrNotConfigured(t *testing.T) {
	inner := &recordingNotifier{err: fmt.Errorf("%w: set LEVER_SMTP_HOST", ErrNotConfigured)}
	r := newTestRetry(inner, 3)

	err := r.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Retry.Send() with ErrNotConfigured returned nil, want the failure reported")
	}
	if got := inner.count(); got != 1 {
		t.Errorf("inner was reached %d times with ErrNotConfigured, want 1", got)
	}
	if !errors.Is(err, ErrNotConfigured) {
		t.Errorf("Retry.Send() = %v, want errors.Is(err, ErrNotConfigured) to still hold through the wrap", err)
	}
}

// TestRetryValidationFailureCarriesCauseValidate pins the decorator's own
// validation arm: a malformed message must come back with a QueueOutcome
// carrier whose Cause is CauseValidate, so a queued caller parks on attempt 1
// instead of degrading to CauseTransport and retrying. The cause is carried on
// the error, never inferred from its text.
func TestRetryValidationFailureCarriesCauseValidate(t *testing.T) {
	inner := &recordingNotifier{}
	r := newTestRetry(inner, 3)

	err := r.Send(t.Context(), Message{To: "dev@example.com", Kind: KindQuestion})
	if err == nil {
		t.Fatal("Retry.Send() with an invalid message returned nil, want the validation error")
	}
	if got := inner.count(); got != 0 {
		t.Errorf("inner was reached %d times with an invalid message, want 0: the decorator validates first", got)
	}
	outcome := outcomeFromError(err)
	if outcome.Cause != CauseValidate {
		t.Errorf("outcomeFromError(Send()).Cause = %v (%q), want CauseValidate: the queue would "+
			"degrade to CauseTransport and RETRY a deterministic failure", outcome.Cause, classOf(outcome.Cause))
	}
	decision, notBefore, class := QueueNext(1, QueueMaxAttempts, outcome)
	if decision != QueuePark || notBefore != 0 || class != "validate" {
		t.Errorf("QueueNext = (%v, %v, %q), want (park, 0, \"validate\")", decision, notBefore, class)
	}
}

// TestRetryNeverRepeatsAValidationError pins the deterministic row: a malformed
// message fails the same way every time, and the decorator checks it before the
// transport is reached at all — so a caller bug is never reported as three
// attempts at a relay that was never contacted.
func TestRetryNeverRepeatsAValidationError(t *testing.T) {
	inner := &recordingNotifier{err: errors.New("notify: message Subject is required")}
	r := newTestRetry(inner, 3)

	err := r.Send(t.Context(), Message{To: "dev@example.com", Kind: KindQuestion})
	if err == nil {
		t.Fatal("Retry.Send() with an invalid message returned nil, want the validation error")
	}
	if got := inner.count(); got != 0 {
		t.Errorf("inner was reached %d times with an invalid message, want 0: the decorator validates first", got)
	}
	if !strings.Contains(err.Error(), "Subject") {
		t.Errorf("Retry.Send() = %q, want the validation error itself", err)
	}
}

// TestRetryNeverRepeatsADroppedConnection pins the io.EOF row AND the decision the
// type doc records: bare io.EOF IS retried, per RFC 5321 §3.8 ("as if a 451"),
// even though net/smtp's EHLO fallback means a policy rejection at EHLO also
// arrives as io.EOF and so costs the whole budget. golang/go#56125 is the open
// issue behind it; the plan chose the better-cited rule and bounded the cost.
//
// EVERY CASE HERE IS A PRE-DATA SHAPE, and that qualifier is the test's whole
// reason for existing: the same six shapes after the DATA body was accepted are
// terminal, and TestRetryNeverRepeatsAfterDataIsAcceptedForAnyErrorShape is
// where they are pinned. Deleting that row would drop mail on the far more common
// case of a relay that simply hung up, so the rule stays — the stage decides
// which of the two answers applies, never the shape alone.
func TestRetryRepeatsADroppedConnection(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"bare io.EOF", io.EOF, true},
		{"wrapped io.EOF", fmt.Errorf("notify: smtp hello to relay: %w", io.EOF), true},
		{"io.ErrUnexpectedEOF", io.ErrUnexpectedEOF, true},
		{"net.ErrClosed", net.ErrClosed, true},
		{"a dial timeout", &timeoutError{}, true},
		{"context.DeadlineExceeded", context.DeadlineExceeded, true},
		{"connection refused", refusedDialError(), true},
		{"context.Canceled", context.Canceled, false},
		{"an arbitrary error", errors.New("something else entirely"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inner := &recordingNotifier{err: tc.err}
			r := newTestRetry(inner, 3)

			_ = r.Send(t.Context(), testMessage())
			got := inner.count()
			if tc.want && got != 3 {
				t.Errorf("inner was reached %d times for a retryable %v, want 3", got, tc.err)
			}
			if !tc.want && got != 1 {
				t.Errorf("inner was reached %d times for a non-retryable %v, want 1", got, tc.err)
			}
			if retryable(tc.err) != tc.want {
				t.Errorf("retryable(%v) = %v, want %v", tc.err, retryable(tc.err), tc.want)
			}
		})
	}
}

// refusedDialError returns a real refused-dial error rather than a synthetic
// one: the classification depends on the errno surviving the wrap, and only a
// real dial produces one.
func refusedDialError() error {
	_, err := net.Dial("tcp", "127.0.0.1:1")
	return err
}

// timeoutError is a net.Error that reports itself as a timeout, which is the
// shape a socket deadline expiry takes on the way out of net/smtp.
type timeoutError struct{}

// Error implements error.
func (e *timeoutError) Error() string { return "i/o timeout" }

// Timeout implements net.Error.
func (e *timeoutError) Timeout() bool { return true }

// Temporary implements net.Error.
func (e *timeoutError) Temporary() bool { return true }

// TestRetryHonoursTheAttemptBudget covers the two ends of the budget knob: fewer
// than one attempt means no retry at all, and an explicit count is honoured
// exactly.
func TestRetryHonoursTheAttemptBudget(t *testing.T) {
	cases := []struct {
		name     string
		attempts int
		want     int
	}{
		{"zero means one attempt", 0, 1},
		{"negative means one attempt", -3, 1},
		{"one means no retry", 1, 1},
		{"two means one re-attempt", 2, 2},
		{"five means four re-attempts", 5, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inner := &recordingNotifier{err: &textproto.Error{Code: 451, Msg: "try again"}}
			r := newTestRetry(inner, tc.attempts)

			_ = r.Send(t.Context(), testMessage())
			if got := inner.count(); got != tc.want {
				t.Errorf("attempts=%d reached inner %d times, want %d", tc.attempts, got, tc.want)
			}
		})
	}
}
