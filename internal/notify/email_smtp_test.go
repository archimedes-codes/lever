package notify

import (
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"testing"
)

// This file is the FAKE SMTP RELAY's lifecycle: the listener, the accept loop,
// the per-connection bookkeeping, the knobs a test turns, and the assertions a
// test reads back. The dialogue one connection runs — the 220 greeting, EHLO,
// STARTTLS, AUTH, MAIL, RCPT, DATA and QUIT — is email_smtp_conversation_test.go,
// and the fixtures that point a notifier at the fake are
// email_smtp_fake_test.go.
//
// It is the first non-HTTP loopback fake in the tree, and with those two files it
// is what proves the email transport works — the real net/smtp client driven over
// a real TCP socket, with the bytes the relay receives asserted on.
//
// The three files were one file until the commits that grew it past AGENTS.md's
// ~600-line tripwire; the seam is the one the file already had, server against
// fixtures, with the conversation named for itself rather than added to the pile.
//
// It is deliberately UNTAGGED and needs no environment variable. The repo's
// integration tag means "needs Postgres" — make test-integration supplies only
// LEVER_DATABASE_URL — so gating a loopback listener behind it would make
// `go test ./...` silently skip the one test that proves the send path, which is
// the failure AGENTS.md warns about. The precedent for an untagged loopback
// listener is internal/server/server_lifecycle_test.go's listenEphemeral.
//
// The transcript this fake speaks, cleartext and unauthenticated, is printed at
// the top of email_smtp_conversation_test.go, which is where the lines are
// written.

// fakeSMTP is a hand-rolled SMTP server on a loopback listener.
type fakeSMTP struct {
	// listener is the bound socket; Addr().String() is what a dialer dials.
	listener net.Listener

	// failAt is the upper-cased command prefix the fake answers with a failure
	// instead of running, and failCode is that failure's SMTP code. Empty
	// failAt means "behave normally".
	failAt   string
	failCode int
	// failTimes is how many matching commands are refused before the fake starts
	// answering normally again. It defaults to 1, which is what a retry test
	// needs: a relay that blinks, rather than one that is permanently down.
	failTimes int

	// extensions are the EHLO capability lines the first EHLO advertises, each
	// already in "KEY[ value]" form. Empty means the single-line "250 fake"
	// response, which yields an empty extension map — the shape a minimal relay
	// has, and the one that makes the STARTTLS and AUTH branches skip cleanly.
	extensions []string
	// advertised records whether advertise() was ever called, which is NOT the
	// same question as whether the list is empty: an empty list means "a minimal
	// relay that advertises nothing", and a nil-only check would make
	// advertise("STARTTLS") indistinguishable from saying nothing at all.
	advertised bool

	// tlsCert, when non-nil, makes the fake complete a STARTTLS upgrade with it
	// and answer EHLO a SECOND time afterwards, which is what net/smtp does and
	// what a hand-rolled fake most often forgets.
	tlsCert tls.Certificate

	// hangAt is the upper-cased command prefix after which the fake stops
	// replying and holds the connection open, which is what a stalled mail
	// server looks like from the client's side.
	hangAt string

	// connsMu serialises every field the fake's goroutines write — the
	// transcript, the payload, the connection bookkeeping and the stall channels
	// below — so a hang path's decision to park is atomic with the cleanup's
	// decision to release it.
	mu sync.Mutex

	// commands is every command line the fake received, in order.
	commands []string
	// data is the DATA payload as it arrived, with dot-stuffing undone and the
	// terminating dot-line removed — the bytes the client meant to send.
	data string
	// upgraded records whether a STARTTLS handshake completed.
	upgraded bool
	// closed records that the connection ended.
	closed bool
	// served holds the connections the fake has accepted, so the test's cleanup
	// can close the ones it is stalling on: a hung serve goroutine never returns
	// from its read on its own.
	served []net.Conn
	// stalls holds one done channel per parked serve goroutine, each closed by
	// the cleanup. The hang path parks on its own channel rather than on a bare
	// select {}, so a stalled conversation unwinds when the test ends instead of
	// leaking a goroutine that only dies when the socket does.
	stalls []chan struct{}
}

// startFakeSMTP binds a fake relay and starts serving it until the test ends.
func startFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on 127.0.0.1:0: %v", err)
	}
	f := &fakeSMTP{listener: ln}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				// Closing the listener is the normal way this loop ends; the
				// test's cleanup does it.
				return
			}
			f.markServed(conn)
			go func() {
				f.serve(conn)
			}()
		}
	}()

	t.Cleanup(func() {
		// Close the listener, which ends the accept loop, then close every
		// connection the fake served and release every conversation it is
		// stalling on — in that order. The connections are closed BEFORE any
		// waiting because a connection this fake is deliberately hanging on
		// never returns from its read on its own, and the release comes after
		// them so a goroutine parked in a read is woken by the socket closing and
		// a goroutine parked in the hang's select is woken by the channel.
		_ = ln.Close()
		f.closeServed()
		f.releaseStalls()

		// The accept loop is deliberately NOT joined. It is parked in Accept
		// whenever no connection is pending, and closing the listener does not
		// reliably wake a goroutine already inside Accept on every platform —
		// joining it here deadlocked the cleanup of every happy-path test, which
		// is the one thing a test helper must never do. The goroutine ends on
		// its own the moment Accept returns an error, and it holds no resource
		// the process needs after the test: the listener is closed and every
		// connection it handed out is closed above.
	})
	return f
}

// markServed records a connection the fake has accepted, so the cleanup can close
// it. The socket type no longer decides whether it is tracked: a conn this fake
// serves is a conn the cleanup has to end, whichever implementation it is.
func (f *fakeSMTP) markServed(conn net.Conn) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.served = append(f.served, conn)
}

// closeServed closes every connection the fake has served.
func (f *fakeSMTP) closeServed() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, conn := range f.served {
		_ = conn.Close()
	}
}

// stalled reports whether this connection's conversation should hang, and when it
// should, returns the done channel it parks on.
//
// Checking hangAt and arming the stall under ONE hold of the lock is the whole
// trick: releaseStalls takes the same lock, so a serve goroutine that arrives
// after the cleanup has already run finds a released channel and parks on nothing,
// while one that arrives first is in f.stalls and gets closed. The alternative —
// reading hangAt here and arming the channel later — leaves a window where the
// cleanup releases nothing and the goroutine parks forever.
//
// A cleanup that already ran is recognised by the released channel it left behind,
// which is what makes the late arrival cheap: the goroutine takes the closed
// channel, returns through markClosed, and never allocates a second one.
func (f *fakeSMTP) stalled(cmd string) (bool, chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hangAt == "" || !strings.HasPrefix(strings.ToUpper(cmd), f.hangAt) {
		return false, nil
	}
	// A cleanup that already ran released every stall it could see; a channel
	// handed out after that must come back closed, or this goroutine parks on a
	// channel nobody will ever close.
	for _, done := range f.stalls {
		select {
		case <-done:
			return true, done
		default:
		}
	}
	done := make(chan struct{})
	f.stalls = append(f.stalls, done)
	return true, done
}

// releaseStalls lets every stalled conversation's serve goroutine return. The
// hang path takes f.mu around the same field, so a goroutine that is between
// "decided to hang" and "parked" is either already parked and gets released
// here, or takes the lock after this and finds a released channel — the two
// orderings both end with the goroutine returning rather than leaking.
//
// It is called from the test's cleanup, AFTER the sockets are closed, so a
// goroutine parked in a read is woken by the socket and a goroutine parked in the
// hang is woken by the channel.
func (f *fakeSMTP) releaseStalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, done := range f.stalls {
		select {
		case <-done:
		default:
			close(done)
		}
	}
	f.stalls = nil
}

// advertise makes the first EHLO advertise the given extensions. Calling it
// with no extensions is the same as not calling it: a relay that offers nothing
// is the fake's default.
func (f *fakeSMTP) advertise(exts ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extensions = exts
	f.advertised = len(exts) > 0
}

// useTLS gives the fake a certificate to complete STARTTLS with.
func (f *fakeSMTP) useTLS(cert tls.Certificate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tlsCert = cert
}
