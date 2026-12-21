// Package server — the plain-run proof that POST /v1/notifications reaches a
// real SMTP socket.
//
// WHY THIS FILE EXISTS. Every other notification test in this package injects a
// *fakeNotifier through the harness in notifications_fake_test.go, whose
// notifier field is a concrete *fakeNotifier and therefore cannot hold a real
// notify.Email. The only composition-root chain test that does cross the route
// into a real transport is cmd/lever/notifications_e2e_test.go, which sits behind
// //go:build integration and a LEVER_DATABASE_URL skip. So nothing in a plain
// `go test ./...` run proves the route → owner lookup → notifier → SMTP chain at
// all.
//
// THIS FILE IS THAT PROOF, UNTAGGED AND WITHOUT A DATABASE. It builds server.New
// directly (not through the harness) with a real notify.NewEmail pointed at a
// minimal plaintext loopback SMTP listener, and only the verifier and the
// address lookup are doubles. The test runs under plain `go test ./...` because
// a loopback listener needs no environment variable and no build tag — the same
// reasoning internal/notify/email_smtp_test.go gives for its own untagged fake.
//
// WHAT IS NOT PROVED HERE, AND IS NOT CLAIMED: real token verification (the
// verifier is notifyVerifier{}, a fixture) and a real Postgres owner lookup (the
// lookup is fakeAddressLookup, a fixture). What IS proved is that the handler,
// notify.Prose, and notify.Email compose into a real TCP submission whose
// RCPT TO and DATA payload arrive at the socket.
package server

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
)

// transportSMTPListener is a minimal plaintext SMTP relay on a loopback
// listener. It speaks just enough of net/smtp for the conversation lever's
// Email transport runs: a 220 greeting, EHLO (single-line 250 with no
// extensions, so the STARTTLS and AUTH branches skip cleanly), MAIL FROM,
// RCPT TO, DATA (dot-stuffed body terminated by a lone dot line), and QUIT.
//
// It is deliberately a NARROWER fake than internal/notify's fakeSMTP: this
// file's subject is the route-to-socket chain, not the transport's edge cases
// (STARTTLS, AUTH, hang paths, failure injection), and those live in
// internal/notify's own tests. The narrowness is what keeps this file under
// the line-count tripwire.
type transportSMTPListener struct {
	listener net.Listener

	// mu guards every field the listener's goroutines write: the RCPT recipients,
	// the DATA payload, and the served connections the cleanup has to close.
	mu sync.Mutex
	// rcpts records every RCPT TO address, in order.
	rcpts []string
	// data is the DATA payload with dot-stuffing undone and the terminating dot
	// line removed — the bytes the client meant to send.
	data string
	// served holds every accepted connection so the cleanup can close them.
	served []net.Conn
}

// startTransportSMTPListener binds a plaintext relay on 127.0.0.1:0 and starts
// serving it until the test ends. The port actually bound is returned so the
// test can point notify.NewEmail at it.
func startTransportSMTPListener(t *testing.T) (l *transportSMTPListener, port int) {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on 127.0.0.1:0: %v", err)
	}
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener address %q: %v", ln.Addr().String(), err)
	}
	port, err = strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse listener port %q: %v", portStr, err)
	}

	l = &transportSMTPListener{listener: ln}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				// Closing the listener is the normal way this loop ends; the
				// test's cleanup does it.
				return
			}
			l.markServed(conn)
			go l.serve(conn)
		}
	}()

	t.Cleanup(func() {
		// Close the listener, which ends the accept loop, then close every
		// connection the listener served — in that order. The accept goroutine
		// is deliberately NOT joined: it is parked in Accept whenever no
		// connection is pending, and closing the listener does not reliably wake
		// a goroutine already inside Accept on every platform. Joining it here
		// deadlocked the cleanup of internal/notify/email_smtp_test.go's happy-
		// path tests, which is the one thing a test helper must never do. The
		// goroutine ends on its own when Accept returns an error, and it holds
		// no resource the process needs after the test.
		_ = ln.Close()
		l.mu.Lock()
		for _, conn := range l.served {
			_ = conn.Close()
		}
		l.mu.Unlock()
	})

	return l, port
}

// markServed records a connection the listener has accepted, so the cleanup
// can close it.
func (l *transportSMTPListener) markServed(conn net.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.served = append(l.served, conn)
}

// serve runs one connection's SMTP conversation.
func (l *transportSMTPListener) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	w := bufio.NewWriter(conn)
	r := bufio.NewReader(conn)

	if _, err := fmt.Fprint(w, "220 transport ESMTP ready\r\n"); err != nil {
		return
	}
	if err := w.Flush(); err != nil {
		return
	}

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(cmd)

		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			// A single-line 250 is a valid EHLO response and yields an empty
			// extension map, which is what makes the STARTTLS and AUTH branches
			// skip without an error.
			if !writeTransportSMTPLine(w, "250 transport") {
				return
			}
		case strings.HasPrefix(upper, "MAIL"):
			if !writeTransportSMTPLine(w, "250 OK") {
				return
			}
		case strings.HasPrefix(upper, "RCPT"):
			// Extract the address between < and > and record it.
			if start := strings.Index(cmd, "<"); start >= 0 {
				if end := strings.Index(cmd[start:], ">"); end >= 0 {
					l.mu.Lock()
					l.rcpts = append(l.rcpts, cmd[start+1:start+end])
					l.mu.Unlock()
				}
			}
			if !writeTransportSMTPLine(w, "250 OK") {
				return
			}
		case strings.HasPrefix(upper, "DATA"):
			if !l.serveData(r, w) {
				return
			}
		case strings.HasPrefix(upper, "QUIT"):
			if _, err := fmt.Fprint(w, "221 Bye\r\n"); err != nil {
				return
			}
			_ = w.Flush()
			return
		default:
			if !writeTransportSMTPLine(w, "250 OK") {
				return
			}
		}
	}
}

// serveData reads a dot-stuffed body and answers the verdict on it.
func (l *transportSMTPListener) serveData(r *bufio.Reader, w *bufio.Writer) bool {
	if _, err := fmt.Fprint(w, "354 Go ahead\r\n"); err != nil {
		return false
	}
	if err := w.Flush(); err != nil {
		return false
	}

	var body strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return false
		}
		if line == ".\r\n" {
			break
		}
		// Undo dot-stuffing: net/smtp's DotWriter escapes a leading dot by
		// doubling it, so a body line that begins with a dot arrives as ".."
		// and the fake removes one.
		body.WriteString(strings.TrimPrefix(line, "."))
	}

	l.mu.Lock()
	l.data = body.String()
	l.mu.Unlock()

	if _, err := fmt.Fprint(w, "250 OK: queued as transport\r\n"); err != nil {
		return false
	}
	return w.Flush() == nil
}

// writeTransportSMTPLine writes one single-line response and flushes it.
func writeTransportSMTPLine(w *bufio.Writer, line string) bool {
	if _, err := fmt.Fprintf(w, "%s\r\n", line); err != nil {
		return false
	}
	return w.Flush() == nil
}

// rcptList returns every RCPT TO address the listener received, in order.
func (l *transportSMTPListener) rcptList() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.rcpts...)
}

// payload returns the DATA payload the listener received.
func (l *transportSMTPListener) payload() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data
}

// TestNotificationRouteReachesARealSMTPListenerWithFakeOwnerCollaborators
// proves the plain-run composition-root chain: POST /v1/notifications →
// handleNotification → submitNotification → notify.Prose → notify.Email → a
// real TCP socket. Only the verifier and the address lookup are doubles; the
// handler, the prose, and the email transport are all real.
//
// The name says what it proves and does not claim more: "fake owner
// collaborators" because notifyVerifier and fakeAddressLookup are fixtures,
// not real token verification or a real Postgres lookup.
func TestNotificationRouteReachesARealSMTPListenerWithFakeOwnerCollaborators(t *testing.T) {
	listener, port := startTransportSMTPListener(t)

	logger, _ := newTestLogger()
	deps := testDeps()
	deps.Verifier = notifyVerifier{}
	deps.NotifierAddress = &fakeAddressLookup{addresses: map[string]string{notifyTestUser: notifyTestAddress}}
	deps.NotificationQueue = nil // the synchronous path
	// NewEmail installs its real net.Dialer, so no dialer injection is needed.
	// Plaintext config means no STARTTLS and no dependency on the CA-pool work.
	deps.Notifier = notify.NewEmail(config.SMTP{
		Host: "127.0.0.1",
		Port: port,
		From: "lever@example.com",
	})

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, notifyRealPath, strings.NewReader(`{"kind":"question"}`))
	req.Header.Set("Authorization", "Bearer "+notifyTestToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST %s = %d, want 204 (body %q)", notifyRealPath, rec.Code, rec.Body.String())
	}

	// The envelope recipient the listener saw must be the owner's address the
	// fake lookup answered, not the device id and not a request-supplied value.
	rcpts := listener.rcptList()
	if len(rcpts) != 1 {
		t.Fatalf("RCPT TO count = %d, want 1 (rcpts %q)", len(rcpts), rcpts)
	}
	if rcpts[0] != notifyTestAddress {
		t.Errorf("RCPT TO = %q, want %q", rcpts[0], notifyTestAddress)
	}

	// The DATA payload must carry the fixed question subject from notify.Prose.
	// Reading the subject from Prose rather than hardcoding it is the point:
	// it proves the route composed the message through the real prose source.
	subject, _ := notify.Prose{}.Prose(notify.KindQuestion)
	data := listener.payload()
	if !strings.Contains(data, "Subject: "+subject) {
		t.Errorf("DATA payload does not carry the question subject %q:\n%s", subject, data)
	}
}
