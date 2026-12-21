package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/config"
)

// This file is the fake relay's CONVERSATION half: the SMTP dialogue one
// connection runs, from the 220 greeting through EHLO, STARTTLS, AUTH, MAIL,
// RCPT, DATA and QUIT, and the responses it writes on the way.
//
// The fake's other halves live beside the subjects they own, and the split is the
// one this package already uses rather than a new one:
//
//   - email_smtp_test.go holds the fake's LIFECYCLE — the listener, the accept
//     loop, the per-connection bookkeeping, the knobs a test turns (failWith,
//     hangAfter, advertise, useTLS) and the assertions a test reads back
//     (transcript, payload, didUpgrade, connCount, isClosed).
//   - email_smtp_fake_test.go holds the FIXTURES the conversation is driven from:
//     the notifier builders that point a notifier at the fake through the
//     in-package dialer seam, the dialer doubles, and the self-signed certificate
//     that makes the STARTTLS branch reachable from a test at all.
//   - this file holds the dialogue itself.
//
// It was split out of email_smtp_test.go in the commit that grew that file past
// AGENTS.md's ~600-line tripwire, which the hang path's done channel had just
// crossed. The seam is the one the file already had — server against fixtures —
// with the conversation named for itself rather than added to the pile.
//
// The transcript this fake speaks, cleartext and unauthenticated:
//
//	S: 220 fake ESMTP ready
//	C: EHLO <lever's host>          ← or HELO, if Hello() falls back
//	S: 250 fake
//	C: MAIL FROM:<lever@example.com>
//	S: 250 OK
//	C: RCPT TO:<dev@example.com>
//	S: 250 OK
//	C: DATA
//	S: 354 Go ahead
//	C: <wireMessage bytes, dot-stuffed, terminated \r\n.\r\n>
//	S: 250 OK                       ← dataCloser.Close() waits for this
//	C: QUIT
//	S: 221 Bye
//
// Every field it reads or writes belongs to fakeSMTP, whose declaration and lock
// discipline are in email_smtp_test.go.

// serve runs one connection's conversation. It is per-connection so the fake
// needs no locking beyond the bookkeeping it appends to.
func (f *fakeSMTP) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	w := bufio.NewWriter(conn)
	r := bufio.NewReader(conn)

	if _, err := fmt.Fprintf(w, "220 fake ESMTP ready\r\n"); err != nil {
		return
	}
	if err := w.Flush(); err != nil {
		return
	}

	helloCount := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			f.markClosed()
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		f.record(cmd)
		upper := strings.ToUpper(cmd)

		if f.hangAt != "" && strings.HasPrefix(upper, f.hangAt) {
			// Hold the connection open without replying. The client's only way
			// out is its socket deadline or a closed connection — which is
			// exactly the situation the deadline and the context watcher exist
			// for. The socket is left open on purpose: closing it would end the
			// conversation with an EOF and prove the wrong thing.
			//
			// The park is on this connection's OWN done channel rather than on a
			// bare select {}, and a bare select {} is what this used to be: it
			// only unwound when the test's cleanup closed the socket, ran none of
			// the bookkeeping after it, and leaked a serve goroutine past the end
			// of the test. The channel comes from stalled(), which arms it under
			// the same lock the cleanup's releaseStalls takes, so the hang
			// unwinds deterministically and this goroutine leaves the way every
			// other exit does — through markClosed, which is what makes the fake's
			// closed bookkeeping something a stalled path honours too.
			//
			// The enclosing condition and stalled()'s own check of hangAt are the
			// same predicate asked twice, and that is deliberate rather than a
			// redundancy to tidy away: the park has to run on the connection's own
			// goroutine under the same lock the release takes, and re-deriving the
			// predicate there is what keeps the two from disagreeing.
			if _, done := f.stalled(cmd); done != nil {
				<-done
				f.markClosed()
				return
			}
		}
		f.mu.Lock()
		refuse := f.failAt != "" && strings.HasPrefix(upper, f.failAt) && f.failTimes > 0
		if refuse {
			f.failTimes--
		}
		refuseCode := f.failCode
		f.mu.Unlock()
		if refuse {
			if _, err := fmt.Fprintf(w, "%d the fake refuses %s\r\n", refuseCode, f.failAt); err != nil {
				return
			}
			if err := w.Flush(); err != nil {
				return
			}
			continue
		}

		switch {
		case strings.HasPrefix(upper, "EHLO"):
			helloCount++
			// The advertisement is sent on the FIRST hello only, which is what
			// a real relay does and what net/smtp expects: StartTLS re-sends
			// EHLO after the upgrade, and a fake that advertised STARTTLS
			// twice would make the client try to upgrade a second time on a
			// connection that is already encrypted.
			if !f.writeEHLO(w, helloCount) {
				return
			}
		case strings.HasPrefix(upper, "HELO"):
			if !f.writeSimple(w, "250 fake") {
				return
			}
		case strings.HasPrefix(upper, "STARTTLS"):
			if f.tlsCert.Leaf == nil {
				if !f.writeSimple(w, "454 TLS not available") {
					return
				}
				continue
			}
			if _, err := fmt.Fprintf(w, "220 Ready to start TLS\r\n"); err != nil {
				return
			}
			if err := w.Flush(); err != nil {
				return
			}
			secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{f.tlsCert}})
			if err := secure.Handshake(); err != nil {
				f.markClosed()
				return
			}
			f.markUpgraded()
			// From here the conversation continues on the TLS connection, and
			// net/smtp sends EHLO again. Everything below is the same loop over
			// the upgraded connection.
			if !f.serveTLS(secure) {
				return
			}
			return
		case strings.HasPrefix(upper, "AUTH"):
			// net/smtp's Auth sends "AUTH PLAIN <b64>" in one command and then
			// expects 235 — or a 334 challenge it would answer with "*". The
			// fake accepts the single-command form, which is what PlainAuth's
			// first step is, and records that it happened.
			if !f.writeSimple(w, "235 2.7.0 Accepted") {
				return
			}
		case strings.HasPrefix(upper, "MAIL"), strings.HasPrefix(upper, "RCPT"):
			if !f.writeSimple(w, "250 OK") {
				return
			}
		case strings.HasPrefix(upper, "DATA"):
			if !f.serveDATA(r, w) {
				return
			}
		case strings.HasPrefix(upper, "QUIT"):
			if _, err := fmt.Fprintf(w, "221 Bye\r\n"); err != nil {
				return
			}
			if err := w.Flush(); err != nil {
				return
			}
			f.markClosed()
			return
		default:
			if !f.writeSimple(w, "250 OK") {
				return
			}
		}
	}
}

// serveTLS is the post-upgrade half of the conversation, over the TLS
// connection. It is a separate loop rather than a re-entry of serve because the
// underlying conn has changed and the bufio readers must be rebuilt on top of
// it.
func (f *fakeSMTP) serveTLS(secure net.Conn) bool {
	defer func() { _ = secure.Close() }()

	w := bufio.NewWriter(secure)
	r := bufio.NewReader(secure)

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			f.markClosed()
			return false
		}
		cmd := strings.TrimRight(line, "\r\n")
		f.record(cmd)
		upper := strings.ToUpper(cmd)

		switch {
		case strings.HasPrefix(upper, "EHLO"):
			// The second EHLO, after the upgrade. Answering it with the SAME
			// extension set as the first would make the client try to upgrade
			// again, which is how a hand-rolled fake breaks; the post-TLS
			// advertisement carries no STARTTLS.
			if !f.writeEHLO(w, 2) {
				return false
			}
		case strings.HasPrefix(upper, "AUTH"):
			if !f.writeSimple(w, "235 2.7.0 Accepted") {
				return false
			}
		case strings.HasPrefix(upper, "MAIL"), strings.HasPrefix(upper, "RCPT"):
			if !f.writeSimple(w, "250 OK") {
				return false
			}
		case strings.HasPrefix(upper, "DATA"):
			if !f.serveDATA(r, w) {
				return false
			}
		case strings.HasPrefix(upper, "QUIT"):
			if _, err := fmt.Fprintf(w, "221 Bye\r\n"); err != nil {
				return false
			}
			if err := w.Flush(); err != nil {
				return false
			}
			f.markClosed()
			return true
		default:
			if !f.writeSimple(w, "250 OK") {
				return false
			}
		}
	}
}

// serveDATA reads a dot-stuffed body and answers the verdict on it.
func (f *fakeSMTP) serveDATA(r *bufio.Reader, w *bufio.Writer) bool {
	if _, err := fmt.Fprintf(w, "354 Go ahead\r\n"); err != nil {
		return false
	}
	if err := w.Flush(); err != nil {
		return false
	}

	var body strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			f.markClosed()
			return false
		}
		if line == ".\r\n" {
			break
		}
		// Undo dot-stuffing. net/smtp's DotWriter escapes a leading dot by
		// doubling it, so ".from a file" arrives as "..from a file"; observing
		// the escape here rather than implementing it is the point — the fake
		// proves the client did its job instead of doing it twice.
		body.WriteString(strings.TrimPrefix(line, "."))
	}
	f.recordData(body.String())

	if _, err := fmt.Fprintf(w, "250 OK: queued as fake\r\n"); err != nil {
		return false
	}
	return w.Flush() == nil
}

// writeEHLO answers an EHLO, in the RFC 5321 §4.1.1.1 multi-line form.
//
// The form is not a stylistic choice, and getting it wrong is silent: Go 1.27's
// textproto.ReadResponse joins the lines of a multi-line reply with "\n", while
// net/smtp's ehlo() splits the message it is handed on "\r\n". A SINGLE-LINE
// reply therefore lands as one element and the split yields nothing at all, so
// the client's extension map is EMPTY — measured, on this toolchain: a reply of
// "250 STARTTLS AUTH PLAIN\r\n" gave Extension("STARTTLS")=false and
// Extension("AUTH")=false, and lever's STARTTLS branch was skipped without an
// error. The hyphen-terminated form is what works, and it is what a real relay
// sends.
//
// The second EHLO — the one net/smtp re-sends after STARTTLS — is answered
// without STARTTLS, because re-advertising it would make the client try to
// upgrade a connection that is already encrypted.
func (f *fakeSMTP) writeEHLO(w *bufio.Writer, count int) bool {
	f.mu.Lock()
	exts := f.extensions
	advertised := f.advertised
	f.mu.Unlock()

	if count > 1 || !advertised || len(exts) == 0 {
		// A minimal relay: one line, no capabilities. This is the shape that
		// makes lever's STARTTLS and AUTH branches skip cleanly.
		return f.writeSimple(w, "250 fake")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "250-fake\r\n")
	for _, ext := range exts {
		fmt.Fprintf(&b, "250-%s\r\n", ext)
	}
	fmt.Fprintf(&b, "250 END\r\n")

	if _, err := fmt.Fprint(w, b.String()); err != nil {
		return false
	}
	return w.Flush() == nil
}

// writeSimple writes one single-line response and flushes it. A single-line
// "250 fake" is a valid EHLO response and yields an empty extension map, which
// is what makes the STARTTLS and AUTH branches skip without an error.
func (f *fakeSMTP) writeSimple(w *bufio.Writer, line string) bool {
	if _, err := fmt.Fprintf(w, "%s\r\n", line); err != nil {
		return false
	}
	return w.Flush() == nil
}

// record appends a command line to the transcript.
func (f *fakeSMTP) record(cmd string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, cmd)
}

// recordData stores the DATA payload.
func (f *fakeSMTP) recordData(data string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data = data
}

// markUpgraded records a completed STARTTLS handshake.
func (f *fakeSMTP) markUpgraded() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upgraded = true
}

// markClosed records that the connection ended.
func (f *fakeSMTP) markClosed() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

// transcript returns the command lines the fake received, in order.
func (f *fakeSMTP) transcript() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

// payload returns the DATA payload the fake received.
func (f *fakeSMTP) payload() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.data
}

// didUpgrade reports whether a STARTTLS handshake completed.
func (f *fakeSMTP) didUpgrade() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.upgraded
}

// failWith makes the fake refuse the FIRST command matching the given prefix
// with the given SMTP code, and behave normally afterwards — a relay that blinks
// rather than one that is down, which is the shape a retry has to survive.
func (f *fakeSMTP) failWith(prefix string, code int) {
	f.failTimesFor(prefix, code, 1)
}

// failTimesFor is failWith with the number of refusals spelled out.
func (f *fakeSMTP) failTimesFor(prefix string, code, times int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAt = strings.ToUpper(prefix)
	f.failCode = code
	f.failTimes = times
}

// hangAfter makes the fake stop replying once it sees the given prefix, which
// is a relay that accepted the connection and then stalled.
func (f *fakeSMTP) hangAfter(prefix string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hangAt = strings.ToUpper(prefix)
}

// connCount returns how many connections the fake has served. It is the assertion
// for the two cases where the whole point is that lever never reached the relay:
// a cancelled context has to fail before the dial, and a deadline that had
// already passed has to fail before the conversation starts.
//
// It is a count of connections rather than of transcript lines because a dial that
// is refused, or a context cancelled before the dial, leaves no transcript at all
// — and "the transcript is empty" cannot tell "never dialed" from "dialed and the
// conversation died before the first command".
func (f *fakeSMTP) connCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.served)
}

// isClosed reports whether the fake has recorded a connection ending.
//
// It is what lets a test assert the hang path's bookkeeping rather than only its
// unwinding: the stall now parks on a done channel the cleanup closes, so the
// serve goroutine runs the markClosed it used to skip.
func (f *fakeSMTP) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

// scriptedSMTP is a test-only SMTP peer over net.Pipe. It answers each command
// with a fixed response, with optional adversarial AUTH/MAIL/RCPT/DATA refusals
// and a final DATA verdict. It lets the real net/smtp client parse responses
// that echo values submitted by the client.
type scriptedSMTP struct {
	auth        bool
	failCommand string
	failCode    int
	dataCode    int
	response    string
	conns       []net.Conn
}

func newScriptedEmail(t *testing.T, username, password, from, failCommand string, failCode, dataCode int, response string) *Email {
	t.Helper()
	d := &scriptedSMTP{
		auth: username != "", failCommand: failCommand, failCode: failCode,
		dataCode: dataCode, response: response,
	}
	t.Cleanup(func() {
		for _, conn := range d.conns {
			_ = conn.Close()
		}
	})
	n := NewEmail(config.SMTP{Host: fakeHost, From: from, Username: username, Password: password})
	n.dialer = d
	return n
}

func (d *scriptedSMTP) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	client, peer := net.Pipe()
	d.conns = append(d.conns, client, peer)
	go d.serve(peer)
	return client, nil
}

func (d *scriptedSMTP) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	reply := func(response string) bool {
		if _, err := fmt.Fprint(writer, response); err != nil {
			return false
		}
		return writer.Flush() == nil
	}
	if !reply("220 scripted ESMTP ready\r\n") {
		return
	}

	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		if inData {
			if line != ".\r\n" {
				continue
			}
			inData = false
			if d.dataCode != 0 {
				_ = reply(fmt.Sprintf("%d %s\r\n", d.dataCode, d.response))
				return
			}
			if !reply("250 queued\r\n") {
				return
			}
			continue
		}

		command := strings.ToUpper(strings.TrimRight(line, "\r\n"))
		fields := strings.Fields(command)
		if len(fields) == 0 {
			continue
		}
		verb := fields[0]
		refused := d.failCommand == verb && d.failCode != 0
		switch {
		case verb == "EHLO":
			if d.auth {
				if !reply("250-scripted\r\n250-AUTH PLAIN LOGIN\r\n250 END\r\n") {
					return
				}
			} else if !reply("250 scripted\r\n") {
				return
			}
		case verb == "HELO":
			if !reply("250 scripted\r\n") {
				return
			}
		case verb == "AUTH":
			if refused {
				_ = reply(fmt.Sprintf("%d %s\r\n", d.failCode, d.response))
				return
			}
			if !reply("235 accepted\r\n") {
				return
			}
		case verb == "MAIL" || verb == "RCPT":
			if refused {
				_ = reply(fmt.Sprintf("%d %s\r\n", d.failCode, d.response))
				return
			}
			if !reply("250 accepted\r\n") {
				return
			}
		case command == "DATA":
			if refused {
				_ = reply(fmt.Sprintf("%d %s\r\n", d.failCode, d.response))
				return
			}
			if !reply("354 go ahead\r\n") {
				return
			}
			inData = true
		case command == "QUIT":
			_ = reply("221 bye\r\n")
			return
		default:
			if !reply("250 accepted\r\n") {
				return
			}
		}
	}
}
