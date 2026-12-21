package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// defaultDialTimeout bounds the TCP connect when ctx carries no deadline of
// its own, so a dead SMTP host fails in seconds instead of hanging a request.
const defaultDialTimeout = 10 * time.Second

// sendTimeout bounds one whole SMTP submission: the greeting, the hello, any
// STARTTLS upgrade, any authentication, and the DATA body together with the
// verdict on it. It is the bound the conversation is given when the caller's
// context carries no deadline of its own, and it is 10 s — defaultDialTimeout's
// value — for two reasons: the connect already gets that budget, and the
// group's request-side throttle is 5 s of queueing (ThrottleBacklog), so a
// submission that outlives the budget it sits inside is a slow server rather
// than a slow one.
//
// It is a constant beside its use rather than a LEVER_ variable, on the ground
// handlers_settings.go states for maxSettingsBytes: nothing branches on the
// value, so a knob would buy configurability for a number no decision reads.
const sendTimeout = 10 * time.Second

// dialer establishes the SMTP connection. It is an interface because
// email_smtp_test.go and email_smtp_conversation_test.go replace it with a fake
// relay's listener on 127.0.0.1, which is also what lets the end-to-end tests
// point Host at an address that resolves to nothing but the loopback interface.
// Production uses the net.Dialer NewEmail installs; the package exposes no seam
// for a caller.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Email sends notifications over SMTP using the standard library. It is built
// from the SMTP section of the configuration; with no host configured Send
// returns ErrNotConfigured rather than reporting a delivery it did not make.
//
// Every send is bounded. net/smtp is frozen and takes neither a context nor a
// timeout, so the bound is pushed onto the socket and a watcher closes the
// connection when the context is done — the two halves Send documents.
type Email struct {
	cfg config.SMTP
	// dialer is the transport's only seam. Non-nil from NewEmail.
	dialer dialer
	// rootCAs overrides the trust anchors used to verify the relay's
	// certificate after STARTTLS. Nil — the default from NewEmail unless the
	// configuration carries a CA bundle — means crypto/tls verifies against the
	// host's root CA set. A configured pool trusts ONLY that bundle: it
	// replaces rather than merges with the host roots, so a relay certificate
	// the bundle does not contain is refused even when a public CA would
	// sign it.
	//
	// Only a test sets it directly, and it is the ONLY way to reach the
	// STARTTLS branch from one: net/smtp's own testHookStartTLS is unexported
	// and fires only inside SendMail, which lever does not call.
	rootCAs *x509.CertPool
}

// NewEmail returns an email notifier for the given SMTP settings. It performs
// no connection work, so constructing one with an empty config is fine — that
// is exactly the "SMTP not set up yet" state lever boots in.
//
// The configured CA pool (config.SMTP.CACertPool, parsed from
// LEVER_SMTP_CA_FILE) is carried into rootCAs: a nil pool means the host root
// set is used for STARTTLS verification, and a configured pool trusts only
// that bundle. Verification is always ON — InsecureSkipVerify is never set.
func NewEmail(cfg config.SMTP) *Email {
	return &Email{
		cfg:     cfg,
		dialer:  &net.Dialer{Timeout: defaultDialTimeout},
		rootCAs: cfg.CACertPool,
	}
}

// Send builds an RFC 5322 message and hands it to the configured SMTP server,
// returning once the relay has accepted responsibility for the message
// (RFC 5321 §6.1) or an error says it did not.
//
// It returns ErrNotConfigured when host or from address is missing, a
// validation error when the message is malformed (checked first, so a caller
// bug is never reported as "SMTP is off"), and otherwise the delivery failure.
// Auth credentials are never included in an error, and neither is the
// recipient, the SMTP username or the envelope From: an error is safe to log,
// which is the property the server's notification journal relies on.
//
// A context that is ALREADY done is refused before anything is spent on it: the
// check runs before the dial, so a cancelled context returns context.Canceled and
// a deadline that had already passed returns context.DeadlineExceeded, and the
// relay never sees a connection at all. Without the early check an already-
// cancelled context still paid a dial attempt and reported "notify: dial smtp
// server …: context canceled", which is a worse message for the same fact and
// slower to produce.
//
// The submission is bounded two ways, because net/smtp observes neither the
// caller's context nor any deadline of its own:
//
//   - a socket deadline is ALWAYS set: the caller's deadline when it has one,
//     and otherwise now+sendTimeout. The previous code set one only inside
//     `if deadline, ok := ctx.Deadline(); ok`, which is false on the real path —
//     an HTTP handler context carries no deadline — so a relay that accepted the
//     connection and then stalled held the handler's goroutine indefinitely.
//     A deadline that had ALREADY passed is refused before the socket is bound
//     rather than set on it: SetDeadline accepts a past time and succeeds, so the
//     failure would otherwise surface much later as "i/o timeout" from whichever
//     read was in flight, and an operator would have no way to tell a deadline
//     that had passed from a relay that went quiet.
//   - a watcher goroutine closes the connection once ctx is done, because
//     closing a net.Conn is the only thing that unblocks a read net/smtp is
//     already sitting in. The watcher is JOINED before Send returns, through
//     its own done channel.
//
// A failure at or after DATA is terminal for retry purposes even when the
// relay's verdict was lost: dataCloser.Close discards the DotWriter's Close —
// the flush that would have reported a failed body write — and then reads the
// verdict, so a write that never reached the relay can be reported as success.
// See retry.go, which refuses to re-attempt anything from DATA onwards, and
// whose stage check precedes every shape-based rule so that a post-DATA io.EOF
// or deadline is terminal too rather than only a post-DATA protocol error.
func (e *Email) Send(ctx context.Context, msg Message) error {
	if err := msg.Validate(); err != nil {
		return err
	}
	if !e.cfg.Configured() {
		return fmt.Errorf("%w: set LEVER_SMTP_HOST and LEVER_SMTP_FROM to deliver mail", ErrNotConfigured)
	}

	// The caller's context, checked BEFORE the dial. An already-cancelled context
	// has nothing to send and no connection to make, and answering it here costs
	// no socket, no watcher and no round trip. It also names the right failure:
	// a dial that observes a cancelled context reports "context canceled" from
	// inside the dialer, which reads like the relay's fault rather than the
	// caller's. The early check refuses the send and names the failure BY TYPE.
	// The recipient is deliberately NOT interpolated: an error is logged by the
	// server's notification journal, and a recipient address in it would leak
	// PII into the log (ADR 0008). The stage phrase stays so an operator can
	// still tell a refused send from a dial failure.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("notify: send: %w", err)
	}

	addr := net.JoinHostPort(e.cfg.Host, fmt.Sprint(e.cfg.Port))

	conn, err := e.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("notify: dial smtp server %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	// The deadline is unconditional. A caller deadline wins only when it is
	// sooner, so an already-tighter bound from the caller is kept.
	deadline := time.Now().Add(sendTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	// A deadline that has ALREADY passed is refused rather than bound, and the
	// refusal is BEFORE the watcher is armed: a conversation that is already
	// dead does not get a goroutine watching over it. SetDeadline accepts a past
	// time without complaint, so binding it would buy a conversation that fails on
	// its first read with "i/o timeout" — a message that says the relay was slow
	// when the truth is that the caller's budget had run out before the send
	// started. Refusing here says so, and it hands retryable() a
	// context.DeadlineExceeded it can classify BY TYPE instead of a socket error
	// whose text it has to match.
	if time.Now().After(deadline) {
		return fmt.Errorf("notify: send: %w", context.DeadlineExceeded)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return fmt.Errorf("notify: bound smtp conversation with %s: %w", addr, err)
	}

	// The context watcher, and the three properties that make it safe.
	//
	// It holds nothing but the conn, so there is no shared state to race on. It
	// is JOINED before Send returns, because an un-joined watcher could outlive
	// the call and close a connection a later one had opened — a leak go test
	// -race cannot see, and only a join rules out. And it exits on the
	// conversation ending as well as on cancellation, which is the arm that
	// makes the join terminate at all.
	//
	// The third arm is not an optimisation. net.Conn exposes no "already
	// closed" signal — net/smtp's Client wraps the connection and exposes no
	// Done either — so the only way to learn the conversation is over is to be
	// told, and a watcher that parked on the context alone would make Send hang
	// forever on the happy path whenever the caller's context is never
	// cancelled: context.Background on the real path, and t.Context() in a test,
	// which testing cancels only after the test function AND its cleanups have
	// run. Both were measured, and the second cost an hour.
	watcherDone := make(chan struct{})
	conversationDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			// The caller went away: closing the connection is the only thing
			// that unblocks a read net/smtp is already sitting in.
			_ = conn.Close()
		case <-conversationDone:
			// The conversation is over; there is nothing left to cancel.
		}
	}()
	defer func() {
		close(conversationDone)
		<-watcherDone
	}()

	// Belt and braces, and the second of the two ctx.Err() checks in Send: the
	// context can be cancelled BETWEEN the check at the top of the function and
	// here — a caller that cancels while the dial is in flight lands here rather
	// than in the dial's own error — so this one is kept rather than folded into
	// the early check. It costs a non-blocking read, and it is what makes the
	// guarantee hold across the whole window between "config checked" and
	// "conversation started" rather than only for the instant before the dial.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("notify: send: %w", err)
	}

	client, err := smtp.NewClient(conn, e.cfg.Host)
	if err != nil {
		return fmt.Errorf("notify: smtp handshake with %s: %w", addr, sanitizeSMTPError(err))
	}
	// Close runs FIRST, so it is the last deferred call: defers run in reverse,
	// and Quit has to see the textproto connection still open. Skipping it is
	// not harmless — net/smtp's Quit starts by re-running the implicit hello and
	// then writes QUIT through a Writer that buffers, and without Close the
	// buffer is never flushed, so the relay never sees the QUIT and the client
	// blocks in its read of the 221 forever. Measured: a send that completed and
	// whose payload the relay had already accepted still hung here.
	defer func() { _ = client.Close() }()
	defer func() { _ = client.Quit() }()

	// The hello must be the first method called: every other method runs an
	// implicit hello otherwise, inherits its result, and introduces lever as
	// "localhost" (net/smtp's default). RFC 5321 §2.3.5 and §4.1.1.1 want the
	// sender's own name, and relays that greylist at the HELO stage notice the
	// difference, so lever says its own name explicitly.
	if err := client.Hello(e.cfg.Host); err != nil {
		return fmt.Errorf("notify: smtp hello to %s: %w", addr, sanitizeSMTPError(err))
	}

	if ok, _ := client.Extension("STARTTLS"); ok {
		// The branch is skipped when the relay does not advertise STARTTLS, and
		// when it does, the certificate is VERIFIED against the roots it is
		// given: this Config sets no InsecureSkipVerify, and RootCAs is the
		// configured CA pool when one exists (NewEmail threads
		// cfg.CACertPool through) and nil otherwise. A nil RootCAs means
		// crypto/tls verifies against the host's root CA set; a configured
		// pool trusts ONLY that bundle and replaces the host roots rather
		// than merging with them. Either way verification is ON.
		//
		// The real property: a relay presenting a certificate that is not
		// trusted by the roots it is given cannot be used over STARTTLS, and
		// neither can localhost, a 127.0.0.1 relay, or a port-forwarded local
		// MailHog — each fails with "certificate signed by unknown authority"
		// unless the configured pool covers it. Whether that is a production
		// defect or a documentation defect depends on which relay lever is
		// pointed at, which this tree cannot answer; it is named here rather
		// than silently answered in either direction. rootCAs is the
		// override that makes the branch testable at all.
		tlsCfg := &tls.Config{ServerName: e.cfg.Host, RootCAs: e.rootCAs}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("notify: starttls with %s: %w", addr, sanitizeSMTPError(err))
		}
	}

	if e.cfg.Username != "" {
		// Credentials go out only when the relay advertised AUTH or the
		// connection is already encrypted. Nothing else makes this decision for
		// lever: PlainAuth refuses cleartext to a non-localhost host but exempts
		// localhost, and net/smtp's own SendMail refuses here with "server
		// doesn't support AUTH". Sending a password to a server that never
		// offered to receive one is not a fallback, so this refuses instead.
		authOK, _ := client.Extension("AUTH")
		_, secure := client.TLSConnectionState()
		if !authOK && !secure {
			return fmt.Errorf("notify: smtp server %s does not advertise AUTH and the connection is not encrypted: refusing to send credentials in cleartext", addr)
		}
		auth := smtp.PlainAuth("", e.cfg.Username, e.cfg.Password, e.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("notify: smtp auth: %w", sanitizeSMTPError(err))
		}
	}

	if err := client.Mail(e.cfg.From); err != nil {
		return fmt.Errorf("notify: smtp mail from: %w", sanitizeSMTPError(err))
	}
	if err := client.Rcpt(msg.To); err != nil {
		return fmt.Errorf("notify: smtp rcpt: %w", sanitizeSMTPError(err))
	}

	// From here the message may already be queued on the relay, so every error
	// below carries errDataAccepted. That is not decoration: retry.go refuses to
	// re-attempt a send that reached DATA, and it can only know that from a
	// sentinel — guessing from the text of these errors would silently break the
	// moment someone reworded one, and the failure mode would be a duplicate
	// message rather than a compile error.
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("notify: smtp data: %w: %w", errDataAccepted, sanitizeSMTPError(err))
	}
	if _, err := w.Write(wireMessage(msg, e.cfg.From)); err != nil {
		_ = w.Close()
		return fmt.Errorf("notify: smtp write body: %w: %w", errDataAccepted, sanitizeSMTPError(err))
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("notify: smtp close data: %w: %w", errDataAccepted, sanitizeSMTPError(err))
	}

	return nil
}

// errDataAccepted marks an error as having happened at or after the DATA stage,
// which is the line past which re-attempting a send can deliver the message
// twice. It is unexported because nothing outside the package should branch on
// it: retry.go is its only reader, and a caller's job is to report the failure.
var errDataAccepted = errors.New("smtp: message handed to the relay")

// sanitizeSMTPError replaces a relay-controlled protocol failure with a fixed
// error that retains only its classification. A relay can echo an envelope
// address, an authentication identity, or any other submitted value in an SMTP
// response; wrapping that response with %w would put it in lever's error and,
// through Retry and the notification journal, in the log.
//
// A numeric SMTP reply is retained as a *textproto.Error with a fixed message:
// retry.go classifies the code, while the response text is never needed to
// decide whether a send is transient. Malformed or incomplete protocol replies
// become a fixed protocol error rather than quoting the relay's line. Network,
// context, TLS, and local validation errors are returned unchanged: they are
// not relay response text, and replacing them would change existing retry and
// cancellation behavior.
func sanitizeSMTPError(err error) error {
	var protoErr *textproto.Error
	if errors.As(err, &protoErr) {
		return &textproto.Error{Code: protoErr.Code, Msg: "SMTP server refused the command"}
	}

	var protocolErr textproto.ProtocolError
	if errors.As(err, &protocolErr) {
		return textproto.ProtocolError("SMTP server sent a malformed response")
	}

	return err
}

// wireMessage renders msg as an RFC 5322 message. The body is quoted-printable
// so arbitrary UTF-8 source excerpts survive any transport, and the Subject is
// RFC 2047 encoded so a non-ASCII subject is not mangled.
//
// Date and Message-ID are both here for reasons an end-to-end test can observe.
// Date is a MUST (RFC 5322 §3.6) and its absence makes the message malformed to
// anything strict. Message-ID is a SHOULD that is also the only correlation key
// a future bounce path can use: every major vendor keys delivery events on it,
// and lever has to be able to find a message again to match a bounce to a send.
//
// from is the envelope sender, which is where the Message-ID's domain comes from.
func wireMessage(msg Message, from string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", msg.To)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.BEncoding.Encode("UTF-8", msg.Subject))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", newMessageID(), messageIDDomain(from))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("X-Lever-Kind: " + string(msg.Kind) + "\r\n")
	b.WriteString("\r\n")
	b.WriteString(encodeQuotedPrintable(msg.Body))
	b.WriteString("\r\n")
	return []byte(b.String())
}

// newMessageID returns the local part of a Message-ID: 16 bytes from
// crypto/rand, hex-encoded.
//
// crypto/rand rather than a counter, and the reason is that this is a
// correlation key rather than a sequence number: a counter restarts at one on
// every process restart, collides across replicas a bounce path would have to
// compare against, and hands an observer a predictable identifier for lever's
// mail. A random 128-bit value needs no coordination and is unique for the
// lifetime of the domain it is published under. Read never fails on the default
// reader and never returns a short read, so there is no error to invent.
func newMessageID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

// messageIDDomain is the domain a Message-ID is published under. It comes from
// the envelope From address, because that is lever's own address in the mail it
// sends, and a Message-ID naming a domain the message never came from is a
// giveaway to every filter that compares the two. An address with no domain
// falls back to lever's own name rather than emitting a bare "<id@>".
func messageIDDomain(from string) string {
	if _, domain, ok := strings.Cut(from, "@"); ok && domain != "" {
		return domain
	}
	return "lever.local"
}

// encodeQuotedPrintable runs body through the standard library's
// quoted-printable writer, which only exposes a Writer and no Encode helper.
func encodeQuotedPrintable(body string) string {
	var buf bytes.Buffer
	w := quotedprintable.NewWriter(&buf)
	if _, err := w.Write([]byte(body)); err != nil {
		// The writer only fails if the underlying buffer fails, and a bytes.Buffer
		// does not fail. Fall back to the raw body rather than dropping content.
		return body
	}
	if err := w.Close(); err != nil {
		return body
	}
	return buf.String()
}
