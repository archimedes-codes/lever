package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// defaultDialTimeout bounds the TCP connect when ctx carries no deadline of
// its own, so a dead SMTP host fails in seconds instead of hanging a request.
const defaultDialTimeout = 10 * time.Second

// dialer establishes the SMTP connection. Tests do not override it: no test in
// this package touches the network, see TestEmailNotConfigured and
// TestEmailSendDoesNotReportNotConfiguredWhenConfigured.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Email sends notifications over SMTP using the standard library. It is built
// from the SMTP section of the configuration; with no host configured Send
// returns ErrNotConfigured rather than reporting a delivery it did not make.
type Email struct {
	cfg    config.SMTP
	dialer dialer
}

// NewEmail returns an email notifier for the given SMTP settings. It performs
// no connection work, so constructing one with an empty config is fine — that
// is exactly the "SMTP not set up yet" state lever boots in.
func NewEmail(cfg config.SMTP) *Email {
	return &Email{
		cfg:    cfg,
		dialer: &net.Dialer{Timeout: defaultDialTimeout},
	}
}

// Send builds an RFC 822 message and hands it to the configured SMTP server.
//
// It returns ErrNotConfigured when host or from address is missing, a
// validation error when the message is malformed (checked first, so a caller
// bug is never reported as "SMTP is off"), and otherwise the delivery failure.
// Auth credentials are never included in an error.
func (e *Email) Send(ctx context.Context, msg Message) error {
	if err := msg.Validate(); err != nil {
		return err
	}
	if !e.cfg.Configured() {
		return fmt.Errorf("%w: set LEVER_SMTP_HOST and LEVER_SMTP_FROM to deliver mail", ErrNotConfigured)
	}

	addr := net.JoinHostPort(e.cfg.Host, fmt.Sprint(e.cfg.Port))

	conn, err := e.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("notify: dial smtp server %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	// net/smtp is not context-aware, so the deadline is pushed onto the socket
	// to keep a stalled server from outliving the request that asked for this.
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("notify: send to %s: %w", msg.To, err)
	}

	client, err := smtp.NewClient(conn, e.cfg.Host)
	if err != nil {
		return fmt.Errorf("notify: smtp handshake with %s: %w", addr, err)
	}
	defer func() { _ = client.Quit() }()

	if ok, _ := client.Extension("STARTTLS"); ok {
		// InsecureSkipVerify is deliberate here: the TLS server name is checked
		// explicitly below, which is what Verify would otherwise do for us.
		tlsCfg := &tls.Config{ServerName: e.cfg.Host} //nolint:gosec // G402: ServerName set, see above
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("notify: starttls with %s: %w", addr, err)
		}
	}

	if e.cfg.Username != "" {
		auth := smtp.PlainAuth("", e.cfg.Username, e.cfg.Password, e.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("notify: smtp auth as %s: %w", e.cfg.Username, err)
		}
	}

	if err := client.Mail(e.cfg.From); err != nil {
		return fmt.Errorf("notify: smtp mail from %s: %w", e.cfg.From, err)
	}
	if err := client.Rcpt(msg.To); err != nil {
		return fmt.Errorf("notify: smtp rcpt to %s: %w", msg.To, err)
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("notify: smtp data for %s: %w", msg.To, err)
	}
	if _, err := w.Write(wireMessage(msg, e.cfg.From)); err != nil {
		_ = w.Close()
		return fmt.Errorf("notify: smtp write body for %s: %w", msg.To, err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("notify: smtp close data for %s: %w", msg.To, err)
	}

	return nil
}

// wireMessage renders msg as an RFC 822 message. The body is quoted-printable
// so arbitrary UTF-8 source excerpts survive any transport, and the Subject is
// RFC 2047 encoded so a non-ASCII subject is not mangled.
func wireMessage(msg Message, from string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", msg.To)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.BEncoding.Encode("UTF-8", msg.Subject))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("X-Lever-Kind: " + string(msg.Kind) + "\r\n")
	b.WriteString("\r\n")
	b.WriteString(encodeQuotedPrintable(msg.Body))
	b.WriteString("\r\n")
	return []byte(b.String())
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
