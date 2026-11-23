package notify

import (
	"strings"
	"testing"
)

// wireMessage is the only part of the email path that can be tested without a
// network: the RFC 822 rendering. Getting it wrong means silently malformed
// mail, so it is covered directly.
func TestWireMessage(t *testing.T) {
	msg := Message{
		To:      "dev@example.com",
		Subject: "Session needs an answer",
		Body:    "Should I use chi or stdlib?",
		Kind:    KindQuestion,
	}

	got := string(wireMessage(msg, "lever@example.com"))

	// The header block is asserted exactly: header order and CRLF terminators
	// are part of what makes this a valid RFC 822 message.
	wantHead := "From: lever@example.com\r\n" +
		"To: dev@example.com\r\n" +
		"Subject: Session needs an answer\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n" +
		"X-Lever-Kind: question"
	head, body, found := strings.Cut(got, "\r\n\r\n")
	if !found {
		t.Fatalf("wire message has no header/body separator:\n%s", got)
	}
	if head != wantHead {
		t.Errorf("wire message header =\n%q\nwant\n%q", head, wantHead)
	}
	if strings.Contains(head, "chi") {
		t.Error("body content leaked into the header section")
	}
	if !strings.Contains(body, "chi") {
		t.Errorf("body %q does not contain the message text", body)
	}
}

func TestWireMessageEncodesNonASCII(t *testing.T) {
	msg := Message{
		To:      "dev@example.com",
		Subject: "Réponse requise",
		Body:    "Le serveur est en panne — café",
		Kind:    KindFinished,
	}

	got := string(wireMessage(msg, "lever@example.com"))

	// A raw non-ASCII subject is not RFC 2047 compliant and gets mangled by
	// some relays, so it must be encoded rather than passed through.
	if strings.Contains(got, "Subject: Réponse") {
		t.Errorf("subject was not RFC 2047 encoded:\n%s", got)
	}
	if !strings.Contains(got, "Subject: =?UTF-8?") {
		t.Errorf("subject is missing an encoded-word form:\n%s", got)
	}
	if !strings.Contains(got, "X-Lever-Kind: finished") {
		t.Errorf("message is missing the kind header:\n%s", got)
	}
}

func TestEncodeQuotedPrintable(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"ascii passes through", "hello world", "hello world"},
		{"equals is escaped", "a=b", "a=3Db"},
		{"non ascii is escaped", "café", "caf=C3=A9"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := encodeQuotedPrintable(tc.in); got != tc.want {
				t.Errorf("encodeQuotedPrintable(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
