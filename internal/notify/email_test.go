package notify

import (
	"net/mail"
	"regexp"
	"strings"
	"testing"
)

// messageIDPattern is the shape a Message-ID must have: an angle-bracketed id
// whose local part is 16 bytes of hex (newMessageID's 128 bits of crypto/rand)
// published under the envelope sender's domain. It is unanchored so it can also
// be used to REPLACE an id — see normaliseMessageID in email_smtp_e2e_test.go —
// while the anchored form is what TestWireMessage matches a whole header value
// against.
var messageIDPattern = regexp.MustCompile(`<([0-9a-f]{32})@([a-zA-Z0-9.-]+)>`)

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
	// are part of what makes this a valid RFC 822 message. The two headers whose
	// value is not fixed — Date and Message-ID — are named by a placeholder in
	// wantHead rather than dropped from the assertion, so the block is still
	// compared byte for byte in name, order and terminator, and the two volatile
	// values are then asserted against their real shapes below.
	wantHead := "From: lever@example.com\r\n" +
		"To: dev@example.com\r\n" +
		"Subject: Session needs an answer\r\n" +
		"Date: RFC1123Z\r\n" +
		"Message-ID: IDATDOMAIN\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n" +
		"X-Lever-Kind: question"

	head, body, found := strings.Cut(got, "\r\n\r\n")
	if !found {
		t.Fatalf("wire message has no header/body separator:\n%s", got)
	}
	if !headerBlockMatches(head, wantHead) {
		t.Errorf("wire message header =\n%q\nwant\n%q", head, wantHead)
	}
	if strings.Contains(head, "chi") {
		t.Error("body content leaked into the header section")
	}
	if !strings.Contains(body, "chi") {
		t.Errorf("body %q does not contain the message text", body)
	}

	// Date is an RFC 5322 §3.6 MUST, so it is checked as a real timestamp and
	// not merely as a line that exists: a malformed Date is as useless as a
	// missing one to anything strict.
	dateValue := extractHeader(t, head, "Date")
	if _, err := mail.ParseDate(dateValue); err != nil {
		t.Errorf("Date header %q is not an RFC 5322 date: %v", dateValue, err)
	}

	// Message-ID is the correlation key a future bounce path keys delivery
	// events on, so its shape is asserted rather than waved through.
	idHeader := extractHeader(t, head, "Message-ID")
	if !messageIDPattern.MatchString(idHeader) || !strings.HasPrefix(idHeader, "<") || !strings.HasSuffix(idHeader, ">") {
		t.Errorf("Message-ID %q is not <32 hex characters @ domain>", idHeader)
	}
}

// headerBlockMatches reports whether an actual header block equals the expected
// one, where an expected LINE of the form "Name: TOKEN" — TOKEN made only of
// letters and digits — wildcards that header's VALUE and nothing else. The
// header name, the ": ", the line order, every CRLF and every other header's
// value are compared literally, which is the whole point of the assertion: the
// only two values in the block that vary between runs are the ones named here,
// and their exact shape is asserted separately below.
func headerBlockMatches(head, want string) bool {
	wantLines := strings.Split(want, "\r\n")
	gotLines := strings.Split(head, "\r\n")
	if len(wantLines) != len(gotLines) {
		return false
	}
	for i := range wantLines {
		wantName, wantValue, isWildcard := strings.Cut(wantLines[i], ": ")
		if isWildcard && isPlaceholder(wantValue) {
			gotName, gotValue, ok := strings.Cut(gotLines[i], ": ")
			if !ok || gotName != wantName || gotValue == "" {
				return false
			}
			continue
		}
		if gotLines[i] != wantLines[i] {
			return false
		}
	}
	return true
}

// isPlaceholder reports whether a header VALUE is a bare placeholder token —
// letters and digits only. A value containing a space, a colon or punctuation is
// an exact expectation, never a wildcard, so a typo in wantHead cannot quietly
// turn the assertion into a no-op.
func isPlaceholder(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlnum {
			return false
		}
	}
	return true
}

// extractHeader returns the value of name in a header block, failing the test
// when the header is absent: a missing Date must be a failure, not an empty
// string that a later assertion waves through.
func extractHeader(t *testing.T, head, name string) string {
	t.Helper()
	for line := range strings.SplitSeq(head, "\r\n") {
		if value, ok := strings.CutPrefix(line, name+": "); ok {
			return value
		}
	}
	t.Fatalf("header block has no %s header:\n%s", name, head)
	return ""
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
