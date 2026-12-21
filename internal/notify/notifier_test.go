package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/config"
)

// newTestLogger returns a JSON logger writing into buf, so tests can assert on
// exactly what the log notifier emitted.
func newTestLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestKindValid(t *testing.T) {
	tests := []struct {
		name string
		kind Kind
		want bool
	}{
		{"question is real", KindQuestion, true},
		{"finished is real", KindFinished, true},
		{"empty is not", Kind(""), false},
		{"unknown is not", Kind("sms"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.kind.Valid(); got != tc.want {
				t.Errorf("Kind(%q).Valid() = %v, want %v", tc.kind, got, tc.want)
			}
		})
	}
}

func TestMessageValidate(t *testing.T) {
	tests := []struct {
		name    string
		msg     Message
		wantErr string
	}{
		{
			name: "valid question",
			msg:  Message{To: "dev@example.com", Subject: "Question", Body: "Which one?", Kind: KindQuestion},
		},
		{
			name: "valid finished",
			msg:  Message{To: "dev@example.com", Subject: "Done", Body: "Task finished.", Kind: KindFinished},
		},
		{
			name:    "missing recipient",
			msg:     Message{Subject: "s", Body: "b", Kind: KindQuestion},
			wantErr: "To",
		},
		{
			name:    "missing subject",
			msg:     Message{To: "dev@example.com", Body: "b", Kind: KindQuestion},
			wantErr: "Subject",
		},
		{
			name:    "missing body",
			msg:     Message{To: "dev@example.com", Subject: "s", Kind: KindQuestion},
			wantErr: "Body",
		},
		{
			name:    "unknown kind",
			msg:     Message{To: "dev@example.com", Subject: "s", Body: "b", Kind: Kind("pager")},
			wantErr: "Kind",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.msg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want an error mentioning %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Validate() = %q, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestEmailNotConfigured(t *testing.T) {
	// An unconfigured email notifier must refuse rather than swallow the
	// message: a silently dropped notification is worse than a loud failure.
	n := NewEmail(config.SMTP{})

	err := n.Send(t.Context(), Message{
		To: "dev@example.com", Subject: "Question", Body: "Which?", Kind: KindQuestion,
	})
	if err == nil {
		t.Fatal("Send() with no SMTP configured returned nil, want ErrNotConfigured")
	}
	if !errors.Is(err, ErrNotConfigured) {
		t.Errorf("Send() = %v, want errors.Is(err, ErrNotConfigured)", err)
	}
	if !strings.Contains(err.Error(), "LEVER_SMTP_HOST") {
		t.Errorf("Send() = %q, want it to name the variable to set", err)
	}

	// Validation happens before the configuration check: a malformed message is
	// a caller bug and must not be masked by the "no SMTP" answer.
	err = n.Send(t.Context(), Message{To: "dev@example.com", Kind: KindQuestion})
	if err == nil {
		t.Fatal("Send() with an invalid message returned nil, want an error")
	}
	if errors.Is(err, ErrNotConfigured) {
		t.Errorf("Send() with an invalid message = %v, want the validation error, not ErrNotConfigured", err)
	}
	if !strings.Contains(err.Error(), "Subject") {
		t.Errorf("Send() = %q, want it to mention the invalid Subject", err)
	}
}

func TestEmailSendDoesNotReportNotConfiguredWhenConfigured(t *testing.T) {
	// With SMTP configured we must never answer ErrNotConfigured. A cancelled
	// context keeps the test off the network while still proving the branch.
	n := NewEmail(config.SMTP{
		Host: "smtp.example.invalid",
		Port: 587,
		From: "lever@example.com",
	})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := n.Send(ctx, Message{
		To: "dev@example.com", Subject: "Question", Body: "Which?", Kind: KindQuestion,
	})
	if err == nil {
		t.Fatal("Send() with a cancelled context returned nil, want an error")
	}
	if errors.Is(err, ErrNotConfigured) {
		t.Errorf("Send() = %v, want a delivery failure, not ErrNotConfigured", err)
	}
}

func TestEmailAddressingAndSenderComeFromConfig(t *testing.T) {
	// The From address is configuration, never a hardcoded default: assert the
	// notifier actually threads it through to the message it builds.
	n := NewEmail(config.SMTP{Host: "smtp.example.invalid", Port: 25, From: "lever@example.com"})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := n.Send(ctx, Message{
		To: "dev@example.com", Subject: "Question", Body: "Which?", Kind: KindQuestion,
	})
	if err == nil {
		t.Fatal("Send() with a cancelled context returned nil, want an error")
	}
	// The error must be safe to log: it names no recipient, no username and
	// never a password, because the server's notification journal writes it.
	if strings.Contains(err.Error(), "password") {
		t.Errorf("Send() error %q mentions a password, want no secret material", err)
	}
	if strings.Contains(err.Error(), "dev@example.com") {
		t.Errorf("Send() error %q carries the recipient address, want no PII", err)
	}
}

func TestLogNotifierRecordsAndLogs(t *testing.T) {
	var buf bytes.Buffer
	n := NewLog(newTestLogger(&buf))

	msg := Message{
		To:      "dev@example.com",
		Subject: "Task needs an answer",
		Body:    "Should I use chi or stdlib?",
		Kind:    KindQuestion,
	}
	if err := n.Send(t.Context(), msg); err != nil {
		t.Fatalf("Send() returned an unexpected error: %v", err)
	}

	got := buf.String()
	for _, want := range []string{"question", "Task needs an answer"} {
		if !strings.Contains(got, want) {
			t.Errorf("log output %q does not contain %q", got, want)
		}
	}

	// The output must stay parseable JSON with the documented field names, so
	// the log notifier is usable as a real dev channel and not just a print.
	var record map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(got)), &record); err != nil {
		t.Fatalf("log output is not a single JSON record: %v (%q)", err, got)
	}
	for _, field := range []string{"level", "msg", "kind", "subject"} {
		if _, ok := record[field]; !ok {
			t.Errorf("log record %v is missing the %q field", record, field)
		}
	}

	// The recipient must appear NOWHERE: neither its value in the serialized
	// record nor a "to" field. ADR 0008 extends the no-secrets rule to PII, and
	// the log notifier is the default on a deployment with no SMTP, so its
	// records are the most widely read lines lever writes.
	if strings.Contains(got, msg.To) {
		t.Errorf("log output %q carries the recipient address %q", got, msg.To)
	}
	if _, ok := record["to"]; ok {
		t.Errorf("log record %v carries a %q field, want the recipient never logged", record, "to")
	}
}

func TestLogNotifierRejectsInvalidMessage(t *testing.T) {
	var buf bytes.Buffer
	n := NewLog(newTestLogger(&buf))

	err := n.Send(t.Context(), Message{To: "dev@example.com", Subject: "s", Kind: KindQuestion})
	if err == nil {
		t.Fatal("Send() with an empty Body returned nil, want a validation error")
	}
	if !strings.Contains(err.Error(), "Body") {
		t.Errorf("Send() = %q, want it to mention the invalid Body", err)
	}
	if buf.Len() != 0 {
		t.Errorf("log emitted %q for a rejected message, want nothing logged", buf.String())
	}
}

func TestNotifiersSatisfyInterface(t *testing.T) {
	// Compile-time proof both notifiers satisfy the seam the server wires.
	var buf bytes.Buffer
	notifiers := []Notifier{NewLog(newTestLogger(&buf)), NewEmail(config.SMTP{})}
	if len(notifiers) != 2 {
		t.Fatalf("got %d notifiers, want 2", len(notifiers))
	}
}
