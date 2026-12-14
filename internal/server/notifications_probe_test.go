// The pins on the OPERATOR PROBE, POST /v1/notifications/test — the one route in the
// tree whose request may name a recipient.
//
// WHY IT IS A FILE OF ITS OWN. The probe is not a second spelling of the real route,
// it is the other half of Decision 8: the real route resolves its recipient from the
// authenticating device's owner and refuses a `to` as an unknown key, and the probe
// takes the address from the body because an operator checking SMTP settings is
// entitled to name one without a `users` row existing. Every assertion here is about
// THAT asymmetry — the address the body names is the address the notifier is handed,
// the lookup is never consulted, and the body taxonomy is the real route's except
// that `to` is REQUIRED rather than refused — so a reader holding this file sees the
// probe's contract in one pass rather than interleaved with the real route's.
//
// The doubles these pins assert through (fakeNotifier, fakeAddressLookup,
// notifyHarness and the two path constants) live in notifications_fake_test.go, and
// the bound's reasoning is handlers_notifications_test.go's
// TestNotificationOverTheBoundIs413WithABody, which this file's 413 pin mirrors
// rather than re-argues.
package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
)

// TestNotificationProbeSendsToTheAddressInTheBody is the operator probe, and the
// reason its body differs from the real route's is the whole of Decision 8: someone
// checking SMTP settings is entitled to name an address, and the alternative would
// make the probe untestable without a users row.
//
// The probe does NOT consult the lookup — there is no owner to consult it about,
// the credential belongs to a device and the address belongs to whoever is
// holding a terminal — so its 502 arm is the same and its 403 arm is the same, and
// the ONE difference in the two handlers is the recipient.
func TestNotificationProbeSendsToTheAddressInTheBody(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{})

	body := `{"kind":"question","to":"operator@example.com"}`
	rec := h.postProbe(t, body)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST %s = %d, want 204 (body %q)", notifyProbePath, rec.Code, rec.Body.String())
	}
	if len(h.notifier.sent) != 1 {
		t.Fatalf("the notifier was called %d time(s), want 1", len(h.notifier.sent))
	}
	got := h.notifier.sent[0]
	if got.To != "operator@example.com" {
		t.Errorf("Message.To = %q, want the address the probe's body named", got.To)
	}
	wantSubject, wantBody := notify.Prose{}.Prose(notify.KindQuestion)
	if got.Subject != wantSubject || got.Body != wantBody {
		t.Errorf("the probe composed %q / %q, want lever's fixed pair", got.Subject, got.Body)
	}
	if len(h.addresses.lookups) != 0 {
		t.Error("the probe consulted the address lookup: it has no owner to resolve, and a " +
			"lookup miss here would make the probe untestable without a users row")
	}
}

// TestNotificationProbeBodyErrorsAreTheSameTaxonomy pins that the probe refuses
// exactly what the real route refuses — an absent body, a missing kind, an invalid
// kind, trailing data and an unknown key — with the same ONE message.
//
// `to` is the one key it accepts and it is REQUIRED here, which is the single
// asymmetry between the two handlers' bodies: on the probe an empty `to` would
// submit an empty To and earn a 500, so its absence is a 400 and not a miss.
func TestNotificationProbeBodyErrorsAreTheSameTaxonomy(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"an absent body", ""},
		{"no to", `{"kind":"question"}`},
		{"an empty to", `{"kind":"question","to":""}`},
		{"no kind", `{"kind":"","to":"operator@example.com"}`},
		{"an invalid kind", `{"kind":"explode","to":"operator@example.com"}`},
		{"trailing data", `{"kind":"question","to":"a@example.com"}{"kind":"finished"}`},
		{"an unknown key", `{"kind":"question","to":"a@example.com","subject":"x"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newNotifyHarness(t, notifyOverrides{})

			rec := h.postProbe(t, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("POST %s with %s = %d, want 400 (body %q)", notifyProbePath, tc.body,
					rec.Code, rec.Body.String())
			}
			if got := errorText(t, rec); got != notifyMalformedMessage {
				t.Errorf("the 400 message is %q, want %q", got, notifyMalformedMessage)
			}
			if len(h.notifier.sent) != 0 {
				t.Error("the probe submitted a message for a malformed body")
			}
		})
	}
}

// TestNotificationProbeOverTheBoundIs413 pins that the probe shares the bound and
// the nil-w precedent, on the same reasoning as its sibling on the real route.
func TestNotificationProbeOverTheBoundIs413(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{})

	body := `{"kind":"question","to":"` + strings.Repeat("o", maxNotificationBodyBytes*10) + `"}`
	rec := h.postProbe(t, body)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST %s with a %d-byte body = %d, want 413 (body %q)", notifyProbePath,
			len(body), rec.Code, rec.Body.String())
	}
	if rec.Body.Len() == 0 {
		t.Fatal("the probe's 413 carried no body")
	}
	if got := errorText(t, rec); got != notifyTooLargeMessage {
		t.Errorf("the 413 message is %q, want %q", got, notifyTooLargeMessage)
	}
}
