package server

import (
	"net/http"
	"strings"
	"testing"
)

// TestControlRecentCommandsReturnsMetadataAndOnlyTheCallersOwn is the audit read's
// two claims: metadata only, and owner-scoped.
func TestControlRecentCommandsReturnsMetadataAndOnlyTheCallersOwn(t *testing.T) {
	h := newControlHarness(t)

	if rec := h.postCommand(t, commandBody("cmd-audit", controlDeviceB, "status")); rec.Code != http.StatusAccepted {
		t.Fatalf("the dispatch = %d, want 202 (body %q)", rec.Code, rec.Body.String())
	}

	rec := h.getRecent(t, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/control/commands/recent = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	// METADATA ONLY, asserted as an absence: the response may name the ids and the
	// verb, and it must carry no payload field. `prompt` as a VERB is legal; a
	// `prompt` VALUE is what the never-store rule forbids, and the body shape has no
	// field for one.
	for _, forbidden := range []string{"payload", "args", "text", "body", "output"} {
		if strings.Contains(body, `"`+forbidden+`"`) {
			t.Errorf("the audit response carries a %q field: the ledger holds metadata "+
				"only, never a prompt or an argument", forbidden)
		}
	}
	if !strings.Contains(body, `"verb":"status"`) {
		t.Errorf("the audit response does not carry the recorded verb: %s", body)
	}
	if !strings.Contains(body, `"command_id":"cmd-audit"`) {
		t.Errorf("the audit response does not carry the key: %s", body)
	}
	// Owner-scoped: the rows this returns are controlUserA's because the handler
	// passed the CONTEXT's owner, and the fake filters on it.
	if strings.Contains(body, controlUserB) {
		t.Errorf("the audit response names another user's id: %s", body)
	}
}
