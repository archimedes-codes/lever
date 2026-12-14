// The MANIFEST route's capped-read contract: the metadata projection and the
// truncation flag that says the store held more than this response carried.
//
// WHY THIS IS A FILE OF ITS OWN, and the split is handlers_sync_test.go's
// subject seam rather than a taste call. That file owns the RECORD routes' status
// taxonomy and wire contract — the degrade order, the tenant boundary, the push
// bounds and the pull's clamps — and it crossed AGENTS.md's 600-line tripwire the
// moment the manifest gained a truncation flag and the push a record-count bound.
// The rule is that a file crossed past it is split in the commit that grows it,
// and the seam here is a real one: the manifest is the one route whose bound is a
// ROW COUNT and whose failure mode is a SILENTLY WRONG total rather than a
// refused request, so its two assertions live together.
//
// ITS TWIN IS handlers_sync_vault_test.go, split the same way its production files
// were. The fixtures, the double and the harness are in
// sync_service_fake_store_test.go, as they are for all three.
//
// TestManifestNeverCarriesThePayload — the no-payload discipline, asserted on the
// raw JSON's KEY SET — stays in handlers_sync_test.go, because the assertion is
// about the record routes' response shapes and a second hand-maintained
// enumeration of them is the thing that file's header exists to prevent.
//
// WHAT THIS FILE DOES NOT PROVE, stated rather than left to be discovered: the
// flag is asserted from the HANDLER side, where the double stands in for the
// collaborator, so it pins "a truncated manifest is reported" and not "the
// collaborator computes it correctly". SyncService.Manifest's pass-through of the
// store's flag needs a *store.PG to drive and a poolless one only answers
// ErrDisabled, so that link is covered by store_sync_manifest_test.go's
// TestSyncManifestIsBoundedAtTheDocumentedCap (the over-read that makes the flag a
// fact) and by the integration file's real-server read — not by a unit test here.
package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestManifestReportsTruncation pins the manifest's cap on the RESPONSE side: a
// manifest whose store held more than the cap answers truncated true, and one
// that did not answers false.
//
// THE FLAG IS THE STORE'S AND NOT A LENGTH COMPARISON, which is why the double
// sets it independently of how many rows it returns: the store over-reads one row
// past its cap, so "there is more" is answered by the query and a client that
// reads total_size as the size of the whole corpus is wrong exactly when this is
// true.
func TestManifestReportsTruncation(t *testing.T) {
	for _, tc := range []struct {
		name          string
		truncated     bool
		wantTruncated bool
	}{
		{name: "a capped manifest says so", truncated: true, wantTruncated: true},
		{name: "a complete manifest does not", truncated: false, wantTruncated: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &syncFakeStore{}
			fake.manifestTruncated = tc.truncated
			fake.manifest = func(string) ([]store.SyncManifestRow, bool, error) {
				return []store.SyncManifestRow{
					{RecordID: "r1", Version: 1, UpdatedAt: fixedSyncTimestamp, Size: 10},
				}, tc.truncated, nil
			}
			d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

			rec := d.get(t, syncManifestPath, syncTestTokenA, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200 (body %q)", syncManifestPath, rec.Code, rec.Body.String())
			}
			var resp syncManifestResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("the 200 body is not JSON: %v", err)
			}
			if resp.Truncated != tc.wantTruncated {
				t.Errorf("truncated = %v, want %v: the manifest's cap must be reportable "+
					"rather than silent, or total_size reads as the whole corpus when it "+
					"is not", resp.Truncated, tc.wantTruncated)
			}
			// The key is PRESENT in both directions rather than omitted when
			// false: a client that cannot see the key cannot tell "not truncated"
			// from "this version of the API does not have the field".
			if !strings.Contains(rec.Body.String(), `"truncated"`) {
				t.Errorf("the body has no truncated key: %s", rec.Body.String())
			}
		})
	}
}
