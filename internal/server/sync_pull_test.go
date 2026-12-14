// The PULL route's parameter contract: the two clamps, the 400 that is not a
// clamp, and the byte bound's cursor.
//
// WHY THIS IS A FILE OF ITS OWN, and the split is handlers_sync_test.go's
// subject seam rather than a taste call. That file owns the record routes' status
// taxonomy and wire contract — the degrade order, the tenant boundary, the push
// bounds — and it crossed AGENTS.md's 600-line tripwire the moment the pull's
// cursor gained a floor of its own. The rule is that a file crossed past it is
// split in the commit that grows it, and the seam is a real one: every other
// assertion in this route family is about a STATUS, and these are about what
// VALUE reaches the store, which is a different question with a different failure
// mode — a wrong status is loud, a wrong cursor loses a record silently.
//
// THE CLAMPS THEMSELVES ARE sync_pull_clamps.go, and this file is where their
// two floors are proved apart: TestPullCursorFloorIsNotTheLimitBytesFloor exists
// because one helper used to clamp both parameters to [1, maxSyncPullBytes], and
// that is how the record at version 1 became unreachable.
//
// ITS TWINS ARE sync_manifest_test.go (the manifest's capped read) and
// handlers_sync_vault_test.go (the vault route). The fixtures, the double and the
// harness are in sync_service_fake_store_test.go, as they are for all of them.
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestPullClampsAnOverLargeLimitBytes pins the clamp: a limit_bytes over
// maxSyncPullBytes is CLAMPED, NOT REFUSED, and the clamped value is what
// reaches the store. A negative limit_bytes clamps to 1 the same way — the
// server protecting the caller from its own arithmetic.
func TestPullClampsAnOverLargeLimitBytes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
		want  int64
	}{
		{
			name:  "over the ceiling clamps to the ceiling",
			query: "?limit_bytes=99999999",
			want:  maxSyncPullBytes,
		},
		{
			name:  "negative clamps to one",
			query: "?limit_bytes=-5",
			want:  1,
		},
		{
			name:  "in range passes through untouched",
			query: "?limit_bytes=4096",
			want:  4096,
		},
		{
			name:  "absent means the default",
			query: "",
			want:  defaultSyncPullBytes,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &syncFakeStore{}
			d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

			rec := d.get(t, syncPullPath, syncTestTokenA, tc.query)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s%s = %d, want 200 (body %q)",
					syncPullPath, tc.query, rec.Code, rec.Body.String())
			}
			if len(fake.pulls) != 1 {
				t.Fatalf("Pull was called %d times, want 1", len(fake.pulls))
			}
			if fake.pulls[0].maxBytes != tc.want {
				t.Errorf("limit_bytes=%s reached the store as %d, want %d: an out-of-range "+
					"value must be clamped, not refused and not passed through",
					tc.query, fake.pulls[0].maxBytes, tc.want)
			}
			if fake.pulls[0].userID != syncTestUserA {
				t.Errorf("the pull reached the store as owner %q, want %q",
					fake.pulls[0].userID, syncTestUserA)
			}
		})
	}
}

// TestPullClampsAnOverLargeCursor pins the cursor's clamp, and
// TestPullRefusesANonIntegerCursor the other half of the parameter rule: an
// out-of-range INTEGER is clamped, but a value that is not an integer at all is a
// 400 — the server cannot clamp a typo.
//
// THE FLOOR IS 0 AND NOT 1, which is the correction this test carries. The earlier
// expectation — cursor=-7 reaches the store as 1 — came from one helper clamping
// both pull parameters to [1, maxSyncPullBytes], and it is wrong on the cursor
// side: 0 is "from the beginning", it is what an ABSENT cursor means, and the
// store's predicate is `version > $cursor`. Flooring at 1 makes the record at
// VERSION 1 unreachable by any client that never sent a cursor, and it does so
// silently — the pull answers truncated false and looks caught up. A first push
// DOES allocate version 1 (store_sync.go's allocation creates the sequence row at
// the record count), so the record at risk is a real one.
func TestPullClampsAnOverLargeCursor(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
		want  int64
	}{
		{
			// A NEGATIVE CURSOR IS STILL CLAMPED RATHER THAN REFUSED — the
			// reasoning the shared clamp exists for (the server protecting the
			// caller from its own arithmetic) survives the floor's change; only
			// the floor moved.
			name:  "negative clamps to zero, not to one",
			query: "?cursor=-7",
			want:  0,
		},
		{
			name:  "absent means the beginning, which is zero",
			query: "",
			want:  0,
		},
		{
			name:  "an explicit zero is the beginning too",
			query: "?cursor=0",
			want:  0,
		},
		{
			name:  "an in-range cursor passes through untouched",
			query: "?cursor=42",
			want:  42,
		},
		{
			name:  "over the ceiling clamps to the ceiling",
			query: "?cursor=99999999",
			want:  maxSyncPullBytes,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &syncFakeStore{}
			d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

			rec := d.get(t, syncPullPath, syncTestTokenA, tc.query)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s%s = %d, want 200 (body %q)",
					syncPullPath, tc.query, rec.Code, rec.Body.String())
			}
			if len(fake.pulls) != 1 {
				t.Fatalf("Pull was called %d times, want 1", len(fake.pulls))
			}
			if fake.pulls[0].afterVersion != tc.want {
				t.Errorf("cursor%s reached the store as %d, want %d", tc.query,
					fake.pulls[0].afterVersion, tc.want)
			}
		})
	}
}

// TestPullCursorFloorIsNotTheLimitBytesFloor is the pin that keeps the two floors
// from being merged back into one helper, which is how the bug arrived.
//
// THE TWO FLOORS DIFFER ON PURPOSE and each is right for its own parameter: a
// cursor of 0 means "from the beginning" and the record at version 1 is reachable
// only from there, while a limit_bytes of 0 would return an empty page with
// truncated true forever and stall the client's loop. A single shared clamp cannot
// express both, so this asserts the two parameters SEPARATELY through the handler
// — the only place the difference is observable — rather than asserting either
// helper's internals.
func TestPullCursorFloorIsNotTheLimitBytesFloor(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	// Both parameters at their floor in ONE request: the cursor must arrive as 0
	// and the bound as 1, in the same call.
	rec := d.get(t, syncPullPath, syncTestTokenA, "?cursor=0&limit_bytes=0")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET with both parameters at zero = %d, want 200 (body %q)",
			rec.Code, rec.Body.String())
	}
	if len(fake.pulls) != 1 {
		t.Fatalf("Pull was called %d times, want 1", len(fake.pulls))
	}
	if fake.pulls[0].afterVersion != 0 {
		t.Errorf("cursor=0 reached the store as %d, want 0: version 1 is reachable only "+
			"from a cursor of 0", fake.pulls[0].afterVersion)
	}
	if fake.pulls[0].maxBytes != 1 {
		t.Errorf("limit_bytes=0 reached the store as %d, want 1: a zero-byte page would "+
			"stall a client's loop", fake.pulls[0].maxBytes)
	}
	if fake.pulls[0].afterVersion == fake.pulls[0].maxBytes {
		t.Error("the cursor and the byte bound reached the store as the same value: the " +
			"two floors have collapsed into one clamp, which is the bug this pins")
	}
}

// TestPushWithMoreRecordsThanTheBoundIs400 pins the record-count bound: a push
// inside maxSyncPushBytes that carries more than maxSyncRecordsPerPush records is
// a 400 with its own message, and the collaborator is never reached.
//
// WHY THE BOUND EXISTS WHEN THE BYTE BOUND DOES NOT COVER IT: one record is one
// QueryRow inside one transaction holding the user's counter lock for all of
// them, so a body inside the byte bound can still be tens of thousands of
// statements — 4 MiB of ~100-byte records is ~40,000 — and every other device of
// that user blocks behind the lock. The test builds the body at the SMALLEST
// possible record size so it is unambiguously inside the byte bound and over the
// count bound, which is the shape only the count bound can see.
func TestPushWithMoreRecordsThanTheBoundIs400(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	// The bound plus one records, each an empty payload: two characters of
	// record_id and two of base64 payload apiece, so the body is a few tens of
	// kilobytes — far inside 4 MiB — and over the count bound.
	var body strings.Builder
	body.WriteByte('[')
	for i := range maxSyncRecordsPerPush + 1 {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `{"record_id":"r%d","payload":""}`, i)
	}
	body.WriteByte(']')
	if int64(body.Len()) >= maxSyncPushBytes {
		t.Fatalf("the fixture body is %d bytes, which is over maxSyncPushBytes: the case "+
			"would prove the byte bound fired rather than the count bound", body.Len())
	}

	rec := d.push(t, syncTestTokenA, body.String())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a push of %d records = %d, want 400 (body %q)",
			maxSyncRecordsPerPush+1, rec.Code, rec.Body.String())
	}
	var errBody errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if errBody.Error != syncTooManyRecordsMessage {
		t.Errorf("error = %q, want the count bound's own message %q: a client that has to "+
			"split its push needs to be told the COUNT was wrong, not that its JSON was",
			errBody.Error, syncTooManyRecordsMessage)
	}
	if len(fake.pushes) != 0 {
		t.Error("the push seam was reached for an over-long push: the count bound must " +
			"refuse before the transaction is opened")
	}

	// AND THE BOUND ITSELF IS ACCEPTED, so the assertion above is about the
	// bound and not about a body that was never going to work.
	fake2 := &syncFakeStore{}
	d2 := &syncServer{srv: mustSyncRouter(t, fake2), store: fake2}
	var atBound strings.Builder
	atBound.WriteByte('[')
	for i := range maxSyncRecordsPerPush {
		if i > 0 {
			atBound.WriteByte(',')
		}
		fmt.Fprintf(&atBound, `{"record_id":"r%d","payload":""}`, i)
	}
	atBound.WriteByte(']')
	rec2 := d2.push(t, syncTestTokenA, atBound.String())
	if rec2.Code != http.StatusOK {
		t.Errorf("a push of exactly %d records = %d, want 200: the bound is inclusive of "+
			"itself (body %q)", maxSyncRecordsPerPush, rec2.Code, rec2.Body.String())
	}
}
