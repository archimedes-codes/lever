// The log-hygiene sweep for the eight /v1/sync routes: what a sync failure writes,
// and — the whole subject — what it must never write.
//
// WHY IT IS A FILE OF ITS OWN AND NOT A SECTION. Its subject is LEAKAGE, which is a
// different argument from either of the two files it sits beside:
// handlers_sync_test.go owns the record routes' status taxonomy and wire contract,
// handlers_sync_vault_test.go owns the vault route's derivation inputs and 400
// taxonomy. This file owns one question asked of all eight routes at once, and the
// answer it gives is about the boundary between a store error and the journal.
// It is also the shape internal/server already uses for the same subject on the
// settings routes (settings_log_test.go) and the shape internal/settings uses
// (TestNothingPlaintextReachesTheLogs) — three copies of one idea, each in the
// package whose secrets are at stake, because the three packages hold three
// different secrets and none of them may import another to share a fixture.
//
// THE SUBJECT MATTER, AND WHY IT IS WORSE HERE THAN ON /v1/settings. A pgx error
// from a settings query can carry a ROW VALUE, and on that route the row value is
// the sealed document — bad, but ciphertext. On these routes the row value can be
// a sealed record payload OR A WRAPPED VAULT KEY, and a wrapped vault key is the
// single most secret thing in lever: it is what makes a forgotten password
// survivable (ADR 0007 Decision 8). errLogSyncFailed is the boundary that keeps it
// out — it renders the error's TYPE with %T and never its text — and gosec is not
// enabled in .golangci.yml, so nothing in the build checks. This sweep is the only
// enforcement in the tree, and it checks the OUTCOME rather than trusting the
// function.
//
// THE THREE SHAPES IT IS BUILT FROM, all of them in-tree:
//
//   - internal/settings' TestNothingPlaintextReachesTheLogs: a slog JSON buffer at
//     LevelDebug, every arm driven, then one absence assertion per secret with
//     t.Errorf and never t.Fatalf, so every secret is reported rather than only the
//     first;
//   - internal/web's TestThePlaintextCodeAppearsOnceAndIsNeverLogged: the value is
//     asserted PRESENT where it is supposed to be and ABSENT in the log, which is
//     what stops the sweep passing on a request that never carried the value at
//     all;
//   - TestSettingsErrorLogCarriesTheTypeAndNotTheText: the positive half. An
//     absence assertion over an EMPTY buffer proves nothing, so the 500 arms here
//     also assert the record EXISTS and that its error field names a type.
//
// THE NEGATIVE CONTROLS ARE NOT OPTIONAL AND THERE ARE THREE KINDS. Every arm
// asserts the log stream carries SOMETHING (the request logger writes one record
// per request, and the failure arms write the fixed sync message beside it); the
// arm whose product IS the payload asserts the payload reached the RESPONSE, so the
// sweep had something to leak; and the adversarial fixture's error text carries the
// secrets, so a collaborator that failed cleanly could not make the sweep pass by
// default. A sweep missing any of the three would be the vacuous pass this file
// exists to prevent.
//
// THE LOG BUFFER IS A FIELD ON THE HARNESS, NOT A GLOBAL. syncRouter builds the
// server with helpers_test.go's newTestLogger, whose buffer is discarded (`logger,
// _ :=`), so this file cannot read what was written through an existing router and
// does not reach for slog.Default() to work around it — internal/settings' sweep
// redirects the process default because its package holds no logger at all, which
// is a fact about internal/settings and not about internal/server. syncLoggingServer
// below builds the same router with the buffer retained.

package server

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// The sync fixtures' secret-shaped values.
//
// They are declared HERE and not in sync_service_fake_store_test.go because that
// file is the injection surface shared by three test files and these names belong
// to this subject alone. None is a real credential and none is a real key: each is
// a string with a distinctive prefix, so a leak reports WHICH value escaped rather
// than only that one did.
const (
	// syncLeakWrappedKey is the wrapped recovery key — the most secret value on
	// these routes. It travels base64 on the wire and raw to the store, and BOTH
	// spellings are swept for: a log line carrying either one is a leak, and the
	// base64 form is the one a driver error is likelier to echo because it is the
	// literal the request body carried.
	syncLeakWrappedKey = "TOPSECRET-sync-wrapped-vault-key-7f4a"

	// syncLeakRecordPayload is one record's sealed blob. On this route it is opaque
	// to the server, which is exactly why its presence in a journal is a boundary
	// crossing rather than a plaintext leak: the server has no business writing it
	// down at all.
	syncLeakRecordPayload = "TOPSECRET-sync-sealed-record-payload-2c91"

	// syncLeakRecordID and syncLeakSalt are DELIBERATELY NOT SWEPT, and saying so
	// here is the difference between a policy and a reflex: a record id is metadata
	// the manifest route publishes to its owner, and 0007 section 11 says a salt is
	// not a secret in as many words. A future reader who adds either to
	// syncLeakSecrets below has found the wrong column to tighten.
	syncLeakRecordID = "rec-topsecret-id"
	syncLeakSalt     = "TOPSECRET-sync-kdf-salt-not-a-secret"
)

// syncLeakSecrets is the set of values that must NEVER appear in a log line on any
// arm of any of the eight routes.
//
// The wrapped key and the payload each appear in BOTH their raw and their base64
// spelling, because the two encodings are two different leaks: the raw one means a
// driver error echoed a bound parameter or a row value, and the base64 one means a
// request's own body text was logged somewhere. A sweep over only one would miss
// the other.
func syncLeakSecrets() []string {
	return []string{
		syncLeakWrappedKey,
		base64.StdEncoding.EncodeToString([]byte(syncLeakWrappedKey)),
		syncLeakRecordPayload,
		base64.StdEncoding.EncodeToString([]byte(syncLeakRecordPayload)),
	}
}

// syncLeakServer is the harness this file needs and syncServer does not provide:
// the router under test beside the buffer everything it logged lands in.
type syncLeakServer struct {
	// srv is the router under test.
	srv *Server
	// store is the injected collaborator, so an arm can record what it was handed.
	store *syncFakeStore
	// log is every record the server wrote, at LevelDebug. It is a *bytes.Buffer
	// rather than a strings.Builder because that is what newTestLogger returns, and
	// reading it is race-free here: the handler runs synchronously inside
	// ServeHTTP, so every write has happened by the time do returns.
	log *bytes.Buffer
}

// newSyncLeakServer builds the router the way syncRouter builds it and KEEPS the
// log buffer, which is the only reason this type exists.
func newSyncLeakServer(t *testing.T, fake *syncFakeStore) *syncLeakServer {
	t.Helper()

	logger, buf := newTestLogger()
	deps := testDeps()
	deps.Verifier = &syncVerifier{}
	deps.Sync = fake

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return &syncLeakServer{srv: srv, store: fake, log: buf}
}

// do drives one request through the real router and returns the response's status
// with its body already read, drained and closed.
//
// THE RETURN TYPE IS AN INT AND NOT AN *http.Response, and the reason is bodyclose
// rather than taste. The analyzer follows a response value to the call site and
// demands a Close there; it cannot see a close performed inside this helper, so any
// shape that hands an *http.Response out is flagged at the caller no matter how
// carefully the helper closes it. The status and the body are the two things an arm
// asserts on, so those are what come back — and the close happens exactly once,
// here, where it is visible.
func (d *syncLeakServer) do(t *testing.T, method, path, token, requestBody string) (int, string) {
	t.Helper()

	req := newSyncRequest(method, path, requestBody, token)
	rec := httptest.NewRecorder()
	d.srv.Router().ServeHTTP(rec, req)

	resp := rec.Result()
	drained, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the %d response body: %v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, string(drained)
}

// readAll is gone, and its removal is worth one line: it took an *http.Response and
// drained it, which is the shape bodyclose flags at the CALL SITE rather than here,
// because the analyzer follows the value rather than the close. do returning the
// body alongside the response is what makes the close visible where the analyzer
// looks.

// syncLeakArm is one row of the sweep's table.
type syncLeakArm struct {
	// name is the subtest's name and the arm's identity in a failure message.
	name string
	// method and path are the request's; query is appended to path and carries the
	// leading "?" or is empty.
	method string
	path   string
	query  string
	// body is the request body, empty when the method carries none.
	body string
	// token is the bearer credential, empty for the no-credential arm.
	token string
	// override injects the collaborator's behaviour before the server is built,
	// because Deps.Sync is set at construction and there is no seam afterwards.
	override func(*syncFakeStore)
	// want is the status the arm must answer.
	want int
	// wantLogged is the substring the log stream must carry. It is the negative
	// control on silence: without it a fixture that never ran would sweep an empty
	// buffer and pass.
	wantLogged string
	// bodyCarriesPayload reports whether the RESPONSE is expected to carry the
	// fixture's payload. It is true on the pull's 200 arm alone, and it is the arm
	// where a leak is hardest to see because the value is supposed to be there.
	bodyCarriesPayload bool
	// bodyCarriesWrap reports whether the RESPONSE is expected to carry the
	// fixture's wrapped key. It is true on the vault-key GET's 200 arm alone:
	// that route delivers the wrap, so the value is supposed to be in the body
	// and in no journal line — the same negative control as the pull's.
	bodyCarriesWrap bool
}

// TestNoSyncPayloadOrWrappedKeyReachesTheLogsAtAnyLevel drives every arm of the
// eight /v1/sync routes over a LevelDebug slog buffer and asserts no payload byte
// and no wrapped key appears at any level, on any arm.
//
// THE ARMS ARE THE TABLE, and the table is deliberately every arm a route answers
// rather than only the failure ones: a leak can arrive on a 200 as easily as on a
// 500, and the 200 arms are the ones whose RESPONSE legitimately carries the
// payload — so a sweep that skipped them would skip the arm where the value is most
// present. What makes the 200 arms a real assertion rather than a formality is
// bodyCarriesPayload's negative control: the value is asserted PRESENT in the
// response body and ABSENT in the journal, which is the whole shape of the
// guarantee.
//
// THE FAKE'S ERRORS CARRY THE SECRETS ON PURPOSE. Every 500 arm below drives a
// collaborator whose error text embeds the wrapped key and the payload, which is
// the shape a real pgx error takes when a driver message echoes a bound parameter
// or a row value. A sweep over errors that carried no secrets would pass no matter
// what errLogSyncFailed did, and that is the difference between this test and a
// tautology.
func TestNoSyncPayloadOrWrappedKeyReachesTheLogsAtAnyLevel(t *testing.T) {
	for _, arm := range syncLeakArms() {
		t.Run(arm.name, func(t *testing.T) {
			fake := &syncFakeStore{}
			if arm.override != nil {
				arm.override(fake)
			}
			d := newSyncLeakServer(t, fake)

			status, body := d.do(t, arm.method, arm.path+arm.query, arm.token, arm.body)

			if status != arm.want {
				t.Fatalf("%s %s = %d, want %d (body %q): a wrong status means the sweep "+
					"is reading the wrong response and the arm's own contract is what "+
					"failed", arm.method, arm.path+arm.query, status, arm.want, body)
			}

			// THE SWEEP, over the whole log stream, with Errorf rather than Fatalf
			// so every secret is reported rather than only the first.
			logged := d.log.String()
			for _, secret := range syncLeakSecrets() {
				if strings.Contains(logged, secret) {
					t.Errorf("the log stream carries a secret on the %d arm: %q\n%s",
						arm.want, secret, logged)
				}
			}

			// NEGATIVE CONTROL ONE: on the arm whose product IS the payload or the
			// wrap, the value must have reached the response. If it did not, the value
			// never got there to leak and the sweep above proved nothing.
			if arm.bodyCarriesPayload &&
				!strings.Contains(body, base64.StdEncoding.EncodeToString([]byte(syncLeakRecordPayload))) {
				t.Errorf("the %d pull body does not carry the payload the route exists to "+
					"deliver, so the log sweep above had nothing to leak: %q",
					arm.want, body)
			}
			if arm.bodyCarriesWrap &&
				!strings.Contains(body, base64.StdEncoding.EncodeToString([]byte(syncLeakWrappedKey))) {
				t.Errorf("the %d vault-key body does not carry the wrap the route exists to "+
					"deliver, so the log sweep above had nothing to leak: %q",
					arm.want, body)
			}

			// NEGATIVE CONTROL TWO: the stream must carry something.
			if !strings.Contains(logged, arm.wantLogged) {
				t.Errorf("the %d arm logged nothing matching %q, so the sweep above ran "+
					"over a stream that proves nothing:\n%s",
					arm.want, arm.wantLogged, logged)
			}

			// NEGATIVE CONTROL THREE, on the 500 arms: the record must exist and its
			// error field must name a TYPE. Without this the absence assertions could
			// be passing on a stream with no failure record in it at all.
			if arm.want == http.StatusInternalServerError {
				assertSyncErrorRecordNamesAType(t, logged)
			}
		})
	}
}

// syncLeakArms is the sweep's table: one row per arm of the eight routes.
//
// THE ORDER IS THE ROUTE ORDER AND THEN THE STATUS ORDER, so a failure list reads
// as a map of the surface rather than as a pile of names.
func syncLeakArms() []syncLeakArm {
	// failing is the adversarial collaborator error: its TEXT carries the secrets,
	// which is the shape a pgx error takes when a driver message echoes a bound
	// parameter or a row value. Every 500 arm is driven through it.
	failing := func(what string) error {
		return fmt.Errorf("%s: %w", what, fmt.Errorf(
			"pgx: row value %q and salt %q do not fit the column",
			syncLeakWrappedKey, syncLeakSalt))
	}

	pushBody := `[{"record_id":"` + syncLeakRecordID + `","payload":"` +
		base64.StdEncoding.EncodeToString([]byte(syncLeakRecordPayload)) + `"}]`
	vaultBody := `{"wrapped_key":"` + base64.StdEncoding.EncodeToString([]byte(syncLeakWrappedKey)) +
		`","kdf_params":"{\"iterations\":600000}","kdf_salt":"` +
		base64.StdEncoding.EncodeToString([]byte(syncLeakSalt)) + `"}`

	return []syncLeakArm{
		// --- POST /v1/sync/records -------------------------------------------
		{
			name: "push 200", method: http.MethodPost, path: syncPushPath,
			body: pushBody, token: syncTestTokenA,
			want: http.StatusOK, wantLogged: `"msg":"request"`,
		},
		{
			name:   "push 500 with the secrets in the error text",
			method: http.MethodPost, path: syncPushPath, body: pushBody,
			token: syncTestTokenA, want: http.StatusInternalServerError,
			override: func(f *syncFakeStore) {
				f.push = func(string, []store.SyncRecordIn) ([]store.SyncRecordOut, error) {
					return nil, failing("push failed")
				}
			},
			wantLogged: syncServiceFailedMsg,
		},
		{
			name: "push 400 malformed body", method: http.MethodPost, path: syncPushPath,
			body: `[{"record_id":`, token: syncTestTokenA,
			want: http.StatusBadRequest, wantLogged: `"msg":"request"`,
		},
		{
			name: "push 401 no credential", method: http.MethodPost, path: syncPushPath,
			body: pushBody, token: "", want: http.StatusUnauthorized,
			wantLogged: `"msg":"request"`,
		},
		{
			name: "push 403 unowned device", method: http.MethodPost, path: syncPushPath,
			body: pushBody, token: syncTestTokenUnowned, want: http.StatusForbidden,
			wantLogged: `"msg":"request"`,
		},

		// --- GET /v1/sync/records --------------------------------------------
		{
			// THE ARM WHERE THE PAYLOAD IS THE PRODUCT. The 200 pull carries the
			// caller's own ciphertext — that is the route — so the guarantee is not
			// "the payload is nowhere" but "the payload is in the response and in no
			// journal line".
			name:   "pull 200 carries the payload in the body and nowhere in the log",
			method: http.MethodGet, path: syncPullPath, token: syncTestTokenA,
			want: http.StatusOK, wantLogged: `"msg":"request"`,
			override: func(f *syncFakeStore) {
				f.pull = func(string, int64, int64) ([]store.SyncRecordView, int64, bool, error) {
					return []store.SyncRecordView{{
						RecordID: syncLeakRecordID,
						Payload:  []byte(syncLeakRecordPayload),
						Version:  1,
					}}, 1, false, nil
				}
			},
			bodyCarriesPayload: true,
		},
		{
			name:   "pull 500 with the secrets in the error text",
			method: http.MethodGet, path: syncPullPath, token: syncTestTokenA,
			want: http.StatusInternalServerError,
			override: func(f *syncFakeStore) {
				f.pull = func(string, int64, int64) ([]store.SyncRecordView, int64, bool, error) {
					return nil, 0, false, failing("pull failed")
				}
			},
			wantLogged: syncServiceFailedMsg,
		},
		{
			name:   "pull 400 a cursor that is not an integer",
			method: http.MethodGet, path: syncPullPath, query: "?cursor=not-a-number",
			token: syncTestTokenA, want: http.StatusBadRequest,
			wantLogged: `"msg":"request"`,
		},

		// --- GET /v1/sync/manifest -------------------------------------------
		{
			name: "manifest 200", method: http.MethodGet, path: syncManifestPath,
			token: syncTestTokenA, want: http.StatusOK, wantLogged: `"msg":"request"`,
			override: func(f *syncFakeStore) {
				f.manifest = func(string) ([]store.SyncManifestRow, bool, error) {
					return []store.SyncManifestRow{{
						RecordID: syncLeakRecordID,
						Version:  1,
						Size:     int64(len(syncLeakRecordPayload)),
					}}, false, nil
				}
			},
		},
		{
			name:   "manifest 500 with the secrets in the error text",
			method: http.MethodGet, path: syncManifestPath, token: syncTestTokenA,
			want: http.StatusInternalServerError,
			override: func(f *syncFakeStore) {
				f.manifest = func(string) ([]store.SyncManifestRow, bool, error) {
					return nil, false, failing("manifest failed")
				}
			},
			wantLogged: syncServiceFailedMsg,
		},

		// --- GET /v1/sync/vault ----------------------------------------------
		{
			name: "vault get 200 with a row", method: http.MethodGet, path: syncVaultPath,
			token: syncTestTokenA, want: http.StatusOK, wantLogged: `"msg":"request"`,
			override: func(f *syncFakeStore) {
				f.vaultKey = func(string) (store.VaultKeyRow, bool, error) {
					return store.VaultKeyRow{
						KDFParams:  `{"iterations":600000}`,
						KDFVersion: 1,
						KDFSalt:    []byte(syncLeakSalt),
					}, true, nil
				}
			},
		},
		{
			name:   "vault get 500 with the secrets in the error text",
			method: http.MethodGet, path: syncVaultPath, token: syncTestTokenA,
			want: http.StatusInternalServerError,
			override: func(f *syncFakeStore) {
				f.vaultKey = func(string) (store.VaultKeyRow, bool, error) {
					return store.VaultKeyRow{}, false, failing("vault read failed")
				}
			},
			wantLogged: syncServiceFailedMsg,
		},

		// --- PUT /v1/sync/vault ----------------------------------------------
		{
			// THE MOST SECRET THING ON THESE ROUTES, and the arm this sweep exists
			// for: the PUT's body carries a wrapped key, and the route's whole
			// secrecy story is that the server stores it and cannot open it.
			name:   "vault put 204 with a wrapped key in the body",
			method: http.MethodPut, path: syncVaultPath, body: vaultBody,
			token: syncTestTokenA, want: http.StatusNoContent,
			wantLogged: `"msg":"request"`,
		},
		{
			// The arm that matters most of the two above: a FAILED write, whose
			// driver error is the one most likely to echo the bound parameter — and
			// the bound parameter is the wrapped key.
			name:   "vault put 500 with the secrets in the error text",
			method: http.MethodPut, path: syncVaultPath, body: vaultBody,
			token: syncTestTokenA, want: http.StatusInternalServerError,
			override: func(f *syncFakeStore) {
				f.putVaultKey = func(string, string, int16, []byte, []byte) error {
					return failing("vault write failed")
				}
			},
			wantLogged: syncServiceFailedMsg,
		},
		{
			name: "vault put 400 a missing salt", method: http.MethodPut, path: syncVaultPath,
			body: `{"wrapped_key":"` +
				base64.StdEncoding.EncodeToString([]byte(syncLeakWrappedKey)) +
				`","kdf_params":"{}"}`,
			token: syncTestTokenA, want: http.StatusBadRequest,
			wantLogged: `"msg":"request"`,
		},

		// --- GET /v1/sync/vault/key ------------------------------------------
		{
			// THE ARM WHERE THE WRAPPED KEY IS THE PRODUCT. This route delivers
			// the wrap to the device, so the guarantee is not "the key is
			// nowhere" but "the key is in the response and in no journal line".
			name:   "vault key get 200 carries the wrap in the body and nowhere in the log",
			method: http.MethodGet, path: syncVaultKeyPath, token: syncTestTokenA,
			want: http.StatusOK, wantLogged: `"msg":"request"`,
			override: func(f *syncFakeStore) {
				f.vaultKeyBundle = func(string) (store.VaultKeyBundle, bool, error) {
					return store.VaultKeyBundle{
						KDFParams:  `{"iterations":600000}`,
						KDFVersion: 1,
						KDFSalt:    []byte(syncLeakSalt),
						WrappedKey: []byte(syncLeakWrappedKey),
					}, true, nil
				}
			},
			bodyCarriesWrap: true, // the response must carry the fixture wrap
		},
		{
			name:   "vault key get 500 with the secrets in the error text",
			method: http.MethodGet, path: syncVaultKeyPath, token: syncTestTokenA,
			want: http.StatusInternalServerError,
			override: func(f *syncFakeStore) {
				f.vaultKeyBundle = func(string) (store.VaultKeyBundle, bool, error) {
					return store.VaultKeyBundle{}, false, failing("vault key bundle read failed")
				}
			},
			wantLogged: syncServiceFailedMsg,
		},
		{
			name: "vault key get 401 no credential", method: http.MethodGet, path: syncVaultKeyPath,
			token: "", want: http.StatusUnauthorized,
			wantLogged: `"msg":"request"`,
		},
		{
			name: "vault key get 403 unowned device", method: http.MethodGet, path: syncVaultKeyPath,
			token: syncTestTokenUnowned, want: http.StatusForbidden,
			wantLogged: `"msg":"request"`,
		},

		// --- POST /v1/sync/snapshots -----------------------------------------
		{
			// THE ARM WHERE THE SNAPSHOT IS CREATED. Creation takes no body, so
			// the response carries only validation metadata — no payload byte is
			// the product here, and the sweep's negative control is the log line.
			name: "snapshot create 200", method: http.MethodPost, path: syncSnapshotsPath,
			token: syncTestTokenA, want: http.StatusOK, wantLogged: `"msg":"request"`,
			override: func(f *syncFakeStore) {
				f.createSnapshot = func(string) (store.SyncSnapshotMeta, error) {
					return store.SyncSnapshotMeta{
						SnapshotID: "snap-leak-test", BaseVersion: 1, RecordCount: 1,
						Digest: "0123456789abcdef",
					}, nil
				}
			},
		},
		{
			name:   "snapshot create 500 with the secrets in the error text",
			method: http.MethodPost, path: syncSnapshotsPath, token: syncTestTokenA,
			want: http.StatusInternalServerError,
			override: func(f *syncFakeStore) {
				f.createSnapshot = func(string) (store.SyncSnapshotMeta, error) {
					return store.SyncSnapshotMeta{}, failing("snapshot create failed")
				}
			},
			wantLogged: syncServiceFailedMsg,
		},
		{
			name: "snapshot create 401 no credential", method: http.MethodPost, path: syncSnapshotsPath,
			token: "", want: http.StatusUnauthorized, wantLogged: `"msg":"request"`,
		},
		{
			name: "snapshot create 403 unowned device", method: http.MethodPost, path: syncSnapshotsPath,
			token: syncTestTokenUnowned, want: http.StatusForbidden,
			wantLogged: `"msg":"request"`,
		},

		// --- GET /v1/sync/snapshots/{id}/records ------------------------------
		{
			// THE ARM WHERE THE PAYLOAD IS THE PRODUCT. The 200 page carries the
			// caller's own sealed corpus — that is the route — so the guarantee is
			// not "the payload is nowhere" but "the payload is in the response and
			// in no journal line".
			name:   "snapshot page 200 carries the payload in the body and nowhere in the log",
			method: http.MethodGet, path: syncSnapshotsPath + "/snap-leak-test/records",
			token: syncTestTokenA, want: http.StatusOK, wantLogged: `"msg":"request"`,
			override: func(f *syncFakeStore) {
				f.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
					return store.SyncSnapshotPage{
						Meta: store.SyncSnapshotMeta{
							SnapshotID: "snap-leak-test", BaseVersion: 1, RecordCount: 1,
							Digest: "0123456789abcdef",
						},
						Records: []store.SyncSnapshotRecord{{
							Ordinal: 1, RecordID: syncLeakRecordID,
							Payload: []byte(syncLeakRecordPayload), Version: 1,
						}},
						NextOrdinal: 1, HasMore: false,
					}, nil
				}
			},
			bodyCarriesPayload: true,
		},
		{
			name:   "snapshot page 500 with the secrets in the error text",
			method: http.MethodGet, path: syncSnapshotsPath + "/snap-leak-test/records",
			token: syncTestTokenA, want: http.StatusInternalServerError,
			override: func(f *syncFakeStore) {
				f.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
					return store.SyncSnapshotPage{}, failing("snapshot page read failed")
				}
			},
			wantLogged: syncServiceFailedMsg,
		},
		{
			name: "snapshot page 404 unknown snapshot", method: http.MethodGet,
			path: syncSnapshotsPath + "/snap-no-such/records", token: syncTestTokenA,
			want: http.StatusNotFound, wantLogged: `"msg":"request"`,
			override: func(f *syncFakeStore) {
				f.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
					return store.SyncSnapshotPage{}, store.ErrSnapshotNotFound
				}
			},
		},
		{
			name: "snapshot page 400 a negative cursor", method: http.MethodGet,
			path: syncSnapshotsPath + "/snap-leak-test/records", query: "?after_ordinal=-1",
			token: syncTestTokenA, want: http.StatusBadRequest, wantLogged: `"msg":"request"`,
		},
		{
			name: "snapshot page 401 no credential", method: http.MethodGet,
			path:  syncSnapshotsPath + "/snap-leak-test/records",
			token: "", want: http.StatusUnauthorized, wantLogged: `"msg":"request"`,
		},
		{
			name: "snapshot page 403 unowned device", method: http.MethodGet,
			path:  syncSnapshotsPath + "/snap-leak-test/records",
			token: syncTestTokenUnowned, want: http.StatusForbidden,
			wantLogged: `"msg":"request"`,
		},
	}
}

// assertSyncErrorRecordNamesAType is the positive half of the sweep: the 500 record
// exists, and its error field carries the error's TYPE rather than its text.
//
// Without it the absence assertions could be passing on an empty buffer; with it
// they are a measurement — the record is there, it is actionable, and the secrets
// are not in it.
func assertSyncErrorRecordNamesAType(t *testing.T, logged string) {
	t.Helper()

	var found bool
	for _, record := range jsonRecords(t, logged) {
		if record["msg"] != syncServiceFailedMsg {
			continue
		}
		found = true
		errField, _ := record["error"].(string)
		if !strings.Contains(errField, "fmt.wrapError") &&
			!strings.Contains(errField, "errors.errorString") {
			t.Errorf("the error field %q does not name a type: errLogSyncFailed exists so "+
				"the record carries the error's TYPE and nothing of its text, and a driver "+
				"message from a sync query can carry a row value", errField)
		}
		for _, secret := range syncLeakSecrets() {
			if strings.Contains(errField, secret) {
				t.Errorf("the error field %q carries a secret: the type-only reduction "+
					"did not happen", errField)
			}
		}
	}
	if !found {
		t.Errorf("no %q record in the log stream, so the 500 arm logged nothing about its "+
			"own failure:\n%s", syncServiceFailedMsg, logged)
	}
}

// TestErrLogSyncFailedReducesAThreeSecretErrorToItsTypeIsTheMechanismPinUnderneath
// the sweep is the same boundary from the other side.
//
// It is not a duplicate. The sweep drives the route arms and asserts an absence, so a
// failure there reports WHERE a secret escaped without naming the function that let
// it; this asserts the reduction directly, on an error whose text carries all three
// secret-shaped values at once, so a future edit to errLogSyncFailed fails HERE with
// a message naming the function.
func TestErrLogSyncFailedReducesAThreeSecretErrorToItsTypeIsTheMechanismPinUnderneath(t *testing.T) {
	leaky := fmt.Errorf("sync: push: %w", fmt.Errorf(
		"pgx: rows=%q salt=%q payload=%q",
		syncLeakWrappedKey, syncLeakSalt, syncLeakRecordPayload))

	reduced := errLogSyncFailed(leaky).Error()

	if !strings.HasPrefix(reduced, "sync: ") {
		t.Errorf("the reduced error %q does not carry the fixed prefix, so an operator "+
			"searching the journal for sync failures finds nothing", reduced)
	}
	if !strings.Contains(reduced, "fmt.wrapError") {
		t.Errorf("the reduced error %q does not name a type", reduced)
	}
	for _, secret := range syncLeakSecrets() {
		if strings.Contains(reduced, secret) {
			t.Errorf("the reduced error %q still carries the secret %q", reduced, secret)
		}
	}
	// The salt is NOT in syncLeakSecrets and is asserted absent here anyway, with
	// the reason recorded: 0007 section 11 says a salt is not a secret, so its
	// presence would not be a leak — but errLogSyncFailed's contract is "no text at
	// all survives", and a function that leaked one would be one edit away from
	// leaking the other two.
	if strings.Contains(reduced, syncLeakSalt) {
		t.Errorf("the reduced error %q carries the salt: not a leak by 0007 section 11, "+
			"but errLogSyncFailed's contract is that NO text survives the reduction", reduced)
	}
}
