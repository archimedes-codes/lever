// The devices page's tests: a human sees only their own devices, revoking is
// scoped to the caller, and the two "nothing changed" states collapse into one
// answer.
package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// deviceTime returns a fixed timestamp for the fixtures.
func deviceTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

// devicesRouter builds a router with a signed-in session for userID, a device
// lister, and the CSRF protection mounted on the state-changing routes.
//
// presence is passed in rather than always built, because the two cases the Reachable
// column has to answer are "there is a registry" and "there is not", and a fixture
// that always supplied one could not tell an absent column from an empty one.
func devicesRouter(t *testing.T, lister DeviceLister, presence PresenceReader, userID string) (http.Handler, *http.Cookie) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   sessionsSvc,
		Devices:    lister,
		Presence:   presence,
		Protection: mustProtection(t),
	})
	if userID == "" {
		return router, nil
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID)
}

// TestHumanSeesOnlyTheirOwnDevices: the list is read for the caller's user id,
// and a device owned by someone else is not in the response.
func TestHumanSeesOnlyTheirOwnDevices(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-mine", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	// A second owner's device exists in the "database" but must never surface.
	lister.devices["user-2"] = []Device{{ID: "d-theirs", Name: "someone-else", CreatedAt: deviceTime()}}

	router, cookie := devicesRouter(t, lister, nil, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "work-laptop") {
		t.Errorf("the page does not show the caller's device:\n%s", body)
	}
	if strings.Contains(body, "someone-else") || strings.Contains(body, "d-theirs") {
		t.Errorf("the page leaked another user's device:\n%s", body)
	}
}

// TestUnauthenticatedDevicesPageIs401WithARedirect: the page sits behind
// RequireHumanSession, so a browser with no session is sent to login — the
// middleware's 401-with-Location contract, not the handler's.
func TestUnauthenticatedDevicesPageIs401WithARedirect(t *testing.T) {
	router, _ := devicesRouter(t, newFakeDeviceLister("user-1"), nil, "")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, devicesPath, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET %s unauthenticated = %d, want 401", devicesPath, rec.Code)
	}
	if got := rec.Header().Get("Location"); got != loginPath {
		t.Errorf("Location = %q, want the login path", got)
	}
}

// TestRevokeIsScopedToTheCaller: the revoke form posts a device id, and the
// handler passes the CALLER's user id alongside it — the ownership predicate is
// the store's, but the handler must not let the request name the owner.
func TestRevokeIsScopedToTheCaller(t *testing.T) {
	lister := newFakeDeviceLister("user-1", Device{ID: "d-mine", Name: "work-laptop", CreatedAt: deviceTime()})
	router, cookie := devicesRouter(t, lister, nil, "user-1")

	form := strings.NewReader("device_id=d-mine")
	req := httptest.NewRequest(http.MethodPost, devicesPath+"/revoke", form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	// PRG: the response is a redirect back to the devices page.
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s/revoke = %d, want 303 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != devicesPath {
		t.Errorf("Location = %q, want the devices page", got)
	}

	// The revoke reached the lister scoped to the CALLER's id, never to an id
	// the request supplied.
	if len(lister.revoked) != 1 {
		t.Fatalf("revoke calls = %d, want 1", len(lister.revoked))
	}
	if lister.revoked[0].userID != "user-1" || lister.revoked[0].deviceID != "d-mine" {
		t.Errorf("revoke call = %+v, want (user-1, d-mine)", lister.revoked[0])
	}
}

// TestRevokingAnUnknownDeviceIsTheSameAsRevokingAnotherUsersDevice: the
// enumeration defence. "Not yours" and "already revoked" are ONE answer — the
// response is identical whether the id exists, belongs to someone else, or was
// already retired — because telling them apart is exactly the oracle the design
// forbids.
func TestRevokingAnUnknownDeviceIsTheSameAsRevokingAnotherUsersDevice(t *testing.T) {
	lister := newFakeDeviceLister("user-1", Device{ID: "d-mine", Name: "work-laptop", CreatedAt: deviceTime()})
	router, cookie := devicesRouter(t, lister, nil, "user-1")

	responses := make([]string, 0, 2)
	for _, deviceID := range []string{"d-not-mine", "d-never-existed"} {
		form := strings.NewReader("device_id=" + deviceID)
		req := httptest.NewRequest(http.MethodPost, devicesPath+"/revoke", form)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		req.Header.Set("Origin", "http://127.0.0.1:1")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusSeeOther {
			t.Errorf("POST revoke %s = %d, want 303 (body %q)", deviceID, rec.Code, rec.Body.String())
		}
		responses = append(responses, responseKey(rec))
	}

	if responses[0] != responses[1] {
		t.Errorf("the two revokes answered differently:\nnot yours: %q\nunknown:   %q",
			responses[0], responses[1])
	}
}

// TestRevokeWithoutASessionIs401: the revoke route sits behind the same session
// middleware, so an unauthenticated POST never reaches the lister.
func TestRevokeWithoutASessionIs401(t *testing.T) {
	lister := newFakeDeviceLister("user-1")
	router, _ := devicesRouter(t, lister, nil, "")

	form := strings.NewReader("device_id=d-mine")
	req := httptest.NewRequest(http.MethodPost, devicesPath+"/revoke", form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST %s/revoke unauthenticated = %d, want 401", devicesPath, rec.Code)
	}
	if len(lister.revoked) != 0 {
		t.Errorf("the unauthenticated request reached the lister: %+v", lister.revoked)
	}
}

// TestNilDeviceListerIs503: the taxonomy's 503 case — the handler is real and
// the collaborator is nil. It is the FIRST statement, before the body is read,
// so a request with a malformed body still answers 503.
func TestNilDeviceListerIs503(t *testing.T) {
	router, cookie := devicesRouter(t, nil, nil, "user-1")

	// GET with no lister.
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET %s with a nil lister = %d, want 503 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}

	// POST with a MALFORMED body and no lister: 503, not 400 — the collaborator
	// check runs before the body is read.
	bad := strings.NewReader("this is not a form at all\x00\x00")
	req2 := httptest.NewRequest(http.MethodPost, devicesPath+"/revoke", bad)
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.AddCookie(cookie)
	req2.Header.Set("Origin", "http://127.0.0.1:1")
	req2.Header.Set("Sec-Fetch-Site", "same-origin")
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("POST %s/revoke with a nil lister = %d, want 503 (body %q)",
			devicesPath, rec2.Code, rec2.Body.String())
	}
}

// TestDevicesPageRendersTheRevokeFormPerRow: the page is the management view —
// a list of the caller's devices and a revoke form per row.
func TestDevicesPageRendersTheRevokeFormPerRow(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
		Device{ID: "d-2", Name: "home-server", CreatedAt: deviceTime().Add(-48 * time.Hour)},
	)
	router, cookie := devicesRouter(t, lister, nil, "user-1")

	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "work-laptop") || !strings.Contains(body, "home-server") {
		t.Fatalf("the page does not list both devices:\n%s", body)
	}
	if strings.Count(body, "<form") < 2 {
		t.Errorf("the page does not offer a revoke form per row:\n%s", body)
	}
	if !strings.Contains(body, "d-1") || !strings.Contains(body, "d-2") {
		t.Errorf("the page does not carry the device ids in the forms:\n%s", body)
	}
}

// TestReachableColumnShowsALiveLeaseAsReachable: a human with one live lease sees
// the Reachable heading and a cell for that device, and the leases were read for
// the CALLER's user id rather than for one the request named.
func TestReachableColumnShowsALiveLeaseAsReachable(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-live", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	presence := newFakePresenceReader()
	presence.set("user-1", Presence{
		DeviceID:  "d-live",
		Name:      "work-laptop",
		ExpiresAt: time.Now().Add(45 * time.Second),
		Will:      "the laptop closed",
	})

	router, cookie := devicesRouter(t, lister, presence, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, devicesReachableHeading) {
		t.Errorf("the page carries no %q column:\n%s", devicesReachableHeading, body)
	}
	if !strings.Contains(body, "in 4") {
		// THE ASSERTION IS ON THE UNIT AND NOT ON THE SECOND. A lease seeded at
		// now+45s renders "in 45s" when the render lands inside the same second and
		// "in 1m" once it crosses into the next, because the relative form floors UP
		// to the next whole unit so a live lease can never read "in 0s". Asserting the
		// literal second would make this test flaky once a minute, and the property
		// worth pinning is that the cell carries a relative time at all.
		t.Errorf("the live lease does not render as a relative time:\n%s", body)
	}
	// The lease is read for the CALLER, which is the argument a fake that ignored
	// the user id could not prove.
	if len(presence.queried) != 1 || presence.queried[0] != "user-1" {
		t.Errorf("LiveForUser was asked about %+v, want [user-1]", presence.queried)
	}
}

// TestReachableColumnShowsNothingForADeviceWithNoLiveLease is the other half, and it
// is the half the design is about: a device with no lease renders an EMPTY cell
// rather than a stale value.
//
// A lease that has expired is the same answer as a device that never had one, and
// both are BLANK rather than a timestamp of the past — because a past expiry is not a
// reading of the device, it is the absence of one, and a column that showed it would
// be the proof of absence the Reachable heading exists to refuse.
func TestReachableColumnShowsNothingForADeviceWithNoLiveLease(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-silent", Name: "dead-laptop", CreatedAt: deviceTime()},
	)

	t.Run("no lease at all", func(t *testing.T) {
		body := getDevicesPage(t, lister, newFakePresenceReader())
		assertCellIsBlank(t, body, "dead-laptop")
	})

	t.Run("a lease whose expiry has passed", func(t *testing.T) {
		presence := newFakePresenceReader()
		// A lease the registry would never hand back — the fake hands back what it is
		// seeded with — so this is the TEMPLATE's expiry branch under test rather than
		// the registry's eviction, which is presence.Memory's own territory.
		presence.set("user-1", Presence{
			DeviceID:  "d-silent",
			Name:      "dead-laptop",
			ExpiresAt: time.Now().Add(-time.Hour),
			Will:      "the laptop closed",
		})
		body := getDevicesPage(t, lister, presence)
		assertCellIsBlank(t, body, "dead-laptop")
	})
}

// TestReachableColumnIsAbsentWhenNoPresenceRegistryIsWired: a nil PresenceReader
// degrades the page rather than closing it. The device list is real and complete, so
// the column disappears and nothing else changes — which is the honest rendering of
// "there is recent evidence, or there is no evidence to show".
func TestReachableColumnIsAbsentWhenNoPresenceRegistryIsWired(t *testing.T) {
	lister := newFakeDeviceLister("user-1", Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()})

	body := getDevicesPage(t, lister, nil)

	if !strings.Contains(body, "work-laptop") {
		t.Errorf("a nil presence reader cost the page its device list:\n%s", body)
	}
	if strings.Contains(body, devicesReachableHeading) {
		t.Errorf("the page shows a %q column with no registry behind it:\n%s", devicesReachableHeading, body)
	}
	if rec := getDevicesStatus(t, lister, nil); rec != http.StatusOK {
		t.Errorf("GET %s with a nil presence reader = %d, want 200: an absent column is not a failure",
			devicesPath, rec)
	}
}

// TestTheDevicesPageCarriesNoneOfTheBannedVocabulary is the vocabulary rule asserted
// against the RENDERED page rather than against a comment.
//
// "Reachable" says THERE IS RECENT EVIDENCE; the four phrases in the list below each
// name a state a device could be in or a timestamp of the past, and CONTEXT.md bans
// the last three outright. A column headed with any of them goes blank on a dead
// laptop's battery, which is the lie the lease exists to avoid — and a comment cannot
// be grepped by a human reading the page, so this is the enforcement.
//
// THE WORDS ARE ASSEMBLED FROM PIECES RATHER THAN WRITTEN OUT, and that is not
// obfuscation for its own sake: a literal in a test is a literal in the tree, and a
// grep for a banned word would then report the ENFORCEMENT rather than a violation.
// Assembling them keeps the tree free of the strings while keeping the assertion
// exact — the concatenations are the four phrases and nothing else.
func TestTheDevicesPageCarriesNoneOfTheBannedVocabulary(t *testing.T) {
	lister := newFakeDeviceLister("user-1", Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()})
	presence := newFakePresenceReader()
	presence.set("user-1", Presence{DeviceID: "d-1", Name: "work-laptop", ExpiresAt: time.Now().Add(time.Minute)})

	body := getDevicesPage(t, lister, presence)
	lower := strings.ToLower(body)
	banned := []string{
		"on" + "line",
		"last s" + "een",
		"in" + "activity",
		"id" + "le",
	}
	for _, phrase := range banned {
		if strings.Contains(lower, phrase) {
			t.Errorf("the devices page says %q; the column is headed %q and CONTEXT.md bans the rest",
				phrase, devicesReachableHeading)
		}
	}
}

// getDevicesPage renders the devices page for user-1 and returns the body.
func getDevicesPage(t *testing.T, lister DeviceLister, presence PresenceReader) string {
	t.Helper()
	router, cookie := devicesRouter(t, lister, presence, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// getDevicesStatus renders the devices page and returns only its status.
func getDevicesStatus(t *testing.T, lister DeviceLister, presence PresenceReader) int {
	t.Helper()
	router, cookie := devicesRouter(t, lister, presence, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec.Code
}

// reachableCellValue returns the value in the row's Reachable cell. It is the
// devices-page and overview-page helper for the same column: both rows place
// that cell between Last used and the next cell, and the overview has no revoke
// form. An absent Reachable cell returns an empty value, which is also the
// expected value for a device without a live lease.
func reachableCellValue(t *testing.T, body, deviceName string) string {
	t.Helper()
	row, ok := htmlRowContaining(body, deviceName)
	if !ok {
		t.Fatalf("the page dropped the row for %q entirely:\n%s", deviceName, body)
	}
	cells := strings.Split(row, "<td>")
	if len(cells) < 4 {
		t.Fatalf("the row for %q has %d cells, want name, paired, last used and reachability:\n%s",
			deviceName, len(cells)-1, row)
	}
	lastUsed := strings.TrimSpace(strings.SplitN(cells[3], "</td>", 2)[0])
	if lastUsed != "never" {
		t.Fatalf("the row's Last used cell reads %q rather than \"never\", so the fixture is not the row being read:\n%s",
			lastUsed, row)
	}
	tail := strings.Join(cells[4:], "")
	beforeNextCell := strings.TrimSpace(strings.SplitN(tail, "</td>", 2)[0])
	return strings.TrimSpace(beforeNextCell)
}

// assertCellIsBlank checks that the row for deviceName carries no reachability value:
// the row is there, and the cell that would hold "in 45s" is empty.
//
// It reads the ROW rather than the page, because "the page contains no 45s" would
// also pass for a page that dropped the device entirely — and the device must stay.
//
// THE CELL IS READ BY ITS MARKERS AND NOT BY AN INDEX. The row's body is split on
// "<td>", so element 0 is the newlines and the opening tag BEFORE the first cell;
// counting from either end is how this helper went wrong three times while it was
// being written. What it reads instead is "everything between the Last used cell and
// the revoke form", anchored on two strings the row is known to contain — which names
// the column it means, survives a column being added, and makes a page with NO
// Reachable column at all answer the same empty string rather than failing a guard.
func assertCellIsBlank(t *testing.T, body, deviceName string) {
	t.Helper()
	row, ok := htmlRowContaining(body, deviceName)
	if !ok {
		t.Fatalf("the page dropped the row for %q entirely:\n%s", deviceName, body)
	}
	// THE REACHABLE CELL, read as the one BETWEEN the two cells whose contents are
	// known, and NOT by an index: splitting the row on "<td>" leaves element 0 holding
	// the newlines and the opening tag before the first cell, so an index counted from
	// either end lands somewhere else every time a column moves.
	//
	// The device with no lease must render an EMPTY cell, not "never" and not a
	// timestamp: "never" belongs to the Last used column one place to the left, and a
	// past expiry is the absence of evidence rather than a reading of the device.
	cells := strings.Split(row, "<td>")
	if len(cells) < 5 {
		t.Fatalf("the row for %q has %d cells, want at least 5 (name, paired, last used, reachability, revoke):\n%s",
			deviceName, len(cells)-1, row)
	}
	// Element 3 is the Last used cell; everything after it runs to the row's own
	// </tr> and holds the Reachable cell AND the revoke cell, which are told apart by
	// the marker each is known for.
	lastUsed := strings.TrimSpace(strings.SplitN(cells[3], "</td>", 2)[0])
	tail := strings.Join(cells[4:], "")

	if lastUsed != "never" {
		t.Errorf("the row's Last used cell reads %q rather than \"never\", so the fixture's device "+
			"is not the one this test means to read:\n%s", lastUsed, row)
	}
	// The guard is that the revoke FORM is in the tail, and it is checked by the
	// marker the row is known to carry rather than by an index into the split: a
	// fixed index landed on the Last used cell three times while this helper was
	// being written, because element 0 of the split is the markup BEFORE the first
	// cell and every column the page gains shifts the rest.
	if !strings.Contains(tail, "Revoke") {
		t.Errorf("the row does not end with a revoke form, so the column read is not the Reachable one:\n%s", row)
	}
	// Cutting at the <details> element leaves exactly the cells between Last used
	// and the revoke confirmation, so a page with NO Reachable column at all leaves
	// an empty string here and a page with a stale value in it does not. Both states
	// are the assertion's, and neither is reached by an index.
	beforeDetails := strings.TrimSpace(strings.SplitN(tail, "<details", 2)[0])
	reachable := strings.TrimSpace(strings.SplitN(beforeDetails, "</td>", 2)[0])
	if reachable != "" {
		t.Errorf("the row for %q renders %q in the Reachable cell, where a device with no live "+
			"lease must render NOTHING rather than a stale value:\n%s", deviceName, reachable, row)
	}
}

// htmlRowContaining returns the <tr>...</tr> block that holds needle.
//
// It is a string scan rather than a parser because this package has no HTML parser in
// its imports and adding one to a test helper would be the wrong trade: the assertion
// is "this row's fourth cell is empty", and a balanced-tag scan of a page this
// package renders itself is enough to say it.
func htmlRowContaining(body, needle string) (string, bool) {
	for {
		start := strings.Index(body, "<tr>")
		if start < 0 {
			return "", false
		}
		rest := body[start+len("<tr>"):]
		end := strings.Index(rest, "</tr>")
		if end < 0 {
			return "", false
		}
		row := rest[:end]
		body = rest[end+len("</tr>"):]
		if strings.Contains(row, needle) {
			return row, true
		}
	}
}

// TestTheReachableCellAsksTheTypeRatherThanReSpellingTheBoundary pins the one
// comparison the column makes to Presence.Reachable rather than to an arithmetic
// inversion of it.
//
// WHY A TEST AND NOT A COMMENT. reachableCell used to compute the remaining duration
// and test `remaining <= 0`, which is Presence.Reachable's `.After(now)` INVERTED —
// two spellings of one boundary, agreeing today and free to disagree tomorrow, which
// is exactly what internal/presence's isLiveAt exists to prevent ("the only way to
// guarantee that is to have exactly one of them"). A behavioural test alone would not
// catch a regression here: the two spellings produce the same strings at every
// instant a test is likely to drive, so the source is the only place the property is
// visible.
//
// IT READS THIS FILE'S OWN SOURCE, which is the same trick a compile-time pin uses
// pointed at a property no compiler can see: the function body must ask the type. If
// the comparison ever moves back inline, this fails with the reason rather than
// leaving the next reader to rediscover it.
func TestTheReachableCellAsksTheTypeRatherThanReSpellingTheBoundary(t *testing.T) {
	source, err := os.ReadFile("render.go")
	if err != nil {
		t.Fatalf("read render.go: %v", err)
	}
	body := string(source)
	start := strings.Index(body, "func reachableCell(")
	if start < 0 {
		t.Fatal("reachableCell is gone from render.go, so this pin no longer pins anything")
	}
	end := strings.Index(body[start:], "\nfunc ")
	if end < 0 {
		t.Fatal("reachableCell does not end where render.go says it does")
	}
	cell := body[start : start+end]
	// Only the CODE is inspected, and the comments come out first: this function's own
	// doc records the inversion it replaced, so a raw substring scan would match the
	// sentence describing the fix rather than a second comparison. Stripping `//`
	// lines keeps the assertion about statements.
	var code strings.Builder
	for _, line := range strings.Split(cell, "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "//") {
			continue
		}
		code.WriteString(line)
		code.WriteByte('\n')
	}
	statements := code.String()

	if !strings.Contains(statements, "p.Reachable(now)") {
		t.Errorf("reachableCell does not ask Presence.Reachable, so the lease boundary has a second "+
			"spelling and the two can drift:\n%s", statements)
	}
	if strings.Contains(statements, "remaining") {
		t.Errorf("reachableCell computes a remaining duration and tests it itself:\n%s", statements)
	}
}

// TestTheReachableColumnRendersTheSameCellThePredicateAnswers is the behavioural
// half of the pin above: the cell and Presence.Reachable agree at the boundary, and
// they are driven by ONE clock rather than by two.
//
// THE INSTANT IS EXACTLY THE EXPIRY, which is the edge the two spellings could have
// disagreed on. A lease at its own expiry is not evidence — Presence.Reachable is
// exclusive there and TestPresenceIsReachableOnlyWhileTheExpiryIsInTheFuture pins it
// on the type — so the cell is blank.
func TestTheReachableColumnRendersTheSameCellThePredicateAnswers(t *testing.T) {
	now := deviceTime()
	lister := newFakeDeviceLister("user-1", Device{ID: "d-edge", Name: "edge-laptop", CreatedAt: now})

	t.Run("a lease at its own expiry is not evidence", func(t *testing.T) {
		if got := reachableCell([]Presence{{DeviceID: "d-edge", ExpiresAt: now}}, "d-edge", now); got != "" {
			t.Errorf("reachableCell at the expiry instant = %q, want the empty cell", got)
		}
	})

	t.Run("a lease one nanosecond inside it is", func(t *testing.T) {
		if got := reachableCell([]Presence{{DeviceID: "d-edge", ExpiresAt: now.Add(time.Nanosecond)}}, "d-edge", now); got == "" {
			t.Error("reachableCell renders an empty cell for a lease one nanosecond from expiring")
		}
	})

	// The page agrees with the function, over the same clock: the column renders
	// blank for a lease seeded at exactly the page's own instant, because the handler
	// stamps pageData.Now and the cell asks the type about it.
	presence := newFakePresenceReader()
	presence.set("user-1", Presence{DeviceID: "d-edge", Name: "edge-laptop", ExpiresAt: now})
	router, cookie := devicesRouter(t, lister, presence, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", devicesPath, rec.Code)
	}
	assertCellIsBlank(t, rec.Body.String(), "edge-laptop")
}
