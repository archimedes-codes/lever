// Package server — the device-token 403 arm for POST /v1/control/decisions, and the reason it is a
// handler rather than an absence.
//
// R3 — ONLY A HUMAN SESSION MAY ANSWER A PERMISSION PROMPT. A device token proves
// a machine, not a person, and lever has no way to tell them apart beyond WHICH
// MIDDLEWARE AUTHENTICATED THE REQUEST: auth.Device is exactly {ID, Name, Scope,
// UserID} and carries nothing about who is holding it (ADR 0012, R3). The desktop
// has no notion of who answered either. So the real route lives on the website
// side — POST /control/decisions behind RequireHumanSession, in internal/web — and
// this group's device-token POST /v1/control/decisions exists to refuse.
//
// WHAT THE ARM IS FOR, STATED PRECISELY, because an earlier draft of the plan
// overstated it. It is NOT what stops the other six leaves from 503-ing:
// routeScopes is keyed per PATTERN, so one missing key cannot affect a sibling.
// What it buys is two things:
//
//   - A LEGIBLE REFUSAL where a device Controller would otherwise get a router 404.
//     A 404 says "no such route"; the truth is "this route exists and a human must
//     answer it", and a Controller debugging its client deserves to be told the
//     difference.
//   - A SELF-DOCUMENTING R3 BOUNDARY in the route table rather than in a comment.
//     The refusal is reachable, so TestEveryProtectedRouteHasADeclaredScope walks
//     it like any other protected leaf and it carries a key like the rest.
//
// THE SILENT-SHADOW HAZARD, AND WHY THE TWO PATHS MUST STAY DIFFERENT.
// /v1/control/decisions (this group, this router) and /control/decisions (Task 6's
// website router, mounted at "/") are DELIBERATELY different paths on different
// routers. chi does NOT panic when two groups register the same method on the same
// pattern — MEASURED: the second silently wins. So if a future card "tidies" the
// website route to /v1/control/decisions, this 403 arm DISAPPEARS WITH NO ERROR AND
// NO TEST FAILURE, and a device Controller would reach the human-only route. Task
// 6's file carries the same warning from its side, and neither comment is
// decoration: the failure is silent by construction.
//
// The 403 carries no WWW-Authenticate header, unlike auth.RequireDeviceToken's
// own 403 for an insufficient scope. That is not an oversight to "fix" by adding
// one: the middleware's header tells a client which SCOPE it lacked, and there is
// no scope that would help here — no value of lever:device makes a machine into a
// person, so advertising a scope would be advertising a retry that cannot work.
package server

import "net/http"

// controlDecisionDeniedMessage is the fixed body of the 403. A fixed string rather
// than a wrapped error, per respond.go's contract: a wrapped error can carry SQL,
// a file path or a host, and this route is reached by a client holding a
// credential.
//
// It names the alternative in words rather than in a path. Naming the path would
// be a leak of another router's shape, and this file's own hazard section is the
// reason that matters more than usual here: the two routes are one rename apart.
const controlDecisionDeniedMessage = "a control decision must be answered by a human session on the website"

// handleControlDecisionDenied refuses a device-token answer to a permission prompt.
//
// IT IS A 403 AND NOT A 405, A 404 OR A 501. 405 would be a lie — the method IS
// supported, by a different principal. 404 would say the route does not exist,
// which is the confusion this handler exists to remove. And 501 cannot come back:
// handlers_seams.go records that the tree's last 501 is gone and none may be
// reintroduced without a reason that file can name, and "a human must answer" is
// not that reason.
//
// NO DEPENDENCIES ARE TOUCHED. This handler answers the same way with or without a
// database, which is why it is the one control leaf whose behaviour is identical in
// a no-database deployment: R3 is a fact about principals rather than about
// collaborators, so the nil-collaborator 503 arm does not apply to it and must not
// be copied into it.
//
// THE UNUSED RECEIVER IS THE DOCUMENTATION. A handler that reaches for s.deps here
// would be claiming a fact about collaborators that this route does not have, and
// the empty body is what keeps that claim out of the code.
func (s *Server) handleControlDecisionDenied(w http.ResponseWriter, _ *http.Request) {
	respondError(w, http.StatusForbidden, controlDecisionDeniedMessage)
}
