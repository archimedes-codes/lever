// The constant-time comparison, in one place, because two controls need it and a
// third reader should not have to guess which form is the safe one.
//
// AGENTS.md requires constant-time compares for anything compared against a
// credential, and two values in this package qualify even though neither is a
// long-lived secret: the `state`, which authorises one flow, and the `nonce`,
// which go-oidc explicitly does not compare at all and which is therefore
// entirely lever's check.
//
// It is a file of its own rather than a helper buried in whichever file first
// needed it, for the reason AGENTS.md gives for one subject per file: a reader
// looking for "how does lever compare a credential" should find one answer.

package oidc

import "crypto/subtle"

// constantTimeEqual reports whether two values are equal without leaking their
// relationship through timing.
//
// It is used for the flow's state and for the ID token's nonce. Neither is a
// password, but both are bearer values for one authorization: an attacker who can
// time the comparison can binary-search a state and complete a flow they did not
// start.
func constantTimeEqual(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}
