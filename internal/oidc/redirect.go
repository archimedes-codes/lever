// The redirect URI: lever's own callback URL, and the one comparison that decides
// whether a redirect target is lever's.
//
// It is a file of its own because it is one control with one job, and because the
// reason it exists is worth more than the four lines that implement it. RFC 9700
// §2.1 says "authorization servers MUST utilize exact string matching";
// oauth2-proxy's CVE-2021-21291 is what a suffix match buys, and a prefix match is
// the same bug pointed the other way.
//
// Zero configured redirect URIs is deliberate rather than an omission. lever is
// simultaneously the relying party and the origin of the redirect target, so there
// is exactly one valid value and it is a constant. A table would be a table
// somebody gets wrong; a prefix or a suffix match is CVE-2021-21291.

package oidc

import "fmt"

// checkRedirectURI reports whether a candidate redirect URI is exactly lever's
// callback URL.
//
// It is exact string equality and nothing else. There is deliberately no table, no
// prefix match and no suffix match here, and the test that covers it reads this
// function's source looking for the helpers that would implement one — because a
// behavioural test that only tried one obvious evil URI would pass a prefix or a
// suffix match.
//
// The candidate is never normalised before the comparison. Lower-casing a host,
// dropping a trailing slash or resolving a relative path would each hand the
// provider a different string than the one lever asked for, and the whole control
// is that the two strings are the same string.
func checkRedirectURI(want, candidate string) error {
	if candidate != want {
		return fmt.Errorf("oidc: redirect URI %w", ErrRedirectMismatch)
	}
	return nil
}
