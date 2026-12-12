// The compact-JWS primitives: splitting a token into its segments, reading its
// header, and checking an RS256 or ES256 signature over it.
//
// These are the parsing layer the policy in verify.go sits on, and they are kept
// apart from it for the reason AGENTS.md gives for one subject per file: parsing a
// JWS and deciding whether a JWS is acceptable are two subjects, and a reader
// looking for one should not have to read past the other.
//
// Two details are the difference between a working verifier and a classic bug.
// verifyECDSASignature reads the signature as two fixed-width coordinates per
// RFC 7518 §3.4 rather than as the DER a crypto signer returns, which is the
// ES256 interop trap. And decodeJWSHeader verifies NOTHING, which is safe only
// because the algorithm allow-list runs on its output before any key is looked up.

package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// decodeJWSHeader returns a compact JWS's protected header.
//
// It reads the header and nothing else: no signature is checked and no claim is
// trusted. That is safe precisely because the algorithm allow-list runs on its
// output before any key is looked up.
func decodeJWSHeader(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("oidc: id token is not a compact JWS (%d segments)", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("oidc: decode id token header: %w", err)
	}
	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("oidc: decode id token header: %w", err)
	}
	return header, nil
}

// payloadOfCompactJWS returns a compact JWS's payload segments decoded.
func payloadOfCompactJWS(token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("oidc: id token is not a compact JWS (%d segments)", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("oidc: decode id token payload: %w", err)
	}
	return raw, nil
}

// jwsKeyID returns the kid a compact JWS's protected header carries.
func jwsKeyID(token string) (string, error) {
	header, err := decodeJWSHeader(token)
	if err != nil {
		return "", err
	}
	kid, _ := header["kid"].(string)
	return kid, nil
}

// verifyRSASignature checks an RS256 signature over a compact JWS.
func verifyRSASignature(token string, pub *rsa.PublicKey) bool {
	header, signature, err := splitCompactJWS(token)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(header))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature) == nil
}

// verifyECDSASignature checks an ES256 signature over a compact JWS.
//
// The signature segment is a concatenation of two fixed-width r and s values per
// RFC 7518 §3.4, not the ASN.1 DER a caller would otherwise hand to Verify.
func verifyECDSASignature(token string, pub *ecdsa.PublicKey) bool {
	header, signature, err := splitCompactJWS(token)
	if err != nil {
		return false
	}
	if pub.Curve == nil || len(signature) != 2*ecdsaKeyBytes(pub) {
		return false
	}
	half := len(signature) / 2
	r := new(big.Int).SetBytes(signature[:half])
	s := new(big.Int).SetBytes(signature[half:])

	digest := sha256.Sum256([]byte(header))
	return ecdsa.Verify(pub, digest[:], r, s)
}

// ecdsaKeyBytes is the width of one r or s value for the key's curve.
func ecdsaKeyBytes(pub *ecdsa.PublicKey) int {
	return (pub.Curve.Params().BitSize + 7) / 8
}

// splitCompactJWS returns the signing input and the decoded signature segment.
func splitCompactJWS(token string) (string, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", nil, fmt.Errorf("oidc: id token is not a compact JWS (%d segments)", len(parts))
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", nil, fmt.Errorf("oidc: decode id token signature: %w", err)
	}
	return parts[0] + "." + parts[1], signature, nil
}

// audience is an `aud` claim, which OIDC allows to be either a single string or an
// array of strings.
type audience []string

// UnmarshalJSON accepts both forms.
//
// The raw bytes are inspected rather than tried in turn, because a failed
// json.Unmarshal into a string leaves the destination untouched and a failed one
// into a slice leaves it nil — so "try one, then the other" cannot distinguish an
// absent claim from a malformed one, and would silently read a malformed aud as
// empty rather than refusing it.
func (a *audience) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	switch {
	case trimmed == "null":
		*a = nil
		return nil
	case strings.HasPrefix(trimmed, "["):
		var many []string
		if err := json.Unmarshal(data, &many); err != nil {
			return fmt.Errorf("oidc: aud claim is an array that is not a list of strings: %w", err)
		}
		*a = audience(many)
		return nil
	default:
		var single string
		if err := json.Unmarshal(data, &single); err != nil {
			return fmt.Errorf("oidc: aud claim is neither a string nor an array of strings: %w", err)
		}
		*a = audience{single}
		return nil
	}
}

// containsString reports whether want is among the values.
func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// errNoKeyVerifies means no published key verified the token.
var errNoKeyVerifies = errors.New("oidc: no published key verifies the id token")

// errWrongAudience means the token's audience does not contain lever's client id.
var errWrongAudience = errors.New("oidc: id token audience does not include the client id")

// errNoExpiry means the token carried no exp claim.
var errNoExpiry = errors.New("oidc: id token has no exp claim")

// errExpired means the token's exp is in the past.
var errExpired = errors.New("oidc: id token is expired")

// errNotYetValid means the token's nbf is in the future beyond the skew allowance.
var errNotYetValid = errors.New("oidc: id token is not yet valid")

// errNoSubject means the token carried no usable sub claim.
var errNoSubject = errors.New("oidc: id token has no sub claim")
