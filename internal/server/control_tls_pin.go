package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/archimedes-codes/lever/internal/presence"
)

const (
	// controlTLSSPKIPinPrefix names both the hash algorithm and the wire
	// version. A future algorithm or encoding must use a new prefix rather than
	// silently changing the meaning of an existing pin.
	controlTLSSPKIPinPrefix = "sha256:v1:"
	// controlTLSSPKIPinEncodedLength is the exact length of a raw, unpadded
	// base64url SHA-256 digest: 32 bytes encode to 43 characters.
	controlTLSSPKIPinEncodedLength = 43
	// controlTLSSPKIPinRequiredMessage answers a pin value that is not exactly
	// the versioned SHA-256 SPKI wire format. It is separate from the transport
	// refusal below: a malformed pin is a client validation error, not a claim
	// about the deployment's HTTPS configuration.
	controlTLSSPKIPinRequiredMessage = `"tls_spki_pin_sha256" must be "sha256:v1:" followed by 43 unpadded base64url characters encoding a 32-byte SHA-256 digest`
	// controlTLSRequiredMessage is the fixed refusal for a production pin write
	// or read that would cross an unauthenticated transport. It names the
	// deployment requirement rather than echoing a client-supplied value.
	controlTLSRequiredMessage = "TLS pin distribution requires an authenticated HTTPS Lever base URL in production"
)

// errControlTLSSPKIPinInvalid is a sentinel for every malformed pin value.
// The fixed client message is selected by respondControlDecodeError; the
// underlying detail is never echoed to the caller.
var errControlTLSSPKIPinInvalid = errors.New("server: invalid TLS SPKI pin")

// controlTLSSPKIPin is the optional beat field's decoded representation.
// Present distinguishes an omitted key from a key whose value is malformed;
// Digest is nil only when the key was omitted.
type controlTLSSPKIPin struct {
	Present bool
	Digest  []byte
}

// UnmarshalJSON implements json.Unmarshaler for the versioned pin. The wire
// format is exactly `sha256:v1:` followed by 43 unpadded base64url characters
// encoding 32 bytes. Null, an empty value, another algorithm/version, padded
// base64, non-canonical trailing bits, and every other spelling are refused.
func (p *controlTLSSPKIPin) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return errControlTLSSPKIPinInvalid
	}
	var encoded string
	if err := json.Unmarshal(data, &encoded); err != nil {
		return errControlTLSSPKIPinInvalid
	}
	digest, err := controlDecodeTLSSPKIPin(encoded)
	if err != nil {
		return errControlTLSSPKIPinInvalid
	}
	p.Present = true
	p.Digest = digest
	return nil
}

// controlDecodeTLSSPKIPin validates and decodes one wire pin. It returns a new
// slice owned by the caller, so the registry can defensively copy it without
// sharing storage with the request decoder.
func controlDecodeTLSSPKIPin(encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, controlTLSSPKIPinPrefix) {
		return nil, fmt.Errorf("server: TLS pin has an unsupported algorithm or version")
	}
	payload := strings.TrimPrefix(encoded, controlTLSSPKIPinPrefix)
	if len(payload) != controlTLSSPKIPinEncodedLength {
		return nil, fmt.Errorf("server: TLS pin has the wrong encoded length")
	}
	digest, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || len(digest) != presence.TLSSPKIPinSize {
		return nil, fmt.Errorf("server: TLS pin is not a SHA-256 digest")
	}
	// Strict decoding rejects non-zero trailing bits in the final character.
	// Re-encoding also makes the accepted representation canonical, so two
	// different strings cannot denote the same pin.
	if base64.RawURLEncoding.EncodeToString(digest) != payload {
		return nil, fmt.Errorf("server: TLS pin is not canonical base64url")
	}
	return digest, nil
}

// controlEncodeTLSSPKIPin encodes a raw lease digest for the relist. An empty
// slice means no pin was published and is represented by an omitted JSON key.
func controlEncodeTLSSPKIPin(digest []byte) (string, error) {
	if len(digest) == 0 {
		return "", nil
	}
	if len(digest) != presence.TLSSPKIPinSize {
		return "", fmt.Errorf("server: lease carries a pin of the wrong size")
	}
	return controlTLSSPKIPinPrefix + base64.RawURLEncoding.EncodeToString(digest), nil
}

// controlTLSChannelSecure reports whether this request reached lever over an
// authenticated HTTPS channel. Direct TLS is visible as r.TLS. When TLS is
// terminated by a reverse proxy, only a peer in LEVER_TRUSTED_PROXIES may assert
// that the client leg was HTTPS, and the assertion must be one exact header
// value. A spoofed header from any other peer is ignored. Forwarding metadata
// (including RFC 7239 Forwarded) is fail-closed: a backend TLS connection alone
// does not prove the client-to-proxy leg was encrypted.
func (s *Server) controlTLSChannelSecure(r *http.Request) bool {
	forwardedProto := r.Header.Values("X-Forwarded-Proto")
	forwarded := r.Header.Values("Forwarded")
	if r.TLS != nil && len(forwardedProto) == 0 && len(forwarded) == 0 {
		// A direct TLS connection has no forwarding assertion to reconcile.
		return true
	}

	// If forwarding metadata is present, the backend TLS connection is not
	// enough: a proxy may terminate TLS to lever while forwarding a plaintext
	// client leg. Only a configured trusted proxy may assert HTTPS, and ambiguous
	// Forwarded metadata is refused rather than guessed at.
	peerHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peerHost = r.RemoteAddr
	}
	if !peerTrusted(peerHost, s.cfg.TrustedProxies) || len(forwarded) != 0 {
		return false
	}
	return len(forwardedProto) == 1 && strings.EqualFold(strings.TrimSpace(forwardedProto[0]), "https")
}

// controlPinDistributionSecure reports whether this server may distribute a
// pin on this request. Production requires both an HTTPS LEVER_BASE_URL and an
// authenticated HTTPS request channel. Development retains the old plaintext
// behavior for local compatibility; an omitted pin remains acceptable in both
// environments, and absence never authorizes a Controller to use plaintext.
func (s *Server) controlPinDistributionSecure(r *http.Request) bool {
	if !s.cfg.IsProd() {
		return true
	}
	baseURL, err := url.Parse(s.cfg.BaseURL)
	if err != nil || !strings.EqualFold(baseURL.Scheme, "https") {
		return false
	}
	return s.controlTLSChannelSecure(r)
}
