package server

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const controlTestTLSSPKIPin = "sha256:v1:" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func controlTestPinBody(pin string) string {
	return `{"will":"offline","tls_spki_pin_sha256":"` + pin + `"}`
}

func controlTestBeatRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, controlBeatPath, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+controlTestToken)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func controlTestTargetsRequest(t *testing.T) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, controlTargetsPath, nil)
	req.Header.Set("Authorization", "Bearer "+controlTestToken)
	return req
}

func TestControlTLSSPKIPinRoundTripThroughBeatAndTargets(t *testing.T) {
	h := newControlHarness(t)

	rec := h.beatWithRequest(t, controlTestBeatRequest(t, controlTestPinBody(controlTestTLSSPKIPin)))
	if rec.Code != http.StatusOK {
		t.Fatalf("beat with a valid pin = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	lease, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live {
		t.Fatal("the beat wrote no live lease")
	}
	wantDigest := make([]byte, 32)
	if string(lease.TLSSPKIPin) != string(wantDigest) {
		t.Errorf("the lease pin = %x, want the 32 zero bytes decoded from the wire value", lease.TLSSPKIPin)
	}

	rec = h.targetsWithRequest(t, controlTestTargetsRequest(t))
	if rec.Code != http.StatusOK {
		t.Fatalf("targets with a pinned lease = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var body struct {
		Targets []struct {
			ID         string `json:"id"`
			TLSSPKIPin string `json:"tls_spki_pin_sha256"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the targets body is not JSON: %v", err)
	}
	var found bool
	for _, target := range body.Targets {
		if target.ID == controlTargetDeviceID {
			found = true
			if target.TLSSPKIPin != controlTestTLSSPKIPin {
				t.Errorf("the relist pin = %q, want %q", target.TLSSPKIPin, controlTestTLSSPKIPin)
			}
		}
	}
	if !found {
		t.Fatal("the relist did not return the device that sent the beat")
	}
}

func TestControlTLSSPKIPinRejectsMalformedAndOversizedValues(t *testing.T) {
	validPayload := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	cases := []struct {
		name string
		body string
	}{
		{"null", `{"will":"offline","tls_spki_pin_sha256":null}`},
		{"number", `{"will":"offline","tls_spki_pin_sha256":1}`},
		{"empty", `{"will":"offline","tls_spki_pin_sha256":""}`},
		{"wrong algorithm", `{"will":"offline","tls_spki_pin_sha256":"sha512:v1:` + validPayload + `"}`},
		{"wrong version", `{"will":"offline","tls_spki_pin_sha256":"sha256:v2:` + validPayload + `"}`},
		{"short digest", `{"will":"offline","tls_spki_pin_sha256":"sha256:v1:` + base64.RawURLEncoding.EncodeToString(make([]byte, 31)) + `"}`},
		{"long digest", `{"will":"offline","tls_spki_pin_sha256":"sha256:v1:` + base64.RawURLEncoding.EncodeToString(make([]byte, 33)) + `"}`},
		{"padded base64", `{"will":"offline","tls_spki_pin_sha256":"sha256:v1:` + validPayload + `=="}`},
		{"non canonical trailing bits", `{"will":"offline","tls_spki_pin_sha256":"sha256:v1:` + validPayload[:42] + `B"}`},
		{"oversized value", `{"will":"offline","tls_spki_pin_sha256":"sha256:v1:` + strings.Repeat("A", 1024) + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newControlHarness(t)
			rec := h.beatWithRequest(t, controlTestBeatRequest(t, tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("a beat with %s = %d, want 400 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
			var errorBody struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &errorBody); err != nil {
				t.Fatalf("the refusal body is not JSON: %v (%q)", err, rec.Body.String())
			}
			if errorBody.Error != controlTLSSPKIPinRequiredMessage {
				t.Errorf("a beat with %s returned error %q, want %q", tc.name, errorBody.Error, controlTLSSPKIPinRequiredMessage)
			}
			_, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
			if err != nil {
				t.Fatalf("LiveFor returned an error: %v", err)
			}
			if live {
				t.Errorf("a refused beat with %s still wrote a lease", tc.name)
			}
		})
	}
}

func TestControlTLSSPKIPinOverflowClassification(t *testing.T) {
	t.Run("valid pin with oversized lan_addrs keeps the body limit response", func(t *testing.T) {
		h := newControlHarness(t)
		body := `{"will":"offline","tls_spki_pin_sha256":"` + controlTestTLSSPKIPin + `","lan_addrs":["` +
			strings.Repeat("a", maxControlBodyBytes) + `"]}`
		if len(body) <= maxControlBodyBytes {
			t.Fatalf("test body is %d bytes, want more than %d", len(body), maxControlBodyBytes)
		}

		rec := h.beat(t, body)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("a beat with a valid pin and oversized lan_addrs = %d, want 413 (body %q)", rec.Code, rec.Body.String())
		}
		if got := controlResponseBodyField(t, rec.Body.String(), "error"); got != controlTooLargeMessage {
			t.Errorf("the oversized lan_addrs response error = %q, want %q", got, controlTooLargeMessage)
		}
	})

	t.Run("oversized pin value keeps the pin field response", func(t *testing.T) {
		h := newControlHarness(t)
		body := controlTestPinBody(controlTLSSPKIPinPrefix + strings.Repeat("A", maxControlBodyBytes))
		if len(body) <= maxControlBodyBytes {
			t.Fatalf("test body is %d bytes, want more than %d", len(body), maxControlBodyBytes)
		}

		rec := h.beat(t, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("a beat with an oversized pin value = %d, want 400 (body %q)", rec.Code, rec.Body.String())
		}
		if got := controlResponseBodyField(t, rec.Body.String(), "error"); got != controlTLSSPKIPinRequiredMessage {
			t.Errorf("the oversized pin response error = %q, want %q", got, controlTLSSPKIPinRequiredMessage)
		}
	})
}

func TestControlTLSSPKIPinOmittedIsBackwardCompatible(t *testing.T) {
	h := newControlHarness(t)

	rec := h.beat(t, controlBeatBody(controlWillOffline))
	if rec.Code != http.StatusOK {
		t.Fatalf("an old beat without a pin = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	lease, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live || len(lease.TLSSPKIPin) != 0 {
		t.Errorf("an omitted pin produced lease pin %x and live=%v, want no pin and a live lease", lease.TLSSPKIPin, live)
	}

	rec = h.targets(t, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the relist without a pin = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("the relist body is not JSON: %v", err)
	}
	targets := decoded["targets"].([]any)
	first := targets[0].(map[string]any)
	if _, present := first["tls_spki_pin_sha256"]; present {
		t.Errorf("the relist carries a pin for an old lease: the key must be omitted, not null: %q", rec.Body.String())
	}
}

func TestControlTLSSPKIPinProductionRequiresAuthenticatedHTTPS(t *testing.T) {
	body := controlTestPinBody(controlTestTLSSPKIPin)

	t.Run("direct TLS accepted", func(t *testing.T) {
		h, _ := newControlHarnessLogged(t, controlOverrides{production: true})
		req := controlTestBeatRequest(t, body)
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		rec := h.beatWithRequest(t, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("a pin beat over direct TLS = %d, want 200 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("plaintext refused", func(t *testing.T) {
		h, _ := newControlHarnessLogged(t, controlOverrides{production: true})
		rec := h.beat(t, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a pin beat over plaintext production HTTP = %d, want 400 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("untrusted forwarding header refused", func(t *testing.T) {
		h, _ := newControlHarnessLogged(t, controlOverrides{production: true})
		req := controlTestBeatRequest(t, body)
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := h.beatWithRequest(t, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a pin beat with a spoofed forwarding header = %d, want 400 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("backend TLS with plaintext forwarding metadata refused", func(t *testing.T) {
		h, _ := newControlHarnessLogged(t, controlOverrides{production: true})
		req := controlTestBeatRequest(t, body)
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		req.Header.Set("X-Forwarded-Proto", "http")
		rec := h.beatWithRequest(t, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a pin beat with plaintext forwarding metadata = %d, want 400 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("ambiguous Forwarded metadata refused", func(t *testing.T) {
		h, _ := newControlHarnessLogged(t, controlOverrides{production: true})
		req := controlTestBeatRequest(t, body)
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		req.Header.Set("Forwarded", "proto=https")
		rec := h.beatWithRequest(t, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a pin beat with ambiguous Forwarded metadata = %d, want 400 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("trusted proxy HTTPS accepted", func(t *testing.T) {
		h, _ := newControlHarnessLogged(t, controlOverrides{
			production:     true,
			trustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		})
		req := controlTestBeatRequest(t, body)
		req.RemoteAddr = "192.0.2.10:1234"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := h.beatWithRequest(t, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("a pin beat through a trusted HTTPS proxy = %d, want 200 (body %q)", rec.Code, rec.Body.String())
		}
	})
}

func TestControlTLSSPKIPinProductionRelistRefusesPlaintext(t *testing.T) {
	h, _ := newControlHarnessLogged(t, controlOverrides{production: true})
	req := controlTestBeatRequest(t, controlTestPinBody(controlTestTLSSPKIPin))
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	if rec := h.beatWithRequest(t, req); rec.Code != http.StatusOK {
		t.Fatalf("seeding a pinned lease over TLS = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	rec := h.targets(t, "")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("a pin-bearing production relist over plaintext = %d, want 400 (body %q)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), controlTestTLSSPKIPin) {
		t.Errorf("the insecure relist disclosed the pin: %q", rec.Body.String())
	}
}
