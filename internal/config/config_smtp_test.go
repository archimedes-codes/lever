// Tests for the SMTP configuration group: the CA bundle loader, the loader
// registrations, and the Safe() entries. The PEM fixtures are generated inline
// with crypto/x509 rather than checked in as repo testdata, because a
// certificate is only useful as a trust anchor and a static one would rot.

package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeTestCAPEM generates a self-signed certificate and writes it as a PEM
// file inside t.TempDir(), returning the path. The certificate is valid for
// AppendCertsFromPEM, which is all this group needs.
func writeTestCAPEM(t *testing.T) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lever-test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}
	return path
}

func TestLoadSMTPCAPoolValidPEM(t *testing.T) {
	path := writeTestCAPEM(t)

	pool, err := loadSMTPCAPool(path)
	if err != nil {
		t.Fatalf("loadSMTPCAPool(%q) returned an error: %v", path, err)
	}
	if pool == nil {
		t.Fatal("loadSMTPCAPool returned a nil pool for a valid PEM file")
	}
}

func TestLoadSMTPCAPoolEmptyPath(t *testing.T) {
	pool, err := loadSMTPCAPool("")
	if err != nil {
		t.Fatalf("loadSMTPCAPool(\"\") returned an error: %v", err)
	}
	if pool != nil {
		t.Error("loadSMTPCAPool(\"\") returned a non-nil pool, want nil (host roots)")
	}
}

func TestLoadSMTPCAPoolMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.pem")

	_, err := loadSMTPCAPool(path)
	if err == nil {
		t.Fatal("loadSMTPCAPool with a missing file returned nil error, want one")
	}
}

func TestLoadSMTPCAPoolPEMWithoutCertificates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-cert.pem")
	if err := os.WriteFile(path, []byte("-----BEGIN PRIVATE KEY-----\nnot a cert\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}

	_, err := loadSMTPCAPool(path)
	if err == nil {
		t.Fatal("loadSMTPCAPool with a PEM that has no certificate returned nil error, want one")
	}
}

// TestLoadReadsSMTPVariables is the SMTP-specific counterpart to the general
// TestLoadReadsEveryVariable table in config_test.go, which now focuses on
// non-SMTP variables. It covers every SMTP key including the new CA file.
func TestLoadReadsSMTPVariables(t *testing.T) {
	caPath := writeTestCAPEM(t)

	env := map[string]string{
		"LEVER_SMTP_HOST":     "smtp.example.com",
		"LEVER_SMTP_PORT":     "2525",
		"LEVER_SMTP_USERNAME": "apikey",
		"LEVER_SMTP_PASSWORD": "hunter2",
		"LEVER_SMTP_FROM":     "lever@example.com",
		"LEVER_SMTP_CA_FILE":  caPath,
	}

	cfg, err := load(fakeEnv(env))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	checks := []struct {
		name string
		got  any
		want any
	}{
		{"SMTP.Host", cfg.SMTP.Host, "smtp.example.com"},
		{"SMTP.Port", cfg.SMTP.Port, 2525},
		{"SMTP.Username", cfg.SMTP.Username, "apikey"},
		{"SMTP.Password", cfg.SMTP.Password, "hunter2"},
		{"SMTP.From", cfg.SMTP.From, "lever@example.com"},
		{"SMTP.CAFile", cfg.SMTP.CAFile, caPath},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if cfg.SMTP.CACertPool == nil {
		t.Error("SMTP.CACertPool = nil with a valid CA file set, want non-nil")
	}
	if !cfg.SMTP.Configured() {
		t.Error("SMTP.Configured() = false with host and from set, want true")
	}
}

// TestLoadSMTPEmptyCAFilePreservesHostRoots proves that an unset CA file
// leaves CACertPool nil, meaning the host root set is used.
func TestLoadSMTPEmptyCAFilePreservesHostRoots(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_SMTP_HOST": "smtp.example.com",
		"LEVER_SMTP_FROM": "lever@example.com",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.SMTP.CACertPool != nil {
		t.Error("SMTP.CACertPool = non-nil with no LEVER_SMTP_CA_FILE set, want nil (host roots)")
	}
	if cfg.SMTP.CAFile != "" {
		t.Errorf("SMTP.CAFile = %q, want empty", cfg.SMTP.CAFile)
	}
}

// TestSMTPConfigured is moved here from config_test.go because it tests the
// SMTP struct, which now lives in config_smtp.go.
func TestSMTPConfigured(t *testing.T) {
	tests := []struct {
		name string
		smtp SMTP
		want bool
	}{
		{"nothing set", SMTP{}, false},
		{"host only", SMTP{Host: "smtp.example.com"}, false},
		{"from only", SMTP{From: "lever@example.com"}, false},
		{"host and from", SMTP{Host: "smtp.example.com", From: "lever@example.com"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.smtp.Configured(); got != tc.want {
				t.Errorf("Configured() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSMTPSafeRendersTheCAMode proves Safe() renders the CA path at its real
// value (it names a file, not its contents) and masks credentials and sender
// identity, which logStartup prints at Info on every boot.
func TestSMTPSafeRendersTheCAMode(t *testing.T) {
	caPath := writeTestCAPEM(t)

	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_SMTP_HOST":     "smtp.example.com",
		"LEVER_SMTP_USERNAME": "smtp-user",
		"LEVER_SMTP_FROM":     "lever@example.com",
		"LEVER_SMTP_PASSWORD": "smtp-password",
		"LEVER_SMTP_CA_FILE":  caPath,
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	if safe["LEVER_SMTP_CA_FILE"] != caPath {
		t.Errorf("Safe()[LEVER_SMTP_CA_FILE] = %q, want %q (the path, not the contents)",
			safe["LEVER_SMTP_CA_FILE"], caPath)
	}
	if safe["LEVER_SMTP_PASSWORD"] != redacted {
		t.Errorf("Safe()[LEVER_SMTP_PASSWORD] = %q, want %q", safe["LEVER_SMTP_PASSWORD"], redacted)
	}
	for _, key := range []string{"LEVER_SMTP_USERNAME", "LEVER_SMTP_FROM"} {
		if safe[key] != redacted {
			t.Errorf("Safe()[%s] = %q, want %q", key, safe[key], redacted)
		}
	}
	if safe["LEVER_SMTP_HOST"] != "smtp.example.com" {
		t.Errorf("Safe()[LEVER_SMTP_HOST] = %q, want the non-secret host", safe["LEVER_SMTP_HOST"])
	}
	for key, val := range safe {
		for _, value := range []string{"smtp-password", "smtp-user", "lever@example.com"} {
			if strings.Contains(val, value) {
				t.Errorf("Safe()[%q] = %q leaks the SMTP value %q", key, val, value)
			}
		}
	}
}

// TestSMTPSafeUnsetCARendersUnset proves the CA file renders [unset] when
// no bundle is configured.
func TestSMTPSafeUnsetCARendersUnset(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if got := cfg.Safe()["LEVER_SMTP_CA_FILE"]; got != unset {
		t.Errorf("Safe()[LEVER_SMTP_CA_FILE] = %q with an empty environment, want %q", got, unset)
	}
	for _, key := range []string{"LEVER_SMTP_USERNAME", "LEVER_SMTP_FROM"} {
		if got := cfg.Safe()[key]; got != unset {
			t.Errorf("Safe()[%s] = %q with an empty environment, want %q", key, got, unset)
		}
	}
}
