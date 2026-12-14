package notify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// The fixtures the fake relay and the end-to-end tests are built from: the
// notifier builders that point a notifier at the fake through the in-package
// dialer seam, the dialer doubles, and the self-signed certificate that makes
// lever's STARTTLS branch reachable from a test at all.
//
// It was split out of email_smtp_test.go in the commit that grew that file past
// AGENTS.md's ~600-line tripwire.

// newEmailOver points a notifier at the fake, using the in-package dialer seam.
// The port is carried as a STRING on purpose: config.SMTP.Port is an int, and an
// ephemeral loopback port overflows int32 on a 32-bit build, where
// fmt.Sprint(int32(70000)) would hand net/smtp a port that does not exist. Send
// formats the port with fmt.Sprint whatever its type, so a string here produces
// exactly the same address and keeps the test buildable everywhere.
func newEmailOver(t *testing.T, f *fakeSMTP, username, password string) *Email {
	t.Helper()
	n := NewEmail(config.SMTP{
		Host:     fakeHost,
		From:     "lever@example.com",
		Username: username,
		Password: password,
	})
	n.dialer = &fakeDialer{target: f.listener.Addr().String()}
	return n
}

// newDeadEmail returns a notifier whose dial fails with err, which is the shape
// of a relay that is not there at all.
func newDeadEmail(err error) *Email {
	n := NewEmail(config.SMTP{Host: "smtp.invalid", From: "lever@example.com"})
	n.dialer = &failingDialer{err: err}
	return n
}

// fakeHost is the Host the end-to-end notifiers are configured with. The dialer
// seam replaces the address outright, so it never has to resolve.
//
// It is "localhost" rather than an .invalid name for one reason: a STARTTLS test
// has to present a certificate whose server name matches, and 127.0.0.1 would
// make net/smtp's PlainAuth apply its localhost exemption — which would decide
// the credential question inside the stdlib instead of inside lever's own AUTH
// check, and the check is what this package is under test for. "localhost"
// satisfies the certificate and is NOT the literal PlainAuth exempts.
const fakeHost = "localhost"

// fakeDialer redirects every dial to the fake listener while leaving the
// notifier's own host/port formatting on the path being tested rather than
// bypassing it.
type fakeDialer struct {
	target string
}

// DialContext dials the fake listener instead of the configured address.
func (d *fakeDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	var lc net.Dialer
	return lc.DialContext(ctx, "tcp", d.target)
}

// failingDialer never reaches anything, which is the shape of a dead relay.
type failingDialer struct {
	err error
}

// DialContext returns the configured failure.
func (d *failingDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return nil, d.err
}

// selfSignedCert returns a certificate a test can trust through rootCAs, plus
// the pool that trusts it.
//
// It is a two-level chain — a self-signed CA and a leaf for 127.0.0.1 — because
// crypto/tls will not accept a leaf-only self-signed certificate as its own
// authority for a server-auth handshake: the chain has to terminate in a
// certificate with IsCA set. The generation is sub-millisecond and the shape is
// the one internal/oidc's fixtures use for its own keys.
func selfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	now := time.Now()
	caTmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lever fake relay CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caTmpl, &caTmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}

	leafTmpl := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", fakeHost},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &leafTmpl, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf certificate: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key, Leaf: leaf}, pool
}

// testMessage is the message the end-to-end tests send.
func testMessage() Message {
	return Message{
		To:      "dev@example.com",
		Subject: "Task needs an answer",
		Body:    "Should I use chi or stdlib?",
		Kind:    KindQuestion,
	}
}
