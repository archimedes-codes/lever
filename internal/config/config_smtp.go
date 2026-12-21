// The SMTP outbound-mail configuration group: the SMTP struct and its
// Configured guard, the environment key constants, the loader registrations,
// and the Safe() entries.
//
// This file exists because config.go and config_load.go were at AGENTS.md's
// 600-line tripwire; the SMTP group moved here in the same commit that grew
// LEVER_SMTP_CA_FILE, which is the rule rather than a preference. The group
// is one subject: every declaration here belongs to outbound mail.

package config

import (
	"crypto/x509"
	"fmt"
	"os"
	"strconv"
)

// SMTP holds the outbound mail settings. All fields are optional at this
// stage: with no host configured the server uses the log notifier instead, and
// the email notifier reports ErrNotConfigured rather than pretending to send.
type SMTP struct {
	// Host is the SMTP server hostname.
	Host string
	// Port is the SMTP server port (default 587).
	Port int
	// Username is the SMTP auth username, if the server requires auth.
	Username string
	// Password is the SMTP auth secret. Never logged.
	Password string
	// From is the envelope and header From address.
	From string
	// CAFile is the path to a PEM bundle of trust anchors for STARTTLS verification.
	CAFile string
	// CACertPool is the parsed trust anchors. Nil means the host root set.
	CACertPool *x509.CertPool
}

// Configured reports whether enough of the SMTP settings are present to send.
// Host and From are the minimum: a server with no return address is useless.
func (s SMTP) Configured() bool { return s.Host != "" && s.From != "" }

// Environment variable names for the SMTP group. Documented in README.md.
const (
	keySMTPHost     = "LEVER_SMTP_HOST"
	keySMTPPort     = "LEVER_SMTP_PORT"
	keySMTPUsername = "LEVER_SMTP_USERNAME"
	keySMTPPassword = "LEVER_SMTP_PASSWORD"
	keySMTPFrom     = "LEVER_SMTP_FROM"
	// keySMTPCAFile names one PEM bundle of trust anchors for STARTTLS. It
	// replaces rather than merges with the host root set: empty/unset means
	// host roots, and a set path must contain at least one PEM certificate.
	keySMTPCAFile = "LEVER_SMTP_CA_FILE"
)

// loadSMTPCAPool reads the PEM bundle at path into a fresh certificate pool.
// An empty path returns (nil, nil), meaning the host root set. A supplied
// bundle REPLACES the host roots rather than merging with them: the pool is
// x509.NewCertPool, not SystemCertPool. An unreadable file or one with no
// PEM certificate is an error, because a bundle that parsed to zero anchors
// would silently trust nothing.
func loadSMTPCAPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no PEM certificate found in CA bundle")
	}
	return pool, nil
}

// registerSMTPTextSettings registers the simple string SMTP setters. The
// CA file is registered beside them because its setter assigns both CAFile
// and the parsed pool; loader.field attaches the key to any error the
// setter returns.
func registerSMTPTextSettings(l *loader, cfg *Config) {
	l.field(keySMTPHost, func(v string) error { cfg.SMTP.Host = v; return nil })
	l.field(keySMTPUsername, func(v string) error { cfg.SMTP.Username = v; return nil })
	l.field(keySMTPPassword, func(v string) error { cfg.SMTP.Password = v; return nil })
	l.field(keySMTPFrom, func(v string) error { cfg.SMTP.From = v; return nil })
	l.field(keySMTPCAFile, func(v string) error {
		pool, err := loadSMTPCAPool(v)
		if err != nil {
			return err
		}
		cfg.SMTP.CAFile = v
		cfg.SMTP.CACertPool = pool
		return nil
	})
}

// registerSMTPPortSetting registers the SMTP port setter, kept separate from
// the text settings so the first-error ordering around ShutdownTimeout in
// load() is preserved exactly.
func registerSMTPPortSetting(l *loader, cfg *Config) {
	l.field(keySMTPPort, func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("must be a number")
		}
		if n < 1 || n > 65535 {
			return fmt.Errorf("must be between 1 and 65535")
		}
		cfg.SMTP.Port = n
		return nil
	})
}

// secret renders whether a value is set as the masked marker, for Safe().
// It is package-level so every family's Safe() entries share one spelling.
func secret(set bool) string {
	if set {
		return redacted
	}
	return unset
}

// smtpSafe returns the Safe() entries for the SMTP group. The CA path is not
// a secret — it names a file, not its contents — so it renders at its real
// value. The password, username, and envelope sender are masked through the
// package-level secret helper: the startup log prints this map at Info on every
// boot, and neither an authentication identity nor a sender address belongs in
// it.
func (c Config) smtpSafe() map[string]string {
	return map[string]string{
		keySMTPHost:     orUnset(c.SMTP.Host),
		keySMTPPort:     strconv.Itoa(c.SMTP.Port),
		keySMTPUsername: secret(c.SMTP.Username != ""),
		keySMTPPassword: secret(c.SMTP.Password != ""),
		keySMTPFrom:     secret(c.SMTP.From != ""),
		keySMTPCAFile:   orUnset(c.SMTP.CAFile),
	}
}
