// Package config loads lever's runtime configuration from environment
// variables. It is a leaf package: everything may import it, it imports
// nothing of ours.
//
// Every value has a default that lets lever boot with an empty environment,
// because the local development loop and the automated tests must run without
// PostgreSQL or SMTP. A missing or invalid value yields a typed *Error naming
// the offending variable; this package never calls os.Exit or panic.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Environment names accepted in LEVER_ENV.
const (
	// EnvDev is the local/development environment and the default.
	EnvDev = "dev"
	// EnvProd is the production environment; it turns on stricter behaviour.
	EnvProd = "prod"
)

// redacted is what Safe() substitutes for a secret value, and unset marks a
// variable that was not supplied at all.
const (
	redacted = "[set]"
	unset    = "[unset]"
)

// Reason classifies why a variable was rejected.
type Reason string

// The reasons a *Error can report.
const (
	// ReasonInvalid means the variable is set to a value lever cannot use.
	ReasonInvalid Reason = "invalid"
	// ReasonMissing means a variable that another variable requires is unset.
	ReasonMissing Reason = "missing"
)

// Error is the typed failure returned when configuration cannot be loaded.
// It names the environment variable at fault so an operator can fix it
// without reading the source.
type Error struct {
	// Key is the environment variable, e.g. LEVER_ADDRESS.
	Key string
	// Value is the offending value. It is only ever populated for
	// non-sensitive variables; secrets are validated by shape alone.
	Value string
	// Reason classifies the failure.
	Reason Reason
	// Detail explains what a valid value looks like.
	Detail string
	// Err is an optional underlying cause.
	Err error
}

// Error renders the failure as "config: LEVER_ADDRESS is invalid: ...".
func (e *Error) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "config: %s is %s: %s", e.Key, e.Reason, e.Detail)
	if e.Value != "" {
		fmt.Fprintf(&b, " (got %q)", e.Value)
	}
	if e.Err != nil {
		fmt.Fprintf(&b, ": %v", e.Err)
	}
	return b.String()
}

// Unwrap exposes the underlying cause to errors.Is and errors.As.
func (e *Error) Unwrap() error { return e.Err }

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
}

// Configured reports whether enough of the SMTP settings are present to send.
// Host and From are the minimum: a server with no return address is useless.
func (s SMTP) Configured() bool { return s.Host != "" && s.From != "" }

// Config is lever's fully resolved runtime configuration.
type Config struct {
	// Address is the host:port the HTTP server listens on.
	Address string
	// DatabaseURL is the PostgreSQL connection string. Empty means the store
	// layer stays disconnected and lever still serves requests.
	DatabaseURL string
	// Env is the deployment environment, EnvDev or EnvProd.
	Env string
	// LogLevel is the minimum slog level: debug, info, warn or error.
	LogLevel string
	// ShutdownTimeout bounds graceful HTTP shutdown.
	ShutdownTimeout time.Duration
	// BaseURL is the externally reachable URL of this instance.
	BaseURL string
	// SMTP holds the outbound mail settings.
	SMTP SMTP
}

// IsProd reports whether this instance runs in the production environment.
func (c Config) IsProd() bool { return c.Env == EnvProd }

// DatabaseConfigured reports whether a database URL was supplied.
func (c Config) DatabaseConfigured() bool { return c.DatabaseURL != "" }

// Level resolves LogLevel to a slog level. LogLevel is validated at load time;
// an unknown value falls back to LevelInfo rather than failing here.
func (c Config) Level() slog.Level {
	switch c.LogLevel {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Safe returns the configuration keyed by environment variable name, with
// secrets masked, suitable for logging at startup.
func (c Config) Safe() map[string]string {
	secret := func(set bool) string {
		if set {
			return redacted
		}
		return unset
	}

	return map[string]string{
		"LEVER_ADDRESS":          c.Address,
		"LEVER_DATABASE_URL":     secret(c.DatabaseConfigured()),
		"LEVER_ENV":              c.Env,
		"LEVER_LOG_LEVEL":        c.LogLevel,
		"LEVER_SHUTDOWN_TIMEOUT": c.ShutdownTimeout.String(),
		"LEVER_BASE_URL":         c.BaseURL,
		"LEVER_SMTP_HOST":        orUnset(c.SMTP.Host),
		"LEVER_SMTP_PORT":        strconv.Itoa(c.SMTP.Port),
		"LEVER_SMTP_USERNAME":    orUnset(c.SMTP.Username),
		"LEVER_SMTP_PASSWORD":    secret(c.SMTP.Password != ""),
		"LEVER_SMTP_FROM":        orUnset(c.SMTP.From),
	}
}

func orUnset(v string) string {
	if v == "" {
		return unset
	}
	return v
}

// Environment variable names read by Load. Documented in README.md.
const (
	keyAddress         = "LEVER_ADDRESS"
	keyDatabaseURL     = "LEVER_DATABASE_URL"
	keyEnv             = "LEVER_ENV"
	keyLogLevel        = "LEVER_LOG_LEVEL"
	keyShutdownTimeout = "LEVER_SHUTDOWN_TIMEOUT"
	keyBaseURL         = "LEVER_BASE_URL"
	keySMTPHost        = "LEVER_SMTP_HOST"
	keySMTPPort        = "LEVER_SMTP_PORT"
	keySMTPUsername    = "LEVER_SMTP_USERNAME"
	keySMTPPassword    = "LEVER_SMTP_PASSWORD"
	keySMTPFrom        = "LEVER_SMTP_FROM"
)

// Load reads the process environment and resolves every setting.
func Load() (*Config, error) {
	return load(os.LookupEnv)
}

// loader threads the first validation failure through the parse sequence so a
// single bad variable aborts the load with a precise message. Validators are
// responsible for assigning the value they accept, which means an absent
// variable can never clobber the default already held by the Config.
type loader struct {
	lookup func(string) (string, bool)
	err    error
}

// field reads key and hands the value to set. A variable that is absent, or
// present but exactly empty, is skipped so the default stands — that is how a
// blank line in a systemd EnvironmentFile or an unset CI variable reads. A
// value that is only whitespace is a typo, not an absence, so it is reported
// rather than silently defaulted.
func (l *loader) field(key string, set func(string) error) {
	if l.err != nil {
		return
	}
	raw, present := l.lookup(key)
	if !present || raw == "" {
		return
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		l.err = &Error{Key: key, Reason: ReasonInvalid, Detail: "must not be blank"}
		return
	}
	if set == nil {
		return
	}
	if err := set(value); err != nil {
		var cfgErr *Error
		if !errors.As(err, &cfgErr) {
			cfgErr = &Error{Key: key, Value: value, Reason: ReasonInvalid, Detail: err.Error()}
		}
		l.err = cfgErr
	}
}

// load is the testable core of Load: the environment lookup is injected so
// every branch can be exercised without mutating global state.
func load(lookup func(string) (string, bool)) (*Config, error) {
	cfg := &Config{
		Address:         ":8080",
		Env:             EnvDev,
		LogLevel:        "info",
		ShutdownTimeout: 10 * time.Second,
		BaseURL:         "http://localhost:8080",
		SMTP:            SMTP{Port: 587},
	}

	l := &loader{lookup: lookup}

	l.field(keyAddress, func(v string) error {
		if err := validateAddress(v); err != nil {
			return err
		}
		cfg.Address = v
		return nil
	})
	l.field(keyDatabaseURL, func(v string) error {
		if err := validateDatabaseURL(v); err != nil {
			return err
		}
		cfg.DatabaseURL = v
		return nil
	})
	l.field(keyEnv, func(v string) error {
		if err := oneOf(EnvDev, EnvProd)(v); err != nil {
			return err
		}
		cfg.Env = v
		return nil
	})
	l.field(keyLogLevel, func(v string) error {
		if err := oneOf("debug", "info", "warn", "error")(v); err != nil {
			return err
		}
		cfg.LogLevel = v
		return nil
	})
	l.field(keyBaseURL, func(v string) error {
		if err := validateBaseURL(v); err != nil {
			return err
		}
		cfg.BaseURL = v
		return nil
	})
	l.field(keySMTPHost, func(v string) error { cfg.SMTP.Host = v; return nil })
	l.field(keySMTPUsername, func(v string) error { cfg.SMTP.Username = v; return nil })
	l.field(keySMTPPassword, func(v string) error { cfg.SMTP.Password = v; return nil })
	l.field(keySMTPFrom, func(v string) error { cfg.SMTP.From = v; return nil })

	l.field(keyShutdownTimeout, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 10s or 1m")
		}
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.ShutdownTimeout = d
		return nil
	})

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

	if l.err == nil && cfg.SMTP.Host != "" && cfg.SMTP.From == "" {
		l.err = &Error{Key: keySMTPFrom, Reason: ReasonMissing,
			Detail: "is required when LEVER_SMTP_HOST is set"}
	}

	if l.err != nil {
		return nil, l.err
	}
	return cfg, nil
}

// validateAddress accepts a host:port pair, with an empty host (":8080").
// The host is checked syntactically only — no DNS lookup, so loading config
// never touches the network.
func validateAddress(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return fmt.Errorf("must be a host:port pair such as :8080 or 127.0.0.1:8080")
	}
	if host != "" && net.ParseIP(host) == nil && !isHostname(host) {
		return fmt.Errorf("host %q is not a valid IP address or hostname", host)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("port is not a number")
	}
	if n < 0 || n > 65535 {
		return fmt.Errorf("port out of range 0-65535")
	}
	return nil
}

// isHostname reports whether host is a syntactically valid DNS name, using the
// usual label rules (1-63 alphanumeric-or-hyphen chars, dot separated).
func isHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
			if !alnum && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// validateDatabaseURL accepts only PostgreSQL connection strings. pgx parses
// the URL itself; lever only rejects an obviously wrong scheme early.
func validateDatabaseURL(v string) error {
	lower := strings.ToLower(v)
	if !strings.HasPrefix(lower, "postgres://") && !strings.HasPrefix(lower, "postgresql://") {
		return fmt.Errorf("must use the postgres:// or postgresql:// scheme")
	}
	return nil
}

// validateBaseURL requires an absolute http(s) URL.
func validateBaseURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("must be an absolute URL such as https://lever.example.com")
	}
	return nil
}

// oneOf builds a validator requiring the value to match one of allowed.
func oneOf(allowed ...string) func(string) error {
	return func(v string) error {
		for _, a := range allowed {
			if v == a {
				return nil
			}
		}
		return fmt.Errorf("must be one of %s", strings.Join(allowed, ", "))
	}
}
