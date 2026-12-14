// The loading machinery: Load, the loader that threads the first failure through the
// parse sequence, and the defaults literal.
//
// Split out of config.go in the commit that grew it past 600 lines, which is
// AGENTS.md's rule rather than a preference. The seam is "reads the environment";
// config.go keeps the shape of the result and config_validate.go keeps the shape of
// one value. load() is the one function that names every variable, so it stays whole
// here rather than being split per key family.

package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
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
		Address:              ":8080",
		Env:                  EnvDev,
		LogLevel:             "info",
		ShutdownTimeout:      10 * time.Second,
		BaseURL:              "http://localhost:8080",
		SMTP:                 SMTP{Port: 587},
		ClaimBurst:           5,
		ClaimInterval:        2 * time.Minute,
		ClaimTimeout:         5 * time.Second,
		DatabaseTimeout:      5 * time.Second,
		LoginBurst:           20,
		LoginInterval:        time.Minute,
		SessionTTL:           24 * time.Hour,
		SessionSweepInterval: time.Hour,
		// A day, not the session sweeper's hour: a pairing code lives for
		// auth.PairingCodeTTL (10 minutes), so an hourly sweep would spend a query
		// an hour deleting rows a deployment mints hourly never has. Daily keeps
		// pairing_codes bounded — the point of the sweep — at a cadence a small
		// control plane can afford. See Config.PairingSweepInterval.
		PairingSweepInterval: 24 * time.Hour,
		// FIVE SECONDS, and it is a LATENCY FLOOR rather than a throughput setting:
		// THIS TICK IS THE ONLY ONE — the queue holds no idle tick of its own, because
		// notify.Queue.Run, which did, was deleted for having no production caller —
		// and a pass that found rows works straight through the batch, so this number
		// is how long a queued notification can wait before the worker even ASKS for
		// it. A send timeout and an attempt budget are constants in internal/notify; a
		// tick is the one number here an operator has a reason to turn, which is
		// retry.go:88-98's ground for exporting RetryAttempts. See
		// Config.NotifyQueueInterval.
		NotifyQueueInterval: 5 * time.Second,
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

	l.field(keyClaimBurst, func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("must be a whole number of attempts")
		}
		if n < 0 {
			return fmt.Errorf("must not be negative, or 0 to disable the budget")
		}
		cfg.ClaimBurst = n
		return nil
	})
	l.field(keyClaimInterval, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 2m or 90s")
		}
		if d < 0 {
			return fmt.Errorf("must not be negative, or 0s to disable the budget")
		}
		// The ceiling is not a tidiness rule: an interval in the top band of the
		// duration range makes the budget deny nothing at all. See
		// maxClaimInterval for the mechanism and for why 365 days and not lower.
		if d > maxClaimInterval {
			return fmt.Errorf("must not exceed %v (an interval that large disables the attempt "+
				"budget instead of slowing it)", maxClaimInterval)
		}
		cfg.ClaimInterval = d
		return nil
	})
	l.field(keyClaimTimeout, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 5s or 1m")
		}
		if d < 0 {
			return fmt.Errorf("must not be negative")
		}
		cfg.ClaimTimeout = d
		return nil
	})
	// LEVER_DATABASE_TIMEOUT is parsed inline like every other duration key in
	// this package: there is no shared duration helper here, and inventing one for
	// this key alone would leave the other four reading differently for no reason.
	// Zero is ACCEPTED, unlike keyShutdownTimeout's, because zero means "set no
	// statement_timeout" and PostgreSQL's own default is unbounded too.
	//
	// THE FLOOR ABOVE ZERO IS THE ONE THING A VALIDATOR HERE MUST DO, and it is the
	// only place the rule can live. PostgreSQL's statement_timeout takes a bare
	// integer of MILLISECONDS, and store.applyStatementTimeout renders it with
	// time.Duration.Milliseconds — which TRUNCATES. So a positive duration below
	// 1ms renders as "0", and PostgreSQL reads statement_timeout = 0 as UNBOUNDED:
	// the operator who typed a bound gets no bound at all, while config.Safe() puts
	// "LEVER_DATABASE_TIMEOUT": "500us" on the boot line as though it were set. The
	// one value that genuinely means "unbounded" is a LITERAL zero, so that is the
	// only positive-less value accepted.
	//
	// The rule sits here rather than as a clamp inside applyStatementTimeout
	// deliberately. A clamp would turn a typed value into a different value at the
	// rendering layer, which is the decision that function's own doc argues against;
	// refusing at the boundary tells the operator their setting was not applied
	// instead of quietly substituting one.
	l.field(keyDatabaseTimeout, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 5s or 30s")
		}
		if d < 0 {
			return fmt.Errorf("must not be negative")
		}
		if d > 0 && d < time.Millisecond {
			return fmt.Errorf("must be at least 1ms, or 0 to leave statements unbounded: " +
				"a sub-millisecond value is stored as a whole number of milliseconds, so " +
				"500us becomes 0 — and PostgreSQL reads statement_timeout = 0 as unbounded, " +
				"so the bound an operator asked for is the one they do not get")
		}
		cfg.DatabaseTimeout = d
		return nil
	})

	// The OIDC front door. The list parsers are in config_oidc.go; these are their
	// registration sites, and they stay here so load() reads as one list of every
	// variable it accepts.
	l.field(keyTrustedProxies, func(v string) error {
		prefixes, err := parseTrustedProxies(keyTrustedProxies, v)
		if err != nil {
			return err
		}
		cfg.TrustedProxies = prefixes
		return nil
	})
	l.field(keyLoginBurst, func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("must be a whole number of login attempts")
		}
		if n < 0 {
			return fmt.Errorf("must not be negative, or 0 to disable the login budget")
		}
		cfg.LoginBurst = n
		return nil
	})
	l.field(keyLoginInterval, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 1m or 90s")
		}
		if d < 0 {
			return fmt.Errorf("must not be negative, or 0s to disable the login budget")
		}
		cfg.LoginInterval = d
		return nil
	})
	l.field(keyOIDCProviders, func(v string) error {
		// A plain-HTTP issuer is only legal in dev, where a local Identity
		// Provider is the normal case. In prod it would mean fetching a
		// discovery document an attacker controls.
		providers, err := parseOIDCProviders(keyOIDCProviders, v, cfg.Env == EnvDev)
		if err != nil {
			return err
		}
		cfg.OIDCProviders = providers
		return nil
	})
	l.field(keySessionTTL, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 24h or 90m")
		}
		// Zero is NOT "off" here, unlike the login budget: sessions has a NOT NULL
		// expires_at, so a zero TTL would mint a session that is already expired --
		// a login loop rather than an error an operator can read.
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.SessionTTL = d
		return nil
	})
	l.field(keySessionSweepInterval, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 1h or 15m")
		}
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.SessionSweepInterval = d
		return nil
	})
	// THE keySessionSweepInterval SHAPE, `d <= 0` rather than the claim-timeout
	// shape's `d < 0`, and the difference is the whole point of the key: zero here
	// means the sweep never runs and pairing_codes grows forever, which is the
	// defect LEVER_PAIRING_SWEEP_INTERVAL exists to close. LEVER_DATABASE_TIMEOUT
	// accepts 0 because zero there means "unbounded statement", a configuration
	// PostgreSQL itself defaults to; zero here means "never", which no deployment
	// wants and no default offers.
	l.field(keyPairingSweepInterval, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 24h or 6h")
		}
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.PairingSweepInterval = d
		return nil
	})

	// LEVER_NOTIFY_QUEUE_INTERVAL — the notification worker's tick, and the ONE knob
	// the queue added. THE keyPairingSweepInterval SHAPE, `d <= 0`, and the reason is
	// the pairing key's rather than the session sweeper's: zero here means the queue
	// NEVER DRAINS, every row sits pending forever, and POST /v1/notifications still
	// answers 202 for a notification nothing will ever send. That is the worst possible
	// reading of a zero, and it is why this key refuses one instead of treating it as
	// "off" the way LEVER_CLAIM_INTERVAL does.
	l.field(keyNotifyQueueInterval, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 5s or 30s")
		}
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.NotifyQueueInterval = d
		return nil
	})

	// THE FOUR CHANNEL CREDENTIALS. They are STRING knobs with no validation at all,
	// and the absence is the argument: a webhook URL is not validated by shape here
	// because its host is PINNED INSIDE internal/notify (discord.go's discordHost,
	// slack.go's slackHost, pushover.go's pushoverHost), so a wrong host is refused at
	// send time with CauseConfig rather than needing a parser in this package. What
	// this package would add is a rule that could drift from the pin, and the pin is
	// the one that has to be right.
	//
	// Pushover needs BOTH halves and neither is checked for completeness here: an
	// empty pair is "this channel is off", which NewPushover's ErrChannelDisabled
	// answer already says and which notify.ChannelConfig.Channels turns into an
	// omitted channel rather than an error.
	l.field(keyDiscordWebhook, func(v string) error {
		cfg.DiscordWebhook = v
		return nil
	})
	l.field(keySlackWebhook, func(v string) error {
		cfg.SlackWebhook = v
		return nil
	})
	l.field(keyPushoverToken, func(v string) error {
		cfg.PushoverToken = v
		return nil
	})
	l.field(keyPushoverUser, func(v string) error {
		cfg.PushoverUser = v
		return nil
	})

	// LEVER_SETTINGS_MASTER_KEY, the at-rest master key. It validates SHAPE ALONE
	// — exactly 32 bytes once decoded — and nothing about whether the key is any
	// good, because nothing in this package could tell: only a Seal or an Open can
	// do that, and both live behind internal/settings.
	//
	// THE ERROR IS BUILT BY HAND AND CARRIES NO VALUE, AND THAT IS THE WHOLE
	// REASON THIS BLOCK IS NOT A ONE-LINER. loader.field's fallback is
	// `&Error{Key: key, Value: value, …}` — it puts the offending value on the
	// error — and Error.Error() renders Value when it is set. So letting this key's
	// validator return a plain error would print the master key into the startup
	// failure, into the journal, and into whatever an operator pasted next to it.
	// Returning a *Error from inside the setter is what opts out: field's
	// errors.As branch then adopts it as-is and Value stays empty.
	// config_oidc.go's provider parser is the in-tree precedent, for the same
	// reason and in the same words ("Deliberately no Value in the error: the group
	// contains a client secret").
	//
	// There is deliberately NO entry in load()'s defaults literal either: a default
	// master key would be a hardcoded secret, which is worse than an unencrypted
	// column. Empty means un-configured — SettingsConfigured() reports that and the
	// route answers 503 — which is the same answer LEVER_DATABASE_URL gets when it
	// is absent.
	l.field(keySettingsMasterKey, func(v string) error {
		if err := validateSettingsMasterKey(v); err != nil {
			return &Error{
				Key:    keySettingsMasterKey,
				Reason: ReasonInvalid,
				Detail: err.Error(),
			}
		}
		cfg.SettingsMasterKey = v
		return nil
	})

	if l.err == nil && cfg.SMTP.Host != "" && cfg.SMTP.From == "" {
		l.err = &Error{Key: keySMTPFrom, Reason: ReasonMissing,
			Detail: "is required when LEVER_SMTP_HOST is set"}
	}

	// The prod-exposure cross-field guard, in the same shape as the SMTP one:
	// assigned only when nothing earlier has already failed, so a per-variable
	// error is never overwritten. It is handed the resolved Config and nothing
	// else — the guard judges the LISTENER, not whether a variable was typed, so
	// there is no provenance to thread through. See config_prod.go for the rule
	// and for what it deliberately does NOT close.
	if l.err == nil {
		if prodErr := checkProdExposure(cfg); prodErr != nil {
			l.err = prodErr
		}
	}

	if l.err != nil {
		return nil, l.err
	}
	return cfg, nil
}
