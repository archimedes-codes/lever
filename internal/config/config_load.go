// The loading machinery: Load, the loader that threads the first failure through the
// parse sequence, and the defaults literal.
//
// Split out of config.go in the commit that grew it past 600 lines, which is
// AGENTS.md's rule rather than a preference. The seam is "reads the environment";
// config.go keeps the shape of the result and config_validate.go keeps the shape of
// one value. load() is the one function that names every variable, so it stays whole
// here rather than being split per key family. SMTP is the exception: its helpers
// registerSMTPTextSettings and registerSMTPPortSetting live in config_smtp.go and run
// at the same points in load(). All other registrations, keyAddress through
// keyStorageStatInterval, stay inline.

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
		// retry.go:123-135's ground for exporting RetryAttempts. See
		// Config.NotifyQueueInterval.
		NotifyQueueInterval: 5 * time.Second,
		// PRESENCE, AND THE 45 IS NOT A ROUND NUMBER. The Target beats every 30s, and
		// a lease that lives exactly one beat is evicted by the first one the network
		// loses -- which a Controller reads as a Target that keeps dropping off and
		// coming back rather than as one missed beat. The figure is MQTT's, which
		// expires a session after 1.5x its keepalive: 30s x 1.5 = 45s, so one missed
		// beat survives and the second still evicts inside 45s. If this ever changes,
		// the reason is a measurement, and the pair of numbers (TTL, beat) has to move
		// together.
		//
		// THIS VALUE IS HANDED TO presence.Registry.Beat AS AN ARGUMENT rather than
		// read from a package constant, because internal/presence is a leaf and
		// imports nothing of ours. The plumbing is cfg.PresenceTTL →
		// server.ControlDeps.PresenceTTL (cmd/lever's buildControlDeps) → the beat
		// handler's Beat call, so a deployment that sets 5m gets a 5m lease rather
		// than the 45s this line holds.
		// The eight keys above form one run between two comments, so gofmt aligns all
		// of it to SessionSweepInterval's 20 characters, and each of the four
		// remote-control keys below is preceded by its own comment -- gofmt breaks a
		// run at a comment -- so none of them belongs to that run at all: each is a
		// run of one, and the column stops here rather than twenty-odd existing lines
		// moving to make room for the 22-character ControlRecheckInterval.
		PresenceTTL: 45 * time.Second,
		// HALF THE TTL, which is the figure internal/presence USED to derive for
		// itself (sweepInterval, ttl/2 capped) -- the derivation that made this key
		// dead, and the reason the value is its own key at all. It is read now:
		// cmd/lever's runPresenceSweeper drives the exported (*Memory).Sweep at this
		// period, and the deriving method is deleted. Kept independent of the TTL
		// above on purpose -- see Config.PresenceSweepInterval.
		PresenceSweepInterval: 15 * time.Second,
		// THE SAME 30s AS THE BEAT, WHICH ADR 0012 CALLS "A COINCIDENCE OF SHAPE
		// RATHER THAN A RULE": one bounds how long a lease survives a silent Target,
		// this one how long a revoked credential keeps a held stream open. It is also
		// the figure internal/server's ControlDeps.RecheckInterval falls back to for a
		// zero duration -- which load() refuses, so the fallback is for a hand-built
		// Config and never for an operator's environment.
		ControlRecheckInterval: 30 * time.Second,
		// TEN COMMANDS, and it is hardware-shaped rather than measured: a Controller
		// drives one Target, not a fleet. Zero disables the control command limiter,
		// matching a zero ClaimBurst or LoginBurst.
		ControlCommandBurst: 10,
		// ONE MINUTE, the refill period of the control command budget. It is the
		// AttemptBudget.Interval half of the pair (Burst, Window): ten commands at
		// once, then one per minute. Zero is refused by the loader because it would
		// disable the budget, which is the fail-open reading the control surface
		// cannot afford. See config_load_control.go for the key and its registration.
		ControlCommandWindow: defaultControlCommandWindow,
		// AN HOUR, AND IT IS THE TABLE SWEEPER'S CADENCE AND NOT THE IN-MEMORY ONE'S. The
		// two subjects in this file are 15s (a presence lease, which goes stale in seconds)
		// and 5s (an outbox tick, which is a latency floor), while the two TABLE sweeps are
		// 1h and 24h. A table's byte count moves over hours, so the tripwire that reports it
		// probes on the hour: the difference is the SUBJECT and not a preference for a
		// round number. One probe is capped at storageStatTimeout (2s) in cmd/lever whatever
		// this is, so a slow catalog cannot stretch this period into a hang -- see
		// Config.StorageStatInterval.
		StorageStatInterval: 1 * time.Hour,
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
		if err := ValidateDatabaseURL(v); err != nil {
			// The URL is a secret: drop the value before it can ride into
			// Error.Value, which Error() renders as "(got %q)".
			return &Error{Key: keyDatabaseURL, Reason: ReasonInvalid, Detail: err.Error()}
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
	registerSMTPTextSettings(l, cfg)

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

	registerSMTPPortSetting(l, cfg)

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
	// LEVER_DATABASE_TIMEOUT's rule lives in ParseDatabaseTimeout
	// (config_database.go), shared with `lever rewrap`'s -new-key-supplied
	// branch: a helper was NOT invented for this key alone — the other duration
	// keys have no caller outside this package, so nothing is shared with them.
	// Zero is ACCEPTED, unlike keyShutdownTimeout's, because zero means "set no
	// statement_timeout" and PostgreSQL's own default is unbounded too.
	//
	// THE FLOOR ABOVE ZERO IS THE ONE THING THE VALIDATOR MUST DO, and it lives
	// in ParseDatabaseTimeout (config_database.go), the single implementation
	// config_load.go and `lever rewrap`'s -new-key-supplied branch both call.
	// PostgreSQL's statement_timeout takes a bare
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
		d, err := ParseDatabaseTimeout(v)
		if err != nil {
			return err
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

	// PRESENCE AND THE CONTROL KNOBS, the four ADR 0012 adds. THE FIRST THREE ARE
	// THE keyPairingSweepInterval SHAPE, `d <= 0` rather than the claim-interval
	// shape's `d < 0`, and for each the reason is the sweep key's: a lease TTL of zero
	// makes every lease expire the instant it is written (an empty presence list while
	// the Target is connected), a zero sweep means the registry is swept never while
	// leases are being written to it -- which fails STALE rather than closed -- and a
	// zero re-check interval means a revoked device keeps its held stream open forever,
	// the fail-open reading ADR 0012 argues against three times. Only the fourth
	// accepts a zero, and it accepts it for the reason ClaimBurst does: zero disables
	// the limiter.
	//
	// THE VALIDATION SITS HERE AND NEVER AT THE READ SITE, which is the rule the
	// existing durations already follow: the loader refuses a value lever cannot use,
	// and the consumer's own fallback (server's ControlDeps.RecheckInterval reading a
	// zero as 30s) is for a hand-built Config and not a second opinion about an
	// operator's environment.
	l.field(keyPresenceTTL, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 45s or 1m")
		}
		// Zero is NOT "off" here, and the reading it would get is the opposite of an
		// off switch: presence.Registry.Beat computes ExpiresAt from the TTL it is
		// handed, so a zero TTL is a lease that has already expired and a Controller
		// sees an empty presence list with a Target connected.
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.PresenceTTL = d
		return nil
	})
	// LEVER_PRESENCE_SWEEP_INTERVAL. THE SAME SHAPE AND THE SAME ANSWER TO ZERO, with
	// the fact a reader has to be told stated in the PRESENT TENSE rather than as a
	// pending reconciliation: this value IS the period the registry ticks at, because
	// cmd/lever's runPresenceSweeper drives the exported (*Memory).Sweep at it. The
	// package used to derive its own period from the TTL as ttl/2 capped in
	// Memory.Run, which is what made this key parsed-and-rendered-but-unread; that
	// method and its helper are deleted, so there is no second derivation left to
	// disagree with this one. The two keys stay independent -- config's own tests pin
	// that setting one leaves the other alone.
	l.field(keyPresenceSweepInterval, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 15s or 1m")
		}
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.PresenceSweepInterval = d
		return nil
	})
	l.field(keyControlRecheckInterval, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 30s or 1m")
		}
		// Zero is refused HERE and means 30s DOWNSTREAM. internal/server's
		// ControlDeps.RecheckInterval reads a zero duration as "use 30s", which is
		// right for a hand-built Config and wrong for an operator's environment:
		// someone who typed zero meant "never re-check", and that is the one value
		// this feature must not accept silently.
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.ControlRecheckInterval = d
		return nil
	})
	// LEVER_CONTROL_COMMAND_BURST, and it is the int knob: the claim and login bursts'
	// shape exactly, zero accepted as "disabled" and a negative refused as a typo.
	//
	// ZERO IS SAFE TO ACCEPT BECAUSE OF WHERE THE DECISION IS MADE: ratelimit.New
	// decides its own disabled case (Burst <= 0 || Interval <= 0 permits everything)
	// rather than delegating to rate.Every(0), which is Inf, and rate.Limiter's
	// reserveN returns ok = true for any n under an Inf limit. So a zero that reached
	// the library as an interval would mean "as fast as possible" rather than "no
	// limit" -- precisely the failure that package exists to prevent -- and this key
	// offers zero only because the read site can say what it means.
	l.field(keyControlCommandBurst, func(v string) error {
		n, err := parseControlCommandBurst(v)
		if err != nil {
			return err
		}
		cfg.ControlCommandBurst = n
		return nil
	})

	// LEVER_CONTROL_COMMAND_WINDOW, the refill period of the control command
	// budget. It is registered through config_load_control.go's
	// registerControlCommandWindow, which keeps the control family's new key
	// beside its own constant and default rather than in the middle of this
	// general loader. Zero is refused: a zero interval would disable the budget,
	// which is the fail-open reading the control surface cannot afford.
	registerControlCommandWindow(l, cfg)

	// LEVER_STORAGE_STAT_INTERVAL — the storage tripwire's probe period. THE
	// keyPairingSweepInterval SHAPE, `d <= 0` and NOT the claim-interval shape's `d < 0`,
	// and the reason is the sweep key's: zero here means the table is never measured, which
	// is the one thing an operator who set this key did not want. The in-memory knobs refuse
	// zero for their own reasons (a registry that never sweeps fails STALE) and the budgets
	// accept it because zero DISABLES a budget; this key is neither, because there is no
	// limit to turn off -- the probe changes nothing and gates nothing.
	//
	// A HAND-BUILT Config MAY STILL CARRY THE ZERO, and its consumer answers it rather than
	// panicking: runStorageStatLoop's zero-interval branch waits on ctx instead of building
	// a ticker (time.NewTicker(0) PANICS) and probes once on the way out. That is a
	// different case from a value an operator typed, which is why the loader refuses it here
	// and the fallback lives in the consumer.
	l.field(keyStorageStatInterval, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 1h or 15m")
		}
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.StorageStatInterval = d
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

	// The database-leg TLS guard, same shape again and AFTER the prod-exposure
	// guard, so the operator is told about the listener first: a boot that
	// cannot start is one refusal at a time. Read from here rather than from
	// l.field(keyDatabaseURL) because the rule needs cfg.Env, and the Env
	// setter (l.field(keyEnv, ...)) is registered after LEVER_DATABASE_URL's own
	// setter in this function — so a setter would read the default
	// EnvDev and make every prod URL look like dev's.
	if l.err == nil {
		if tlsErr := checkDatabaseTLS(cfg); tlsErr != nil {
			l.err = tlsErr
		}
	}

	if l.err != nil {
		return nil, l.err
	}
	return cfg, nil
}
