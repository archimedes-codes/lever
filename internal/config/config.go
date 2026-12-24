// Package config loads lever's runtime configuration from environment
// variables. It is a leaf package: everything may import it, it imports
// nothing of ours.
//
// Every value has a default that lets lever boot with an empty environment,
// because the local development loop and the automated tests must run without
// PostgreSQL or SMTP. A missing or invalid value yields a typed *Error naming
// the offending variable; this package never calls os.Exit or panic.
//
// The value validators live in config_validate.go and the loader in config_load.go,
// both split out of this file in the commit that grew it past 600 lines, which is
// AGENTS.md's rule rather than a preference: "a file you are about to grow past
// ~600 lines is split in the same commit that grows it." The SMTP group — struct,
// key constants, loader registrations, and Safe() entries — lives in
// config_smtp.go for the same reason. What stays here is what has
// to be read as one unit -- the Config struct and its accessors, Safe(), and every
// non-SMTP key constant Load reads.
package config

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Environment names accepted in LEVER_ENV.
const (
	// EnvDev is the local/development environment and the default.
	EnvDev = "dev"
	// EnvProd is the production environment. It turns on stricter behaviour,
	// and the behaviour is named rather than promised: checkProdExposure
	// (config_prod.go) refuses a prod instance whose clients are directed to a
	// plaintext (non-https) LEVER_BASE_URL while no proxy is declared in
	// LEVER_TRUSTED_PROXIES and the LEVER_ADDRESS listener is not loopback —
	// the composition in which device tokens would cross the network in clear
	// text on a listener anything off-host can reach. Every other dev default
	// (and the documented quickstart, which boots on EnvDev) is unaffected.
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

// AttemptBudget is the per-address attempt budget the rate limiter enforces, and
// is the whole budget internal/ratelimit sees: the limiter needs the two bucket
// parameters and nothing from the rest of the configuration. A zero Burst or a
// zero Interval means no budget at all, matching how an empty DatabaseURL means no
// store.
//
// IT WAS PairingBudget UNTIL THE WEBSITE CARD RENAMED IT, and the rename is the
// point rather than a tidy-up: the type is generic — two bucket parameters and no
// pairing-specific field — and it now backs TWO budgets, the claim attempt budget
// on POST /v1/pairing/claim and the login initiation budget on GET /auth/login.
// A name that says "Pairing" on a login budget is the blur CONTEXT.md exists to
// prevent, so the name says what the type IS.
type AttemptBudget struct {
	// Burst is how many attempts may arrive at once before the interval governs.
	Burst int
	// Interval is the minimum gap between attempts once Burst is spent. Zero
	// disables the budget.
	Interval time.Duration
}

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
	// ClaimBurst is how many claim attempts one client address may make before
	// ClaimInterval governs. Zero means no claim budget is constructed, so every
	// address may keep trying.
	ClaimBurst int
	// ClaimInterval is the minimum gap between refilled claim attempts for one
	// client address. The default 2m is "1 attempt per 2 minutes". Zero means no
	// claim budget is constructed.
	ClaimInterval time.Duration
	// ClaimTimeout bounds one claim-path database round trip. Zero means
	// unbounded, so a slow database is felt rather than cut off.
	ClaimTimeout time.Duration
	// DatabaseTimeout bounds one database statement. It is set on every pooled
	// connection as a PostgreSQL `statement_timeout`, so it is enforced by the
	// SERVER and bounds work a Go context deadline cannot reach — a pool
	// acquire, or a ping stalled on a half-open connection. Zero means
	// unbounded, matching LEVER_CLAIM_TIMEOUT; PostgreSQL's own default is also
	// unbounded, so zero leaves lever exactly where an operator would expect.
	DatabaseTimeout time.Duration
	// TrustedProxies is the allowlist of proxy networks whose X-Forwarded-For
	// lever believes. Empty means trust nothing, so the client address is the TCP
	// peer — the safe default, and the reason an abuse control cannot be renamed
	// by a header before an operator configures a hop.
	TrustedProxies []netip.Prefix
	// LoginBurst is how many login initiations one client address may make before
	// LoginInterval governs. Zero means no login budget is constructed, matching
	// how a zero ClaimBurst means no claim budget.
	LoginBurst int
	// LoginInterval is the minimum gap between refilled login attempts for one
	// client address. The budget sits on the initiation route, which is the route
	// that allocates flow state and can trigger provider traffic; the callback
	// carries no per-address budget. Zero disables it.
	LoginInterval time.Duration
	// OIDCProviders is the set of federated identity providers lever accepts.
	// Empty means OIDC is unconfigured and lever serves without a front door.
	OIDCProviders []OIDCProvider
	// SessionTTL is how long a human session lives. It must be greater than zero:
	// a zero or negative TTL would mint a session that is already expired.
	SessionTTL time.Duration
	// SessionSweepInterval is how often expired session rows are deleted. It must
	// be greater than zero, because a sweep that never runs leaves expired rows
	// in the table forever.
	SessionSweepInterval time.Duration
	// PairingSweepInterval is how often lapsed, unclaimed pairing codes are
	// deleted. It must be greater than zero, because a sweep that never runs
	// leaves expired rows in pairing_codes forever — and unlike SessionSweepInterval
	// the default is 24h rather than 1h: a pairing code lives for
	// auth.PairingCodeTTL (10 minutes), so an hourly sweep deletes rows an
	// hourly-minted deployment never has, and daily keeps the table bounded without
	// a query per hour on a small control plane. Zero is rejected for the same
	// reason SessionSweepInterval's is, and unlike DatabaseTimeout it is not
	// accepted as "off": a sweep that never runs IS the defect this setting exists
	// to close.
	PairingSweepInterval time.Duration
	// DiscordWebhook is the Discord incoming-webhook URL, WHOLE — the webhook id and
	// the token are both path segments of one credential, so a bare token is not
	// addressable and NewDiscord takes the URL rather than a piece of it. Empty (the
	// default) leaves the channel off, which a fan-out skips rather than fails on.
	//
	// IT IS A CREDENTIAL, NOT A DESTINATION: the host is pinned inside
	// internal/notify, so a URL naming another host is refused at send time rather
	// than re-pointing lever at a server an operator chose.
	//
	// IT IS DEPLOYMENT-SCOPED AND NOT PER-USER, which is ADR 0009's decision: one
	// credential per channel, in the environment, so no secret has to be encrypted at
	// rest and no second key has to be held.
	DiscordWebhook string
	// SlackWebhook is Slack's incoming-webhook URL, for the same reasons and the same
	// restrictions as DiscordWebhook's. Slack's own words are that such a URL "is
	// specific to a single user and a single channel", which is the per-user
	// restriction arriving from the vendor rather than from lever.
	SlackWebhook string
	// PushoverToken is the application token. It authenticates LEVER rather than
	// naming a recipient, so it is the one of the three webhook credentials that says
	// nothing about who is notified.
	PushoverToken string
	// PushoverUser is the user key, and together with PushoverToken it addresses ONE
	// HUMAN — Pushover is the only one of the four channels that can target a person,
	// the other two webhooks addressing a channel fixed at creation. Both halves are
	// required: one without the other is a channel that cannot deliver, and the pair
	// is therefore what the constructor checks rather than either field alone.
	//
	// IT NAMES A PERSON, so it is PII as well as a credential, and Safe() renders it
	// as [set]/[unset] for both reasons.
	PushoverUser string
	// NotifyQueueInterval is how often the notification worker asks the queue for a
	// batch, from LEVER_NOTIFY_QUEUE_INTERVAL. It is the ONE new knob this feature
	// adds, and it is a TICK INTERVAL rather than a policy: every other number in the
	// delivery path (QueueBatchLimit, QueueMaxAttempts, QueueLease, the backoff base
	// and cap, the retention, the send timeout) is a CONSTANT beside its use in
	// internal/notify, on retry.go's stated ground — nothing reads them as a decision
	// input, so a knob would cost a dozen edits to buy a setting no operator turns.
	//
	// IT IS EXPORTED FOR THE OPPOSITE REASON, which retry.go:88-98 also names: a
	// worker tick is "a number a decision reads", because an operator tuning delivery
	// latency has nothing else to turn. The default 5s is a latency floor rather than
	// a throughput setting, and THIS TICK IS THE ONLY ONE: the queue holds no idle
	// tick of its own — notify.Queue.Run, which did, was deleted because nothing
	// called it — and a pass that found rows works straight through the batch, so
	// this number is how long a queued notification can wait before the worker even
	// ASKS for it. Zero is REJECTED at load time, because zero here means the queue
	// never drains, which is the defect the knob exists to prevent.
	NotifyQueueInterval time.Duration
	// SettingsMasterKey is the master key the per-user data-encryption keys are
	// derived from (AES-256-GCM, one DEK per user, the user id bound into the
	// AAD — internal/settings). It is the SECOND secret in this tree and the
	// FIRST REVERSIBLE one — LEVER_DATABASE_URL and the OIDC client secrets can
	// be re-issued, this cannot — and the loss is permanent: it is NEVER logged
	// (Safe() renders [set]/[unset] only), never echoed in a *Error (Error.Error()
	// renders Value when Value is set, and the load-time validator leaves it
	// empty), and never written to the journal in any record at any level. Losing
	// it loses every user's settings document permanently — there is no recovery
	// path — so it has to be backed up somewhere that is not this host. Rotating
	// it is a SEPARATE operation that needs `lever rewrap` (cmd/lever/rewrap.go,
	// ADR 0010) run first; changing the key without it is a data-loss event, not
	// a rotation.
	//
	// There is deliberately NO default for it in load(): a default key would be a
	// hardcoded secret, which is worse than an unencrypted column. Empty means
	// settings sync is un-configured, and SettingsConfigured() reports that; the
	// route answers 503 for it (Task 6), the way it answers 503 for a missing
	// LEVER_DATABASE_URL. AGENTS.md's "the server must run with no Postgres and
	// no SMTP configured" covers this key for the same reason, and that is also
	// why config_prod.go gains no rule for it.
	SettingsMasterKey string

	// PresenceTTL bounds how long a control session's presence lease survives once
	// the Target stops beating. It must be greater than zero: a zero TTL would make
	// every lease expire the instant it was written, so `GET /v1/control/targets`
	// reports an empty set while the Target is connected. The default 45s is NOT
	// the 30s beat interval, and that pair is the whole reason the number is written
	// down: the Target beats every 30s, and a lease that lives exactly one beat dies
	// on the first one the network loses, which reads as a flapping presence list
	// rather than as a missed beat. The figure is MQTT's, which expires a session
	// after 1.5x its keepalive -- 30s x 1.5 = 45s -- so one missed beat is survivable
	// and the second one still evicts inside 45s.
	//
	// IT IS LIVE, AND IT REACHES A METHOD ARGUMENT RATHER THAN A Deps FIELD, for
	// internal/presence's reason: the package is a leaf and imports nothing of ours,
	// so it cannot read this variable itself. presence.Registry.Beat takes ttl as a
	// parameter, cmd/lever's buildControlDeps fills server.ControlDeps.PresenceTTL
	// from here, and the beat handler hands the resolved value to Beat. That wiring
	// is the reason this key is not a third dead key beside LEVER_CONTROL_COMMAND_
	// BURST: before it, the value was parsed, validated and rendered below and read
	// by NOTHING, so a deployment that set 5m got a 45 s lease and a startup line
	// that said 5m. The two pins are TestControlBeatUsesTheConfiguredPresenceTTL,
	// which proves a non-default value reaches the registry, and
	// TestBuildControlDepsIsZeroWithoutADatabase, which proves the field is filled
	// from this struct rather than left to a constant.
	//
	// THE 30s BEAT INTERVAL HAS NO VARIABLE HERE AND MUST NOT GAIN ONE. lever never
	// needs it -- Beat computes ExpiresAt from the TTL it is given, so the server
	// only ever sees the TTL -- and the beat is a CLIENT-SIDE contract owned by card
	// #48 and recorded in ADR 0012. A reader looking for a beat constant in this
	// package will not find one, and its absence is the correct state.
	PresenceTTL time.Duration
	// PresenceSweepInterval is how often expired presence leases are deleted from
	// the in-memory registry. It must be greater than zero, and the reason is the
	// pairing sweeper's rather than the session sweeper's: a registry that never
	// sweeps does not fail closed, it fails STALE, reporting as online Targets that
	// stopped beating months ago. There is no table behind it, so nothing external
	// bounds the growth.
	//
	// IT IS THE PERIOD THE REGISTRY TICKS AT, AND THE WIRING IS WHAT MADE IT SO.
	// cmd/lever's runPresenceSweeper owns the goroutine and drives the exported
	// (*Memory).Sweep at this value, which is the reconciliation the remote-control
	// branch made: internal/presence used to carry a Memory.Run that derived its own
	// period as ttl/2, and that derivation is what left this key parsed, validated and
	// rendered by Safe() while nothing read it -- with the 45s TTL default the registry
	// ticked at 22.5s while the configuration said 15s. Run, Start, sweepInterval and
	// their cap are deleted now, so the derivation cannot return through a call nobody
	// makes, and the two knobs are INDEPENDENT rather than one derived from the other:
	// a long lease with a frequent sweep is a real configuration, and config's own
	// tests pin the independence. TestRunPresenceSweepLoopSweepsAtTheConfiguredInterval
	// is the pin.
	PresenceSweepInterval time.Duration
	// StorageStatInterval is how often cmd/lever probes sync_records' storage and
	// autovacuum state, from LEVER_STORAGE_STAT_INTERVAL. It must be greater than zero, and
	// the reason is the sweep keys' rather than the budgets': a probe that never runs
	// reports nothing, and an operator who set this to zero meant "measure it never" rather
	// than "off" — the loops that consume it fall back to "probe at shutdown" for a
	// hand-built Config, which is a different case from a value an operator typed.
	//
	// THE DEFAULT IS AN HOUR, AND THE REASON IS THE TREE'S OWN DEFAULTS RATHER THAN A
	// GUESSED RANGE. The two TABLE sweeps are SessionSweepInterval (1h) and
	// PairingSweepInterval (24h), and this knob is much closer to the former than to the two
	// in-memory ones (PresenceSweepInterval 15s, NotifyQueueInterval 5s). The difference is
	// the SUBJECT and not the taste: a registry or an outbox holds state that goes STALE in
	// seconds, while a table's byte count moves over hours.
	//
	// ITS READ SITE IS A LOG LINE AND NOTHING SCRAPES IT, which a reader who expects a
	// metric deserves to be told BEFORE they go looking for one. There is no /metrics
	// endpoint and no registry in this tree — adding prometheus/client_golang would be a
	// FIFTH direct dependency against the settled four (go.mod's own comment: "a fifth
	// direct dependency is a board decision, not an implementation one"), and AGENTS.md
	// routes a fifth direct dependency to the board — so the value configures how often one
	// Info line is written per interval. The line
	// IS the metric's read site and not a second thing beside it, and
	// TestRunStorageStatLoopTicksAtTheIntervalItIsHanded is the pin that the interval a loop
	// is handed is the interval it ticks at: the defect this key must not reproduce is named
	// beside PresenceSweepInterval above, where a key was parsed, validated and rendered by
	// Safe() and read by nothing.
	//
	// WHAT THIS VALUE DOES NOT DO: bound a single probe. One probe is capped at
	// storageStatTimeout (2s) in cmd/lever regardless of this number, because the two answer
	// different questions -- this one is how OFTEN the table is read, that one is how long a
	// read may take before it is abandoned -- and the cap is what lets the sweeper join third
	// in a serial join chain rather than last.
	StorageStatInterval time.Duration
	// ControlRecheckInterval bounds how long a REVOKED device token keeps a held
	// control stream open. A re-check is a fresh server-side read of devices by
	// device id every this long, on a timer, for the life of each stream: it is a
	// read and not a subscription, which is ADR 0012's argument for involving no new
	// infrastructure. It must be greater than zero.
	//
	// ZERO IS REJECTED HERE AND MEANS 30s DOWNSTREAM, and the split is deliberate.
	// internal/server's ControlDeps.RecheckInterval treats a zero duration as "use
	// 30s"; this package refuses a zero instead, because an operator who typed zero
	// meant "off" and a revocation window that never re-checks is the fail-open
	// reading ADR 0012 argues against three times. A hand-built Config may still
	// carry the zero -- the fallback lives in the consumer, not here. The default is
	// the same 30s as the presence beat, which ADR 0012 calls "a coincidence of
	// shape rather than a rule": one bounds how long a lease survives a silent
	// Target, this one how long a revoked credential keeps a stream open.
	ControlRecheckInterval time.Duration
	// ControlCommandBurst bounds how many commands one Controller may queue against
	// one Target at once before ControlCommandWindow governs, and zero DISABLES
	// that limiter -- the same reading a zero ClaimBurst or LoginBurst already has,
	// and the reason this is an int knob and not a duration one.
	//
	// THE DURATION HALF IS ControlCommandWindow, from LEVER_CONTROL_COMMAND_WINDOW
	// (default one minute): it is ratelimit's AttemptBudget.Interval, and the pair
	// (Burst, Window) is what makes the burst a rate rather than a one-shot
	// allowance. The default 10 is hardware-shaped -- a handful of commands per
	// Target session -- not measured.
	//
	// THE DEFAULT-ZERO RULE IS THE ONE THAT MATTERS, AND IT IS DECIDED AT THE READ
	// SITE RATHER THAN HERE: internal/ratelimit's New decides its disabled case
	// itself (Burst <= 0 || Interval <= 0 permits everything) rather than delegating
	// to rate.Every(0), which is Inf, and rate.Limiter.reserveN returns ok = true
	// for any n under an Inf limit. A zero must mean "no limit constructed", never
	// "as fast as possible"; a negative burst is rejected at load so the only value
	// that can reach that decision is the one it was written for.
	ControlCommandBurst int
	// ControlCommandWindow is the refill period of the control command rate
	// limiter, from LEVER_CONTROL_COMMAND_WINDOW. It is the AttemptBudget.Interval
	// half of the budget: Burst is how many commands one Controller may dispatch at
	// once, and this is the minimum gap between refills once that burst is spent.
	// It must be greater than zero: a zero interval would disable the budget, which
	// is the fail-open reading the control surface cannot afford. The default is
	// one minute.
	//
	// IT IS LIVE, and it reaches internal/ratelimit through
	// cmd/lever's buildControlDeps, which composes the AttemptBudget from
	// ControlCommandBurst and ControlCommandWindow and assigns the result to
	// ControlDeps.Rate. Before this key existed the burst had no period and the
	// field was left nil; now the pair is complete.
	ControlCommandWindow time.Duration
}

// IsProd reports whether this instance runs in the production environment.
func (c Config) IsProd() bool { return c.Env == EnvProd }

// DatabaseConfigured reports whether a database URL was supplied.
func (c Config) DatabaseConfigured() bool { return c.DatabaseURL != "" }

// SettingsConfigured reports whether a settings master key was supplied. It is
// the same class of answer as DatabaseConfigured's and it answers the same
// question: is this optional dependency present? A deployment with no key boots
// (the key has no default, for the reason Config.SettingsMasterKey states), the
// settings routes answer 503, and nothing else changes.
func (c Config) SettingsConfigured() bool { return c.SettingsMasterKey != "" }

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
	out := map[string]string{
		"LEVER_ADDRESS":          c.Address,
		"LEVER_DATABASE_URL":     secret(c.DatabaseConfigured()),
		"LEVER_ENV":              c.Env,
		"LEVER_LOG_LEVEL":        c.LogLevel,
		"LEVER_SHUTDOWN_TIMEOUT": c.ShutdownTimeout.String(),
		"LEVER_BASE_URL":         c.BaseURL,
		"LEVER_CLAIM_BURST":      strconv.Itoa(c.ClaimBurst),
		"LEVER_CLAIM_INTERVAL":   c.ClaimInterval.String(),
		"LEVER_CLAIM_TIMEOUT":    c.ClaimTimeout.String(),
		"LEVER_DATABASE_TIMEOUT": c.DatabaseTimeout.String(),

		// The front door's six. The two list-valued keys render through helpers in
		// config_oidc.go: the provider list MUST render with every client secret
		// masked, because logStartup prints this map at Info on every boot.
		"LEVER_TRUSTED_PROXIES":        renderTrustedProxies(c.TrustedProxies),
		"LEVER_LOGIN_BURST":            strconv.Itoa(c.LoginBurst),
		"LEVER_LOGIN_INTERVAL":         c.LoginInterval.String(),
		"LEVER_OIDC_PROVIDERS":         renderOIDCProviders(c.OIDCProviders),
		"LEVER_SESSION_TTL":            c.SessionTTL.String(),
		"LEVER_SESSION_SWEEP_INTERVAL": c.SessionSweepInterval.String(),
		"LEVER_PAIRING_SWEEP_INTERVAL": c.PairingSweepInterval.String(),

		// The four deployment-scoped channel credentials, each rendered through the
		// SAME package-level `secret` helper as LEVER_DATABASE_URL. Two of them are not obviously
		// secrets and the reason is worth one line: a webhook URL is a BEARER
		// CREDENTIAL IN URL FORM (its last path segment IS the token), and a Pushover
		// user key NAMES A HUMAN as well as authenticating lever. A length or a prefix
		// would tell an attacker which of the four was worth trying, and logStartup
		// prints this map at Info on every boot.
		"LEVER_DISCORD_WEBHOOK":       secret(c.DiscordWebhook != ""),
		"LEVER_SLACK_WEBHOOK":         secret(c.SlackWebhook != ""),
		"LEVER_PUSHOVER_TOKEN":        secret(c.PushoverToken != ""),
		"LEVER_PUSHOVER_USER":         secret(c.PushoverUser != ""),
		"LEVER_NOTIFY_QUEUE_INTERVAL": c.NotifyQueueInterval.String(),

		// The at-rest master key. Masked through the same package-level `secret`
		// helper as LEVER_DATABASE_URL and LEVER_SMTP_PASSWORD rather than rendered at all,
		// because a length or a prefix would tell an attacker which key to try
		// and logStartup prints this map at Info on every boot.
		"LEVER_SETTINGS_MASTER_KEY": secret(c.SettingsConfigured()),

		// The four remote-control knobs (ADR 0012). None is a secret, so every one
		// renders at its real value: a duration as time.Duration's String() output
		// and a count as a decimal, which is how the two budgets above render. These
		// are the numbers an incident thread asks for -- "how long before a revoked
		// Target loses its stream", "why is a Target showing offline" -- so masking
		// them would cost more than it protects.
		"LEVER_PRESENCE_TTL":             c.PresenceTTL.String(),
		"LEVER_PRESENCE_SWEEP_INTERVAL":  c.PresenceSweepInterval.String(),
		"LEVER_CONTROL_RECHECK_INTERVAL": c.ControlRecheckInterval.String(),
		"LEVER_CONTROL_COMMAND_BURST":    strconv.Itoa(c.ControlCommandBurst),
		"LEVER_CONTROL_COMMAND_WINDOW":   c.ControlCommandWindow.String(),

		// The storage tripwire's period. It renders at its real value for the same reason
		// the four above do -- it is not a secret and not a topology detail -- and it is the
		// only line an operator has that says how often the storage record is written,
		// because nothing scrapes the record itself.
		"LEVER_STORAGE_STAT_INTERVAL": c.StorageStatInterval.String(),
	}

	for k, v := range c.smtpSafe() {
		out[k] = v
	}
	return out
}

func orUnset(v string) string {
	if v == "" {
		return unset
	}
	return v
}

// Environment variable names read by Load. Documented in README.md.
// The SMTP keys live in config_smtp.go beside their registrations.
const (
	keyAddress         = "LEVER_ADDRESS"
	keyDatabaseURL     = "LEVER_DATABASE_URL"
	keyEnv             = "LEVER_ENV"
	keyLogLevel        = "LEVER_LOG_LEVEL"
	keyShutdownTimeout = "LEVER_SHUTDOWN_TIMEOUT"
	keyBaseURL         = "LEVER_BASE_URL"
	keyClaimBurst      = "LEVER_CLAIM_BURST"
	keyClaimInterval   = "LEVER_CLAIM_INTERVAL"
	keyClaimTimeout    = "LEVER_CLAIM_TIMEOUT"
	// keyDatabaseTimeout is the one bound PostgreSQL itself enforces: it is set as
	// a per-session statement_timeout on every pooled connection. It sits with the
	// claim keys rather than the front door's because it bounds the same database
	// work LEVER_CLAIM_TIMEOUT does, from the other side.
	keyDatabaseTimeout = "LEVER_DATABASE_TIMEOUT"

	// The OIDC front door. Their parsers and validators live in config_oidc.go
	// and config_validate.go; the constants stay here because this block names
	// every non-SMTP variable Load reads (the SMTP keys live in config_smtp.go).
	keyTrustedProxies       = "LEVER_TRUSTED_PROXIES"
	keyLoginBurst           = "LEVER_LOGIN_BURST"
	keyLoginInterval        = "LEVER_LOGIN_INTERVAL"
	keyOIDCProviders        = "LEVER_OIDC_PROVIDERS"
	keySessionTTL           = "LEVER_SESSION_TTL"
	keySessionSweepInterval = "LEVER_SESSION_SWEEP_INTERVAL"
	// keyPairingSweepInterval is the pairing sweep's ticker, and it sits with the
	// front door's because the codes it sweeps are minted there. It is the only
	// sweep whose default is a DAY: a code lives 10 minutes (auth.PairingCodeTTL),
	// so the session sweeper's hourly cadence would query a table that almost never
	// holds a lapsed row.
	keyPairingSweepInterval = "LEVER_PAIRING_SWEEP_INTERVAL"

	// The four deployment-scoped channel credentials (ADR 0009). They sit with the
	// sweep keys rather than the front door's because they belong to neither: they are
	// the outbound half of the configuration, and the SMTP group's keys in
	// config_smtp.go are the one channel this group joins rather than replaces.
	//
	// THE TWO WEBHOOK KEYS ARE THE WHOLE URL AND NOT A TOKEN, which is
	// Config.DiscordWebhook's and Config.SlackWebhook's argument in one line: the
	// webhook id and the token are both path segments of ONE credential.
	keyDiscordWebhook = "LEVER_DISCORD_WEBHOOK"
	keySlackWebhook   = "LEVER_SLACK_WEBHOOK"
	// keyPushoverToken and keyPushoverUser are TWO keys for one channel, and that is
	// Pushover's API rather than a choice: an application token and a user key address
	// different things, and the channel is off unless both are set.
	keyPushoverToken = "LEVER_PUSHOVER_TOKEN"
	keyPushoverUser  = "LEVER_PUSHOVER_USER"
	// keyNotifyQueueInterval is the notification worker's tick, and it is the ONE
	// knob the queue added. Every other delivery number is a constant in
	// internal/notify, on retry.go's stated ground; this one is exported because an
	// operator tuning delivery latency has nothing else to turn.
	keyNotifyQueueInterval = "LEVER_NOTIFY_QUEUE_INTERVAL"

	// keySettingsMasterKey is the at-rest master key. It sits with the sweep keys
	// rather than the front door's because it backs neither: it belongs to the
	// user_settings table, and it is the only LEVER_ variable in this tree whose
	// loss is unrecoverable rather than merely annoying.
	keySettingsMasterKey = "LEVER_SETTINGS_MASTER_KEY"

	// The four remote-control knobs (ADR 0012). They sit LAST because they are the
	// newest family and the only one with no table behind it: two bound in-memory
	// state (a presence lease and a re-check timer) and one bounds a request rate,
	// so nothing here pairs with a table the way every key family above does.
	//
	// THE FOUR ARE ALL LIVE EXCEPT THE BURST, and the sentence used to sit here said
	// two of them were not, so the count is worth stating with its reason:
	// LEVER_PRESENCE_TTL and LEVER_PRESENCE_SWEEP_INTERVAL both reach a read site now,
	// and LEVER_CONTROL_RECHECK_INTERVAL always did; LEVER_CONTROL_COMMAND_BURST is the
	// one that reaches nothing, because ControlDeps.Rate needs a PERIOD as well as a
	// burst and no key supplies one.
	//
	// keyPresenceSweepInterval's own doc carries the fact a reader following the value
	// to internal/presence needs: the registry ticks at THIS period, driven by
	// cmd/lever's sweeper loop, and not at a TTL halved. Config.PresenceTTL's doc
	// carries the other two facts a reader needs: the 45s-vs-30s-beat arithmetic, and
	// that the beat interval itself has no variable here and must not gain one.
	keyPresenceTTL            = "LEVER_PRESENCE_TTL"
	keyPresenceSweepInterval  = "LEVER_PRESENCE_SWEEP_INTERVAL"
	keyControlRecheckInterval = "LEVER_CONTROL_RECHECK_INTERVAL"
	keyControlCommandBurst    = "LEVER_CONTROL_COMMAND_BURST"
	// keyControlCommandWindow is declared in config_load_control.go beside its
	// loader registration, which is the split that file's header argues for.

	// keyStorageStatInterval is the storage tripwire's probe period, and it sits with the
	// sweep keys for the same reason those do: it is a TABLE sweep, and its subject is
	// sync_records rather than anything in the control session. It is parsed, validated and
	// rendered here and READ BY cmd/lever's runStorageStatLoop, which is the property
	// LEVER_PRESENCE_SWEEP_INTERVAL used to lack -- Config.StorageStatInterval's doc names
	// the pin that holds it.
	keyStorageStatInterval = "LEVER_STORAGE_STAT_INTERVAL"
)
