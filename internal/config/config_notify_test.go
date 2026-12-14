package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// LEVER_NOTIFY_QUEUE_INTERVAL's pins, and the four channel credentials' — the six
// variables the notification queue card added.
//
// WHY A NEW FILE, on config_sweep_test.go's stated ground: the interval belongs to the
// queue and the credentials belong to the channels, and burying either in
// config_test.go or config_oidc_test.go would make it unfindable by anyone looking for
// "what turns the queue on". fakeEnv stays in config_test.go and is shared; nothing
// here duplicates it.
//
// The shape mirrors config_sweep_test.go: a default pin, a read-a-value test, a
// must-be-positive rejection table, a Safe() render and the empty-value-keeps-the-default
// case.

func TestLoadDefaultsForTheNotifyQueue(t *testing.T) {
	// THE BOOTS-WITH-NOTHING-CONFIGURED PROPERTY again, for this key: an empty
	// environment must load cleanly and leave the worker ON at five seconds.
	//
	// FIVE SECONDS IS A LATENCY FLOOR RATHER THAN A THROUGHPUT SETTING. This tick is the
	// ONLY one: the queue holds no idle tick of its own — notify.Queue.Run, which did,
	// was deleted for having no production caller — and a pass that found rows works
	// straight through the batch, so this number is how long a queued notification can
	// wait before the worker even asks for it. If it ever changes, the reason is a
	// measurement.
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}
	if cfg.NotifyQueueInterval != 5*time.Second {
		t.Errorf("NotifyQueueInterval = %v, want the default 5s", cfg.NotifyQueueInterval)
	}
}

func TestLoadReadsTheNotifyQueueInterval(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_NOTIFY_QUEUE_INTERVAL": "30s"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.NotifyQueueInterval != 30*time.Second {
		t.Errorf("NotifyQueueInterval = %v, want 30s", cfg.NotifyQueueInterval)
	}

	// The key is INDEPENDENT of the two sweeps': one worker's cadence must not move
	// another table's, or an operator tuning the session sweeper would silently change
	// how fast a notification is picked up.
	if cfg.SessionSweepInterval != time.Hour {
		t.Errorf("SessionSweepInterval = %v after setting only the queue key, want the unrelated "+
			"default 1h", cfg.SessionSweepInterval)
	}
	if cfg.PairingSweepInterval != 24*time.Hour {
		t.Errorf("PairingSweepInterval = %v after setting only the queue key, want the unrelated "+
			"default 24h", cfg.PairingSweepInterval)
	}
}

// TestNotifyQueueIntervalMustBePositive is the rejection table, and the row that matters
// is zero.
//
// ZERO IS REJECTED, and the reason is worse than the pairing sweep's: a zero interval
// means the worker NEVER DRAINS, every row sits pending forever, and
// POST /v1/notifications still answers 202 for a notification nothing will ever send.
// That is the opposite of LEVER_CLAIM_INTERVAL, where 0 is how an operator switches the
// budget off, and the opposite of LEVER_DATABASE_TIMEOUT, where 0 means "unbounded" and
// is PostgreSQL's own default. Three durations in this package refuse or accept zero
// for three different reasons, and this is the one where zero is a silent outage.
func TestNotifyQueueIntervalMustBePositive(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"zero", "0"},
		{"zero spelled with a unit", "0s"},
		{"negative", "-5s"},
		{"not a duration", "often"},
		{"blank-ish word", "soon"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{"LEVER_NOTIFY_QUEUE_INTERVAL": tc.value}))
			if err == nil {
				t.Fatalf("load() with LEVER_NOTIFY_QUEUE_INTERVAL=%q returned nil error, want one",
					tc.value)
			}
			// The failure names the variable, which is what an operator needs: this is
			// the typed *Error contract, not a string comparison.
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %T (%v), want a *Error naming the variable", err, err)
			}
			if cfgErr.Key != keyNotifyQueueInterval {
				t.Errorf("the error names %q, want %q", cfgErr.Key, keyNotifyQueueInterval)
			}
			if !strings.Contains(cfgErr.Error(), keyNotifyQueueInterval) {
				t.Errorf("the rendered error does not name the variable: %v", err)
			}
		})
	}
}

func TestSafeRendersTheNotifyQueueInterval(t *testing.T) {
	// logStartup prints Safe() at Info on every boot, so the worker's cadence has to be
	// readable there — it is the line an operator pastes into an incident thread, and
	// "how often does the queue drain" belongs in it beside the dead-letter count.
	//
	// The rendered value is time.Duration's String() output, "30s" rather than "PT30S",
	// which is exactly how the sweep keys render.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_NOTIFY_QUEUE_INTERVAL": "30s"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	got, ok := safe["LEVER_NOTIFY_QUEUE_INTERVAL"]
	if !ok {
		t.Fatal("Safe() dropped LEVER_NOTIFY_QUEUE_INTERVAL, so the startup line cannot show it")
	}
	if got != "30s" {
		t.Errorf("Safe()[LEVER_NOTIFY_QUEUE_INTERVAL] = %q, want %q", got, "30s")
	}

	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if got := def.Safe()["LEVER_NOTIFY_QUEUE_INTERVAL"]; got != "5s" {
		t.Errorf("Safe()[LEVER_NOTIFY_QUEUE_INTERVAL] = %q with an empty environment, want %q", got, "5s")
	}
}

func TestEmptyNotifyQueueIntervalKeepsTheDefault(t *testing.T) {
	// loader.field skips "" before it trims, so a blank line in a systemd
	// EnvironmentFile leaves the default rather than reading as "never drain". Zero is
	// rejected above; an EMPTY value is not a zero, and the distinction is the
	// difference between a typo'd EnvironmentFile and a queue that silently stops
	// delivering.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_NOTIFY_QUEUE_INTERVAL": ""}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.NotifyQueueInterval != 5*time.Second {
		t.Errorf("NotifyQueueInterval = %v with an empty value, want the default 5s",
			cfg.NotifyQueueInterval)
	}
}

// TestSafeMasksTheFourChannelCredentials is the credential half, and it is the
// assertion that matters most in this file: logStartup prints this map at INFO on every
// boot, and two of the four are not obviously secrets — a webhook URL is a bearer
// credential in URL form, and a Pushover user key NAMES A HUMAN.
func TestSafeMasksTheFourChannelCredentials(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_DISCORD_WEBHOOK": "https://discord.example.invalid/api/webhooks/1/secret-discord",
		"LEVER_SLACK_WEBHOOK":   "https://hooks.example.invalid/services/T0/B0/secret-slack",
		"LEVER_PUSHOVER_TOKEN":  "secret-application-token",
		"LEVER_PUSHOVER_USER":   "secret-user-key",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	for _, key := range []string{
		"LEVER_DISCORD_WEBHOOK",
		"LEVER_SLACK_WEBHOOK",
		"LEVER_PUSHOVER_TOKEN",
		"LEVER_PUSHOVER_USER",
	} {
		got, ok := safe[key]
		if !ok {
			t.Fatalf("Safe() dropped %s, so the startup line cannot show whether it is set", key)
		}
		if got != redacted {
			t.Errorf("Safe()[%s] = %q, want the masked %q: a webhook URL is a credential in URL "+
				"form and a user key names a human", key, got, redacted)
		}
	}

	// AND THE VALUES REALLY DID REACH THE CONFIG, or the masking above would be
	// vacuous — [unset] renders through the same closure.
	if cfg.DiscordWebhook == "" || cfg.SlackWebhook == "" ||
		cfg.PushoverToken == "" || cfg.PushoverUser == "" {
		t.Error("a credential was set in the environment but did not reach Config")
	}

	// And the unset case renders as [unset] rather than as an empty string, which is
	// how an operator tells "not configured" from "configured and masked" in the boot
	// line.
	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	for _, key := range []string{
		"LEVER_DISCORD_WEBHOOK",
		"LEVER_SLACK_WEBHOOK",
		"LEVER_PUSHOVER_TOKEN",
		"LEVER_PUSHOVER_USER",
	} {
		if got := def.Safe()[key]; got != unset {
			t.Errorf("Safe()[%s] = %q with an empty environment, want %q", key, got, unset)
		}
	}
}

// TestLoadReadsTheFourChannelCredentials is the read half, including the two
// ABSENCES that are decisions rather than omissions: no shape validation on a webhook
// URL (its host is pinned inside internal/notify, and a second rule here could drift
// from the pin) and no completeness rule on the Pushover pair (one without the other is
// a channel that is simply off, which NewPushover's ErrChannelDisabled already says).
func TestLoadReadsTheFourChannelCredentials(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_DISCORD_WEBHOOK": "https://discord.example.invalid/api/webhooks/1/x",
		"LEVER_SLACK_WEBHOOK":   "https://hooks.example.invalid/services/T0/B0/x",
		"LEVER_PUSHOVER_TOKEN":  "token",
		"LEVER_PUSHOVER_USER":   "user",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.DiscordWebhook != "https://discord.example.invalid/api/webhooks/1/x" {
		t.Errorf("DiscordWebhook = %q, want the whole URL: the webhook id and the token are both "+
			"path segments of one credential", cfg.DiscordWebhook)
	}
	if cfg.SlackWebhook != "https://hooks.example.invalid/services/T0/B0/x" {
		t.Errorf("SlackWebhook = %q, want the whole URL", cfg.SlackWebhook)
	}
	if cfg.PushoverToken != "token" || cfg.PushoverUser != "user" {
		t.Errorf("Pushover = %q/%q, want token/user", cfg.PushoverToken, cfg.PushoverUser)
	}

	// A URL whose host lever does not pin is ACCEPTED at load time on purpose, and this
	// is the assertion that records it: refusing it here would be a second host rule
	// that can drift from the pin in internal/notify, and the pin is the one that has
	// to be right. A wrong host is refused at SEND time with CauseConfig.
	odd, err := load(fakeEnv(map[string]string{"LEVER_DISCORD_WEBHOOK": "https://127.0.0.1/x"}))
	if err != nil {
		t.Fatalf("load() refused a webhook URL, want it accepted at load and refused at send: %v", err)
	}
	if odd.DiscordWebhook != "https://127.0.0.1/x" {
		t.Errorf("DiscordWebhook = %q, want the value as given", odd.DiscordWebhook)
	}

	// And an empty environment leaves all four empty, which is "no channel configured"
	// rather than an error.
	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if def.DiscordWebhook != "" || def.SlackWebhook != "" ||
		def.PushoverToken != "" || def.PushoverUser != "" {
		t.Error("a channel credential defaulted to something in an empty environment")
	}
}
