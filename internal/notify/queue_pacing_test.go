package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

type fakeQueuePacer struct {
	mu          sync.Mutex
	nextToken   int
	cooldowns   map[string]time.Duration
	reserved    map[string]string
	reserveErr  error
	releaseErr  error
	purgeErr    error
	releases    []pacerReleaseRecord
	purgeCalls  int
	lastPurge   time.Duration
	reserveKeys [][]string
	onReserve   func()
}

type pacerReleaseRecord struct {
	token     string
	cooldowns map[string]time.Duration
}

func newFakeQueuePacer() *fakeQueuePacer {
	return &fakeQueuePacer{
		cooldowns: map[string]time.Duration{},
		reserved:  map[string]string{},
	}
}

func (f *fakeQueuePacer) ReserveProviderPacing(_ context.Context, keys []string, _ time.Duration) (string, time.Duration, bool, error) {
	f.mu.Lock()
	onReserve := f.onReserve
	cp := append([]string(nil), keys...)
	f.reserveKeys = append(f.reserveKeys, cp)
	if f.reserveErr != nil {
		err := f.reserveErr
		f.mu.Unlock()
		if onReserve != nil {
			onReserve()
		}
		return "", 0, false, err
	}
	var maxWait time.Duration
	for _, k := range keys {
		if d := f.cooldowns[k]; d > maxWait {
			maxWait = d
		}
		if f.reserved[k] != "" && time.Second > maxWait {
			maxWait = time.Second
		}
	}
	if maxWait > 0 {
		f.mu.Unlock()
		if onReserve != nil {
			onReserve()
		}
		return "", maxWait, false, nil
	}
	f.nextToken++
	token := fmt.Sprintf("tok-%d", f.nextToken)
	for _, k := range keys {
		f.reserved[k] = token
	}
	f.mu.Unlock()
	if onReserve != nil {
		onReserve()
	}
	return token, 0, true, nil
}

func (f *fakeQueuePacer) ReleaseProviderPacing(_ context.Context, token string, cooldowns map[string]time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := make(map[string]time.Duration, len(cooldowns))
	for k, d := range cooldowns {
		copied[k] = d
	}
	f.releases = append(f.releases, pacerReleaseRecord{token: token, cooldowns: copied})
	if f.releaseErr != nil {
		return f.releaseErr
	}
	for k, holder := range f.reserved {
		if holder == token {
			delete(f.reserved, k)
		}
	}
	for k, d := range cooldowns {
		if d > f.cooldowns[k] {
			f.cooldowns[k] = d
		}
	}
	return nil
}

func (f *fakeQueuePacer) PurgeProviderPacing(_ context.Context, retention time.Duration) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.purgeCalls++
	f.lastPurge = retention
	if f.purgeErr != nil {
		return 0, f.purgeErr
	}
	return 0, nil
}

var _ QueuePacer = (*fakeQueuePacer)(nil)

func TestDrainOneNonblockingRetryDeliversUnrelatedRowAndDefersSameProvider(t *testing.T) {
	store := &fakeQueueStore{
		rows: []any{
			queueRow("row-discord-1", "user-a", "question", 1),
			queueRow("row-slack-unrelated", "user-b", "finished", 1),
			queueRow("row-discord-2", "user-a", "finished", 1),
		},
	}
	address := &fakeQueueAddress{
		addresses: map[string]string{
			"user-a": "a@example.com",
			"user-b": "b@example.com",
		},
	}
	discordRateLimited := &recordingNotifier{err: &causeCarrierError{
		out: QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second},
	}}
	slackOK := &recordingNotifier{}
	resolver := &fakeQueueResolver{
		channels: map[string][]PacedChannel{
			"user-a": {{Key: "user:discord:inst-a", Notifier: discordRateLimited}},
			"user-b": {{Key: "user:slack:inst-b", Notifier: slackOK}},
		},
	}
	pacer := newFakeQueuePacer()
	q := NewQueueWithResolver(store, address, fakeQueueProse{}, nil, resolver, pacer, slog.New(slog.DiscardHandler))

	start := time.Now()
	worked, err := q.DrainOne(context.Background())
	if err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Errorf("DrainOne blocked for %v, want immediate nonblocking batch", elapsed)
	}
	if worked != 3 {
		t.Fatalf("worked = %d, want 3", worked)
	}

	completed, parked, rescheduled := store.snapshot()
	if len(parked) != 0 {
		t.Fatalf("parked = %+v, want none", parked)
	}
	if len(completed) != 1 || completed[0] != "row-slack-unrelated" {
		t.Errorf("completed = %v, want [row-slack-unrelated]", completed)
	}
	if slackOK.count() != 1 {
		t.Errorf("unrelated slack channel calls = %d, want 1", slackOK.count())
	}
	if discordRateLimited.count() != 1 {
		t.Errorf("rate-limited discord channel calls = %d, want 1 (row-discord-2 must be deferred before send)", discordRateLimited.count())
	}
	if len(store.marked) != 2 {
		t.Errorf("MarkSendAttempted calls = %d, want 2 (deferred row-discord-2 must not consume send_attempts)", len(store.marked))
	}
	if len(store.infrastructure) != 0 {
		t.Errorf("infrastructure reschedules = %d, want 0 (provider_pace must not consume infra_attempts)", len(store.infrastructure))
	}
	if len(rescheduled) != 2 {
		t.Fatalf("rescheduled = %+v, want 2 (row-discord-1 http_429 and row-discord-2 provider_pace)", rescheduled)
	}
	if rescheduled[0].id != "row-discord-1" || rescheduled[0].class != "http_429" || rescheduled[0].delay < 65*time.Second {
		t.Errorf("first reschedule = %+v, want row-discord-1 http_429 >= 65s", rescheduled[0])
	}
	if rescheduled[1].id != "row-discord-2" || rescheduled[1].class != QueueClassProviderPace || rescheduled[1].delay != 65*time.Second {
		t.Errorf("second reschedule = %+v, want row-discord-2 %q 65s", rescheduled[1], QueueClassProviderPace)
	}
	if pacer.purgeCalls != 1 || pacer.lastPurge != QueueDeadLetterRetention {
		t.Errorf("PurgeProviderPacing calls=%d retention=%v, want 1 and %v", pacer.purgeCalls, pacer.lastPurge, QueueDeadLetterRetention)
	}
}

func TestDrainOnePartialSuccessStillRecordsProviderRetryAfterCooldown(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-a", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-a": "a@example.com"}}
	discord429 := &recordingNotifier{err: &causeCarrierError{
		out: QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second},
	}}
	slackOK := &recordingNotifier{}
	pacer := newFakeQueuePacer()

	q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
		{Key: "deployment:discord", Notifier: discord429},
		{Key: "deployment:slack", Notifier: slackOK},
	}, nil, pacer, slog.New(slog.DiscardHandler))

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	completed, _, _ := store.snapshot()
	if len(completed) != 1 || completed[0] != "row-1" {
		t.Fatalf("completed = %v, want [row-1]", completed)
	}
	if pacer.cooldowns["deployment:discord"] != 65*time.Second {
		t.Errorf("discord cooldown = %v, want 65s even on partial success", pacer.cooldowns["deployment:discord"])
	}
	if pacer.cooldowns["deployment:slack"] != 0 {
		t.Errorf("slack cooldown = %v, want 0", pacer.cooldowns["deployment:slack"])
	}
}

func TestDrainOneExhaustedFinalAttemptStillRecordsRetryAfterCooldown(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-a", "question", 8, QueueMaxAttempts-1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-a": "a@example.com"}}
	discord429 := &recordingNotifier{err: &causeCarrierError{
		out: QueueOutcome{Cause: CauseHTTP429, RetryAfter: 90 * time.Second},
	}}
	pacer := newFakeQueuePacer()

	q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
		{Key: "deployment:discord", Notifier: discord429},
	}, nil, pacer, slog.New(slog.DiscardHandler))

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	_, parked, _ := store.snapshot()
	if len(parked) != 1 || parked[0].class != "http_429" {
		t.Fatalf("parked = %+v, want http_429", parked)
	}
	if pacer.cooldowns["deployment:discord"] != 90*time.Second {
		t.Errorf("discord cooldown = %v, want 90s on exhausted final attempt", pacer.cooldowns["deployment:discord"])
	}
}

func TestDrainOneReleasesPacingImmediatelyWhenMarkSendAttemptedFailsOrLosesClaim(t *testing.T) {
	t.Run("mark error releases reservation and routes to infrastructure", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:    []any{queueRow("row-1", "user-a", "question", 1)},
			markErr: errors.New("pq: connection lost"),
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-a": "a@example.com"}}
		pacer := newFakeQueuePacer()
		q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
			{Key: "deployment:discord", Notifier: &recordingNotifier{}},
		}, nil, pacer, slog.New(slog.DiscardHandler))

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if len(pacer.reserved) != 0 {
			t.Errorf("pacer still holds reservations %v after MarkSendAttempted error", pacer.reserved)
		}
		if len(pacer.releases) != 1 || len(pacer.releases[0].cooldowns) != 0 {
			t.Errorf("releases = %+v, want 1 zero-cooldown release", pacer.releases)
		}
		if len(store.infrastructure) != 1 {
			t.Errorf("infrastructure reschedules = %d, want 1", len(store.infrastructure))
		}
	})

	t.Run("mark lost releases reservation without infrastructure accounting", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:     []any{queueRow("row-1", "user-a", "question", 1)},
			markLost: true,
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-a": "a@example.com"}}
		pacer := newFakeQueuePacer()
		q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
			{Key: "deployment:discord", Notifier: &recordingNotifier{}},
		}, nil, pacer, slog.New(slog.DiscardHandler))

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if len(pacer.reserved) != 0 {
			t.Errorf("pacer still holds reservations %v after lost claim", pacer.reserved)
		}
		if len(store.infrastructure) != 0 {
			t.Errorf("infrastructure reschedules = %d, want 0", len(store.infrastructure))
		}
	})
}

func TestDrainOnePacingReserveErrorAndReleaseErrorBehavior(t *testing.T) {
	const canary = "canary-pacer-secret-text"

	t.Run("reserve error routes to infrastructure recovery without sending", func(t *testing.T) {
		var buf bytes.Buffer
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-a", "question", 1)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-a": "a@example.com"}}
		ch := &recordingNotifier{}
		pacer := newFakeQueuePacer()
		pacer.reserveErr = errors.New(canary)

		q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
			{Key: "deployment:discord", Notifier: ch},
		}, nil, pacer, newTestLogger(&buf))

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if ch.count() != 0 {
			t.Errorf("channel calls = %d, want 0", ch.count())
		}
		if len(store.infrastructure) != 1 {
			t.Errorf("infrastructure reschedules = %d, want 1", len(store.infrastructure))
		}
		if strings.Contains(buf.String(), canary) {
			t.Errorf("reserve error log leaked error text:\n%s", buf.String())
		}
	})

	t.Run("release error logs by type only and never alters completed row", func(t *testing.T) {
		var buf bytes.Buffer
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-a", "question", 1)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-a": "a@example.com"}}
		pacer := newFakeQueuePacer()
		pacer.releaseErr = errors.New(canary)

		q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
			{Key: "deployment:discord", Notifier: &recordingNotifier{}},
		}, nil, pacer, newTestLogger(&buf))

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		completed, parked, rescheduled := store.snapshot()
		if len(completed) != 1 || len(parked) != 0 || len(rescheduled) != 0 {
			t.Fatalf("outcomes = completed:%v parked:%v rescheduled:%v, want completed only", completed, parked, rescheduled)
		}
		logged := buf.String()
		if strings.Contains(logged, canary) {
			t.Errorf("release error log leaked error text:\n%s", logged)
		}
		if !strings.Contains(logged, "could not release provider pacing") || !strings.Contains(logged, "*errors.errorString") {
			t.Errorf("release error log missing expected type-only fields:\n%s", logged)
		}
	})
}

func TestChannelPacedChannelsAssignsCanonicalNonSecretKeysInFixedOrder(t *testing.T) {
	cfg := config.Config{
		SMTP: config.SMTP{
			Host: "smtp.example.com",
			Port: 587,
			From: "lever@example.com",
		},
		DiscordWebhook: "https://discord.com/api/webhooks/1/secret-discord",
		SlackWebhook:   "https://hooks.slack.com/services/T/B/secret-slack",
		PushoverToken:  "secret-token",
		PushoverUser:   "secret-user",
	}
	paced := ChannelPacedChannels(cfg, slog.New(slog.DiscardHandler))
	wantKeys := []string{"deployment:email", "deployment:discord", "deployment:slack", "deployment:pushover"}
	if len(paced) != len(wantKeys) {
		t.Fatalf("len(paced) = %d, want %d", len(paced), len(wantKeys))
	}
	for i, want := range wantKeys {
		if paced[i].Key != want {
			t.Errorf("paced[%d].Key = %q, want %q", i, paced[i].Key, want)
		}
		if paced[i].Notifier == nil {
			t.Errorf("paced[%d].Notifier is nil", i)
		}
	}
}

func TestRetryAfterOverflowAndMalformedGuards(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

	t.Run("header seconds overflow and malformed values", func(t *testing.T) {
		cases := []struct {
			in   string
			want time.Duration
		}{
			{"", 0},
			{"0", 0},
			{"-10", 0},
			{"-999999999999999999999999", 0},
			{"65", 65 * time.Second},
			{"31536000", maxRetryAfterDuration},
			{"999999999", maxRetryAfterDuration},
			{"999999999999999999999999999999", maxRetryAfterDuration},
			{"Mon, 01 Jan 2020 00:00:00 GMT", 0},
			{"Mon, 01 Jan 2500 00:00:00 GMT", maxRetryAfterDuration},
		}
		for _, tc := range cases {
			got := parseRetryAfterSeconds(tc.in, now)
			if got != tc.want {
				t.Errorf("parseRetryAfterSeconds(%q) = %v, want %v", tc.in, got, tc.want)
			}
		}
	})

	t.Run("verdict429 JSON float overflow and malformed values", func(t *testing.T) {
		if got := verdict429([]byte(`{"retry_after": 1e20}`), 0); got != maxRetryAfterDuration {
			t.Errorf("verdict429(1e20) = %v, want %v", got, maxRetryAfterDuration)
		}
		if got := verdict429([]byte(`{"retry_after": -5}`), 0); got != 0 {
			t.Errorf("verdict429(-5) = %v, want 0", got)
		}
		if got := verdict429([]byte(`{"retry_after": 65.5}`), 0); got != 65500*time.Millisecond {
			t.Errorf("verdict429(65.5) = %v, want 65.5s", got)
		}
		if got := verdict429(nil, time.Duration(math.MaxInt64)); got != maxRetryAfterDuration {
			t.Errorf("verdict429(MaxInt64 header) = %v, want %v", got, maxRetryAfterDuration)
		}
	})
}

type cancelOnSendNotifier struct {
	cancel context.CancelFunc
}

func (n cancelOnSendNotifier) Send(_ context.Context, _ Message) error {
	n.cancel()
	return &causeCarrierError{out: QueueOutcome{Cause: CauseTransport}}
}

func TestDrainOneContextCancelReleasesPacingWithZeroCooldown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-a", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-a": "a@example.com"}}
	pacer := newFakeQueuePacer()

	q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
		{Key: "deployment:discord", Notifier: cancelOnSendNotifier{cancel: cancel}},
	}, nil, pacer, slog.New(slog.DiscardHandler))

	_, _ = q.DrainOne(ctx)
	if len(pacer.reserved) != 0 {
		t.Errorf("reservation still held after context.Canceled: %v", pacer.reserved)
	}
	if pacer.cooldowns["deployment:discord"] != 0 {
		t.Errorf("cooldown = %v, want 0 on local shutdown cancellation", pacer.cooldowns["deployment:discord"])
	}
	_, _, rescheduled := store.snapshot()
	if len(rescheduled) != 0 {
		t.Errorf("rescheduled = %+v, want none on canceled ctx", rescheduled)
	}
}
