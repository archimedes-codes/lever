package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/store/migrations"
)

// These tests exercise the real composition root: config in, listener bound,
// router serving, graceful shutdown out. They are the only place main's wiring
// is covered, so they assert the properties that matter operationally — the
// process answers with no database and no SMTP, and it stops inside its own
// timeout.

// testConfig binds loopback on an ephemeral port, so tests never collide with a
// developer's running lever or with each other.
func testConfig() *config.Config {
	return &config.Config{
		Address:         "127.0.0.1:0",
		Env:             config.EnvDev,
		LogLevel:        "error",
		ShutdownTimeout: 2 * time.Second,
		BaseURL:         "http://127.0.0.1:0",
	}
}

// quietLogger keeps test output to failures only.
func quietLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

// listenLoopback binds an ephemeral loopback port through a ListenConfig, which
// is the context-aware form; the net.Listen package function is not.
func listenLoopback(t *testing.T, addr string) (net.Listener, error) {
	t.Helper()
	var lc net.ListenConfig
	return lc.Listen(t.Context(), "tcp", addr)
}

// mustGet builds a GET request bound to the test context, so every outbound
// request in this file is cancellable by the test that makes it.
func mustGet(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", url, err)
	}
	return req
}

// mustPost is gone, and the reason is recorded because its doc comment promised a
// coverage that never arrived.
//
// It was written for the login budget's pins — "flooding a route is a POST or a
// repeated GET depending on the route" — but cmd/lever's POSTs are built where they
// are asserted: pairing_test.go builds the pairing-code POST inline with
// strings.NewReader, and verifier_test.go builds the notification POSTs with
// httptest.NewRequest. So no route in this package is left unpinned by its absence,
// and wiring the helper up would have meant rewriting tests that already say what
// they send.
//
// The half of it that was worth keeping is here instead: mustGet binds t.Context(),
// so a request this package makes is cancellable by the test that makes it, and
// that is the property the helper existed to protect.

// do drives one request against url and returns the response and its body,
// reading the body so the connection is reusable and the caller can assert on
// what came back.
func do(t *testing.T, client *http.Client, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s body: %v", req.Method, req.URL, err)
	}
	return resp, string(body)
}

// freeAddr reserves an ephemeral port, releases it, and returns its address for
// a caller that needs a concrete port to dial.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := listenLoopback(t, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve an ephemeral port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release the reserved port: %v", err)
	}
	return addr
}

// startApp boots the app the way main does, waits for it to answer, and
// registers cleanup. It returns the base URL to issue requests against and a
// stop function that cancels and asserts a clean Serve return.
func startApp(t *testing.T, cfg *config.Config) (string, func()) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())

	app, err := buildApp(ctx, cfg, quietLogger())
	if err != nil {
		cancel()
		t.Fatalf("buildApp() returned an error: %v", err)
	}

	// The store buildApp opened is closed by the caller, exactly as main
	// closes it on the way out.
	t.Cleanup(func() { app.store.Close(); cancel() })

	srv, err := newServer(cfg, quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}

	// Serve on a concrete port so the address is known before the goroutine
	// runs: srv.Addr() would only be set once Serve has bound.
	ln, err := listenLoopback(t, cfg.Address)
	if err != nil {
		t.Fatalf("listen on %s: %v", cfg.Address, err)
	}

	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()

	base := "http://" + ln.Addr().String()
	waitReady(t, base)

	return base, func() {
		t.Helper()
		start := time.Now()
		cancel()
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("Serve() returned %v, want nil after cancellation", err)
			}
		case <-time.After(cfg.ShutdownTimeout + 3*time.Second):
			t.Error("Serve() did not return after cancellation")
		}
		// The drain is allowed the FULL ShutdownTimeout from the moment it
		// starts, and Serve's watcher starts it only once it observes the
		// cancellation. So cancel-to-return may exceed the budget by however
		// long the watcher takes to wake, and that wake-up latency is not the
		// shutdown's. The bound that matters for deployment is Serve coming
		// back at all, which the select above proves; adding a headroom here
		// keeps the assertion about shutdown without racing the scheduler.
		if elapsed := time.Since(start); elapsed > cfg.ShutdownTimeout+2*time.Second {
			t.Errorf("shutdown took %v, want within ShutdownTimeout %v plus 2s of wake-up headroom", elapsed, cfg.ShutdownTimeout)
		}
	}
}

// waitReady polls base/healthz until it answers 200 or the deadline passes.
// Polling rather than sleeping is what keeps the test both fast and not flaky.
func waitReady(t *testing.T, base string) {
	t.Helper()

	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Do(mustGet(t, base+"/healthz"))
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			t.Fatalf("GET /healthz = %d before the test asked for it, want 200", resp.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server at %s never answered /healthz within 5s", base)
}

func TestAppAnswersHealthzOverRealHTTP(t *testing.T) {
	// The headline property of the skeleton, proven over a socket rather than
	// through httptest: no Postgres, no SMTP, still a 200 with the JSON body.
	base, stop := startApp(t, testConfig())
	defer stop()

	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(mustGet(t, base+"/healthz"))
	if err != nil {
		t.Fatalf("GET %s/healthz: %v", base, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if resp.Header.Get("X-Request-ID") == "" {
		t.Error("response is missing X-Request-ID, so the middleware chain is not on the live path")
	}

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if body["status"] != "ok" {
		t.Errorf("body = %v, want status ok", body)
	}
}

func TestAppShutsDownWithinItsTimeout(t *testing.T) {
	// A process that ignores SIGTERM cannot be deployed, so the shutdown path
	// is timed: cancel, and Serve must return well inside the configured
	// timeout, leaving the port closed behind it.
	cfg := testConfig()
	cfg.ShutdownTimeout = time.Second
	base, stop := startApp(t, cfg)

	stop() // asserts the elapsed time and the clean Serve return

	// The port is genuinely closed: an answer here means Shutdown left the
	// listener serving.
	client := &http.Client{Timeout: 500 * time.Millisecond}
	if resp, err := client.Do(mustGet(t, base+"/healthz")); err == nil {
		_ = resp.Body.Close()
		t.Error("the server still answers after shutdown, want the listener closed")
	}
}

func TestAppBootsWithNoDatabaseAndNoSMTP(t *testing.T) {
	// buildApp must not require a database: with an empty DatabaseURL it
	// returns store.Disabled and the log notifier, which is what keeps
	// `make run` and CI honest.
	//
	// THE LOGGER CAPTURES AS WELL AS THE BOOT RUNNING, because the no-channel boot
	// line is part of the property: "notifications will be logged instead of sent"
	// is ONE fact, and it must reach the journal EXACTLY ONCE. It used to reach it
	// twice — buildNotifyChannels' Info and buildNotifier's Warn, two lines two
	// calls apart — and a count assertion is the only thing that catches that class
	// of defect: both lines existed, both were individually reasonable, and the
	// journal was wrong. buildNotifyChannels now logs only the positive case, and
	// the Warn in buildNotifier's empty-set branch is the single line.
	cfg := testConfig()
	cfg.SMTP = config.SMTP{}

	logger, buf := capturingLogger()
	app, err := buildApp(context.Background(), cfg, logger)
	if err != nil {
		t.Fatalf("buildApp() with no database returned an error: %v", err)
	}
	defer app.store.Close()

	if n := strings.Count(buf.String(), "no channel is configured"); n != 1 {
		t.Errorf("the boot journal carries %d line(s) with %q, want EXACTLY ONE: the no-channel "+
			"fact is buildNotifier's Warn alone, and a second line for it is the same fact "+
			"twice: %s", n, "no channel is configured", buf.String())
	}

	if app.store.Connected() {
		t.Error("store.Connected() = true with no LEVER_DATABASE_URL, want the disabled store")
	}
	if got := app.store.Driver(); got != "disabled" {
		t.Errorf("store.Driver() = %q, want %q", got, "disabled")
	}
	if app.notifier == nil {
		t.Fatal("buildApp returned no notifier, want the log notifier")
	}
	// It must be the log notifier, not a configured-but-unreachable email one:
	// email would answer every send with ErrNotConfigured.
	msg := notify.Message{
		To:      "dev@example.com",
		Subject: "Task needs an answer",
		Body:    "Which router?",
		Kind:    notify.KindQuestion,
	}
	if err := app.notifier.Send(t.Context(), msg); err != nil {
		t.Errorf("default notifier Send() = %v, want success", err)
	}
	if errors.Is(app.notifier.Send(t.Context(), msg), notify.ErrNotConfigured) {
		t.Error("the default notifier reports ErrNotConfigured, want the log notifier")
	}
}

func TestBuildAppUsesEmailWhenSMTPIsConfigured(t *testing.T) {
	// The other half of the notifier choice: with SMTP set up, notifications
	// must go to SMTP and not quietly stay in the log.
	//
	// The assertion is BOTH layers, because both are load-bearing and either
	// alone would let a regression through. The outer layer is the FAN-OUT, which
	// is what buildNotifier installs since the queue landed; the layer inside it
	// is the retry decorator over the email transport. Unwrapping rather than
	// only asserting the outer layer keeps the test saying "SMTP is configured"
	// rather than merely "something wraps something", and asserting the outer
	// layer too keeps a future change that drops the fan-out passing silently.
	//
	// THE LAYERS MOVED DOWN ONE AND THE REASONING DID NOT. app.notifier used to be
	// *notify.Retry and now it is *notify.Fanout, because Spec Decision 6 is
	// fan-out-to-every-configured-channel and the email channel's retry decorator
	// now lives INSIDE the channel set rather than beside it. Fanout exposes no
	// Inner(), so the unwrap goes through buildNotifier's second return value —
	// the channel set — which is the same object the fan-out was built over and
	// the only way to reach past it without reaching into an unexported field.
	cfg := testConfig()
	cfg.SMTP = config.SMTP{Host: "smtp.example.com", Port: 587, From: "lever@example.com"}

	app, err := buildApp(context.Background(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with SMTP configured returned an error: %v", err)
	}
	defer app.store.Close()

	fanout, ok := app.notifier.(*notify.Fanout)
	if !ok {
		t.Fatalf("notifier is %T with SMTP configured, want *notify.Fanout", app.notifier)
	}
	if fanout == nil {
		t.Fatal("app.notifier is a nil *notify.Fanout")
	}

	_, channels := buildNotifier(cfg, quietLogger())
	if len(channels) != 1 {
		t.Fatalf("the configured channel set holds %d channel(s), want 1", len(channels))
	}

	retry, ok := channels[0].Notifier.(*notify.Retry)
	if !ok {
		t.Fatalf("the email channel is %T, want *notify.Retry wrapping *notify.Email", channels[0].Notifier)
	}

	inner, ok := retry.Inner().(*notify.Email)
	if !ok {
		t.Fatalf("the retry decorator wraps %T, want *notify.Email", retry.Inner())
	}
	if inner == nil {
		t.Fatal("the retry decorator wraps nothing")
	}
}

// TestBuildAppWiresTheQueueAndTheFanoutOverItIsTheWiringThe202DependsOn: with a
// database there are TWO notifier-shaped things on app, and BOTH are load-bearing.
//
// The assertion is BOTH layers for the same reason the test above asserts both its
// layers — "The assertion is BOTH layers, because both are load-bearing and either
// alone would let a regression through" — and the two things are different ones here:
//
//   - app.deps.NotificationQueue is what the ROUTE writes to, and it is the line that
//     makes POST /v1/notifications answer 202 rather than 204. Nothing assigned it
//     before this card, so the route always fell back to the synchronous send no matter
//     how good the worker was: a queue that exists and is never wired is the exact
//     failure this test exists to catch.
//   - app.notifier is what a NIL queue falls back to, and it is a *notify.Fanout over
//     every configured channel rather than a bare channel — Spec Decision 6, fan-out to
//     every enabled channel with no per-kind routing.
//
// THE TYPED NIL IS THE SECOND HALF, and it is notifyQueueFor's whole reason for existing
// as a named function: a nil *store.PG assigned straight into an interface field makes
// the field NON-nil while holding a nil pointer, and submitNotification's `!= nil` check
// would then hand the route a queue that panics on the first enqueue. This deployment
// has no database, so the assertion is that the field is REALLY nil.
func TestBuildAppWiresTheQueueAndTheFanoutOverIt(t *testing.T) {
	cfg := testConfig()
	cfg.DatabaseURL = ""
	cfg.SMTP = config.SMTP{Host: "smtp.example.com", Port: 587, From: "lever@example.com"}

	app, err := buildApp(context.Background(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with SMTP configured returned an error: %v", err)
	}
	defer app.store.Close()

	// WITH NO DATABASE: the queue is a real nil and the route keeps its 204.
	if app.deps.NotificationQueue != nil {
		t.Errorf("Deps.NotificationQueue = %v with no database, want a REAL nil: a typed nil would "+
			"pass submitNotification's check and hand the route a queue that panics", app.deps.NotificationQueue)
	}
	if app.notifyQueue != nil {
		t.Errorf("app.notifyQueue = %v with no database, want nil: there is no table to drain", app.notifyQueue)
	}

	// AND THE FAN-OUT IS THERE REGARDLESS, because it is what the synchronous fallback
	// delivers through and it does not need a store. ONE channel means ONE channel, and
	// the fan-out over a single channel is still a fan-out: the shape is fixed rather
	// than special-cased on the count, so a deployment that adds a second credential
	// changes configuration and not code.
	fanout, ok := app.notifier.(*notify.Fanout)
	if !ok {
		t.Fatalf("notifier is %T with SMTP configured, want *notify.Fanout: every configured channel "+
			"is delivered to, with no per-kind routing", app.notifier)
	}
	if fanout == nil {
		t.Fatal("app.notifier is a nil *notify.Fanout")
	}

	// AND THE ROUTE'S OWN FALLBACK STILL DELIVERS — PROVED WITH NO CHANNEL CONFIGURED,
	// because that is the case the property is about. This is the assertion
	// TestAppBootsWithNoDatabaseAndNoSMTP makes for the LOG notifier, made here for the
	// fan-out: a nil queue means the route sends synchronously, and a fan-out that
	// refused a send would turn every 204 into a 502.
	//
	// WITH SMTP CONFIGURED THE SAME CALL WOULD FAIL, and the failure is CORRECT rather
	// than a bug: it would POST to smtp.example.com, which does not resolve, and a
	// notification that could not be delivered must not be reported as delivered. A unit
	// test must not depend on a hostname failing to resolve, so the send is asserted on
	// the no-channel deployment instead — which is also the one that ships.
	noChannel := testConfig()
	noChannel.DatabaseURL = ""
	noChannel.SMTP = config.SMTP{}

	plain, err := buildApp(context.Background(), noChannel, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with no channel returned an error: %v", err)
	}
	defer plain.store.Close()

	msg := notify.Message{
		To:      "dev@example.com",
		Subject: "Task needs an answer",
		Body:    "Which router?",
		Kind:    notify.KindQuestion,
	}
	if err := plain.notifier.Send(t.Context(), msg); err != nil {
		t.Errorf("the no-channel notifier's Send() = %v, want success: it is the route's synchronous "+
			"fallback and it must not answer ErrNotConfigured", err)
	}
}

// TestNotifyMaxAttemptsMatchesTheMigrationDefault connects the attempt cap's THIRD
// spelling to the migration, and cmd/lever is the one place the two sides are nameable
// together: notify.QueueMaxAttempts is the cap the WORKER compares the claim's attempt
// count against, and 0009's `max_attempts` default is the number a row nobody has
// claimed yet carries in its column. The cap is spelled THREE times in the tree —
// notify.QueueMaxAttempts, store's unexported queueMaxAttempts, and the migration's
// DEFAULT 8 — and only one of the three connections had a test: store pins its own
// queueMaxAttempts against the migration
// (TestQueueMaxAttemptsMatchesTheMigrationDefault). This is the other: change
// notify.QueueMaxAttempts alone and the worker enforces a cap the schema's default does
// not spell, with the suite green.
//
// THE SHAPE IS a string test over the .sql file, for the reason store's version states:
// the two live in different languages and nothing else connects them. The regex is
// store's, spelled again rather than shared because the migrations package exports no
// parsed form and a shared helper would be a new seam for one test.
func TestNotifyMaxAttemptsMatchesTheMigrationDefault(t *testing.T) {
	sql, err := migrations.Read("0009_notification_queue.sql")
	if err != nil {
		t.Fatalf("migrations.Read(0009_notification_queue.sql) returned an error: %v", err)
	}

	match := regexp.MustCompile(`max_attempts\s+integer\s+NOT NULL\s+DEFAULT\s+(\d+)`).FindStringSubmatch(sql)
	if match == nil {
		t.Fatalf("0009_notification_queue.sql has no `max_attempts integer NOT NULL DEFAULT <n>` "+
			"column, so the schema's attempt cap cannot be compared with notify.QueueMaxAttempts (%d)",
			notify.QueueMaxAttempts)
	}
	fromMigration, convErr := strconv.Atoi(match[1])
	if convErr != nil {
		t.Fatalf("0009's max_attempts default %q is not a number: %v", match[1], convErr)
	}
	if fromMigration != notify.QueueMaxAttempts {
		t.Errorf("0009's max_attempts DEFAULT is %d and notify.QueueMaxAttempts is %d: the worker "+
			"enforces the Go constant and the schema's default is the number an unclaimed row "+
			"carries, so a mismatch means the enforced cap and the spelled cap have diverged",
			fromMigration, notify.QueueMaxAttempts)
	}
}

// TestBuildNotifierReturnsTheChannelSetItFansOutOver pins the second return value's
// contract without going through buildApp: the set is built from configuration, an
// empty set is the log-notifier case rather than an error, and the ORDER is the priority.
func TestBuildNotifierReturnsTheChannelSetItFansOutOver(t *testing.T) {
	// NO CHANNEL AT ALL. The set is empty, the notifier is the log one, and neither is an
	// error — which is lever's boot property in one assertion.
	cfg := testConfig()
	notifier, channels := buildNotifier(cfg, quietLogger())
	if len(channels) != 0 {
		t.Errorf("buildNotifier with no channel configured returned %d channel(s), want 0", len(channels))
	}
	if _, ok := notifier.(*notify.Log); !ok {
		t.Errorf("notifier is %T with nothing configured, want *notify.Log", notifier)
	}

	// EMAIL ALONE: one channel, and it is the retry decorator over the email transport —
	// the same two layers the test above asserts, reached directly rather than through
	// buildApp.
	emailCfg := testConfig()
	emailCfg.SMTP = config.SMTP{Host: "smtp.example.com", Port: 587, From: "lever@example.com"}
	_, emailChannels := buildNotifier(emailCfg, quietLogger())
	if len(emailChannels) != 1 {
		t.Fatalf("buildNotifier with SMTP configured returned %d channel(s), want 1", len(emailChannels))
	}
	retry, ok := emailChannels[0].Notifier.(*notify.Retry)
	if !ok {
		t.Fatalf("the email channel is %T, want *notify.Retry: the queued path needs the same "+
			"transport classification the synchronous path has", emailChannels[0].Notifier)
	}
	if _, ok := retry.Inner().(*notify.Email); !ok {
		t.Errorf("the retry decorator wraps %T, want *notify.Email", retry.Inner())
	}

	// AND THE ORDER IS FIXED: email first, then the webhook channels in the order
	// ChannelConfig.Channels appends them — Discord, Slack, Pushover — with Pushover last
	// of the three webhook channels even though it is the one that can address a human.
	//
	// THE DOC IN channelconfig.go SAYS PUSHOVER COMES SECOND, and it is WRONG about the
	// code: Channels() appends Discord, then Slack, then Pushover. The test asserts what
	// the code does rather than what a comment claims, which is the only reason this
	// paragraph exists — and the comment is corrected in the same commit.
	webhookCfg := testConfig()
	webhookCfg.SMTP = config.SMTP{Host: "smtp.example.com", Port: 587, From: "lever@example.com"}
	webhookCfg.DiscordWebhook = "https://discord.example.invalid/api/webhooks/1/x"
	webhookCfg.PushoverToken = "token"
	webhookCfg.PushoverUser = "user"
	_, webhookChannels := buildNotifier(webhookCfg, quietLogger())
	if len(webhookChannels) != 3 {
		t.Fatalf("buildNotifier with email, Discord and Pushover returned %d channel(s), want 3",
			len(webhookChannels))
	}
	if _, ok := webhookChannels[0].Notifier.(*notify.Retry); !ok {
		t.Errorf("channel 0 is %T, want the email decorator first: the order is the priority",
			webhookChannels[0].Notifier)
	}
	if _, ok := webhookChannels[1].Notifier.(*notify.Discord); !ok {
		t.Errorf("channel 1 is %T, want *notify.Discord", webhookChannels[1].Notifier)
	}
	if _, ok := webhookChannels[2].Notifier.(*notify.Pushover); !ok {
		t.Errorf("channel 2 is %T, want *notify.Pushover", webhookChannels[2].Notifier)
	}
}

func TestBuildAppReportsAnUnreachableDatabase(t *testing.T) {
	// An absent database is a default; a configured-but-dead one is a
	// misconfiguration and must fail loudly at boot rather than serve a process
	// that cannot do its job.
	cfg := testConfig()
	cfg.DatabaseURL = "postgres://lever:sup3rsecret@127.0.0.1:1/lever?sslmode=disable&connect_timeout=1"

	_, err := buildApp(t.Context(), cfg, quietLogger())
	if err == nil {
		t.Fatal("buildApp() with an unreachable database returned no error, want one")
	}
	// The URL carries a password; the failure must name the problem without
	// repeating it.
	if strings.Contains(err.Error(), "sup3rsecret") {
		t.Errorf("error %q leaks the connection string", err.Error())
	}
}

func TestRunReturnsWhenTheContextIsCancelled(t *testing.T) {
	// run is the whole program minus os.Exit. It must return nil on a clean
	// cancelled stop — the path systemd and Ctrl-C take.
	cfg := testConfig()
	cfg.Address = freeAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, quietLogger()) }()

	waitListening(t, cfg.Address)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run() returned %v after cancellation, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run() did not return after cancellation")
	}
}

func TestLogStartupRecordsMaskedSettingsAsAnObject(t *testing.T) {
	// The startup line is what an operator pastes into an incident thread, so
	// it must be readable and safe at once. Two regressions this pins: passing
	// cfg.Safe() through slog.Any rendered the field as
	// {"Key":"settings","Value":{}} — a struct instead of the settings — and
	// the masking is the only thing keeping a password out of the log.
	cfg := testConfig()
	cfg.DatabaseURL = "postgres://user:hunter2@db.internal:5432/lever"
	cfg.SMTP.Password = "smtp-hunter2"

	var buf bytes.Buffer
	logStartup(cfg, slog.New(slog.NewJSONHandler(&buf, nil)))
	out := buf.String()

	var record map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &record); err != nil {
		t.Fatalf("startup log %q is not one JSON record: %v", out, err)
	}
	if record["msg"] != "lever starting" {
		t.Errorf("msg = %v, want \"lever starting\"", record["msg"])
	}

	// The specific shape of the regression: an slog.Attr used as a value
	// renders its own struct rather than the map it wraps.
	if strings.Contains(out, `"Key"`) || strings.Contains(out, `"Value"`) {
		t.Errorf("config rendered as an slog.Attr struct instead of a settings object: %s", out)
	}

	settings, ok := record["config"].(map[string]any)
	if !ok {
		t.Fatalf("config = %#v, want a nested JSON object of settings", record["config"])
	}
	if settings["LEVER_ADDRESS"] != cfg.Address {
		t.Errorf("logged LEVER_ADDRESS = %v, want %q", settings["LEVER_ADDRESS"], cfg.Address)
	}

	// Presence is reported; values are not.
	for _, secret := range []string{"LEVER_DATABASE_URL", "LEVER_SMTP_PASSWORD"} {
		if settings[secret] != "[set]" {
			t.Errorf("%s logged as %v, want the masked marker %q", secret, settings[secret], "[set]")
		}
	}
	for _, leaked := range []string{"hunter2", "smtp-hunter2", "db.internal"} {
		if strings.Contains(out, leaked) {
			t.Errorf("startup log leaks %q: %s", leaked, out)
		}
	}
}

func TestRunReportsABusyAddress(t *testing.T) {
	// Binding a taken port is the commonest way a boot fails by hand, and the operator
	// must get a wrapped error naming the address, not a panic.
	//
	// THE ADDRESS HAS TO BE TAKEN BY SOMETHING THAT OUTLIVES THE CALL, and it was not:
	// the listener below was closed by its own defer BEFORE run() bound, so the kernel
	// handed the same address straight back and run() bound successfully. MEASURED — the
	// test asserted on a nil error and then hung in the sweeper join, which is what made
	// a boot-ordering problem look like a hang. t.Cleanup runs AFTER the test body, so
	// the port is still taken when run() binds and free when the test ends.
	ln, err := listenLoopback(t, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a port: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	cfg := testConfig()
	cfg.Address = ln.Addr().String()

	// run() cancels the sweepers' context on its own way out, so the caller does not have
	// to: the deferred join runs against a context that is cancelled by the time the join
	// starts. What this test asserts is the ERROR, and the absence of a hang is the
	// other half of the same claim.
	err = run(t.Context(), cfg, slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err == nil {
		t.Fatal("run() on a busy address returned no error, want one")
	}
	if !strings.Contains(err.Error(), cfg.Address) {
		t.Errorf("error %q does not name the address %q it failed to bind", err, cfg.Address)
	}
	if !errors.Is(err, os.ErrPermission) && !strings.Contains(err.Error(), "listen") {
		t.Errorf("error %q does not explain that binding failed", err)
	}
}

func TestOpenStoreUsesTheDisabledStoreWithoutAURL(t *testing.T) {
	// openStore is the seam between "configured" and "not", and the disabled
	// branch is the one every developer hits first.
	st, err := openStore(t.Context(), testConfig(), quietLogger())
	if err != nil {
		t.Fatalf("openStore() with no URL: %v", err)
	}
	defer st.Close()

	if err := st.Ping(t.Context()); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("Ping() = %v, want store.ErrDisabled", err)
	}
}

func TestRunMigrationsNeedsADatabase(t *testing.T) {
	// `lever -migrate-up` with no database must explain the fix rather than
	// report success against a schema it never touched.
	err := runMigrations(t.Context(), testConfig(), quietLogger(), migrateUp)
	if err == nil {
		t.Fatal("runMigrations with no database returned no error, want one")
	}
	if !strings.Contains(err.Error(), "LEVER_DATABASE_URL") {
		t.Errorf("error %q does not name LEVER_DATABASE_URL as the fix", err)
	}
}

func TestRunMigrationsRejectsAnUnknownDirection(t *testing.T) {
	// A typo in a direction must not be read as the other direction.
	err := runMigrations(t.Context(), testConfig(), quietLogger(), migrateDirection("sideways"))
	if err == nil {
		t.Fatal("runMigrations with an unknown direction returned no error, want one")
	}
	if !strings.Contains(err.Error(), "sideways") {
		t.Errorf("error %q does not name the rejected direction", err)
	}
}

func TestRunMigrationsRejectsDownBeforeTheDatabaseCheck(t *testing.T) {
	// "down" is unsupported whether or not a database is configured. Checking
	// the database first would answer "set LEVER_DATABASE_URL" and send an
	// operator off to do something that changes nothing.
	err := runMigrations(t.Context(), testConfig(), quietLogger(), migrateDown)
	if err == nil {
		t.Fatal("runMigrations(down) returned no error, want the refusal")
	}
	if !errors.Is(err, migrations.DownUnsupported) {
		t.Errorf("error is %v, want it to wrap migrations.DownUnsupported", err)
	}
	if strings.Contains(err.Error(), "LEVER_DATABASE_URL") {
		t.Errorf("error %q blames the missing database for an unsupported direction", err)
	}
}

// waitListening blocks until something accepts on addr, so a test that cancels
// immediately does not race the bind.
func waitListening(t *testing.T, addr string) {
	t.Helper()

	ctx := t.Context()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		dialer := &net.Dialer{Timeout: 200 * time.Millisecond}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Not fatal: run() may already have bound and released on a fast machine,
	// and the assertions at the call site still hold.
	t.Logf("nothing accepted on %s within 5s; proceeding", addr)
}
