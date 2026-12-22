package notify

// Tests for the Discord channel's wait=false wire contract.
//
// Discord's Execute Webhook DEFAULTS to wait=false, so a client that omitted the
// parameter would behave identically today and silently change the semantics if
// Discord ever flipped the default. The production code sets the parameter
// EXPLICITLY (withWaitFalse) so the intent — "accepted, not persisted" — is
// visible at the call site. These tests pin that the explicit parameter reaches
// the wire, that an existing query string on the webhook URL is preserved, and
// that the helper itself handles every shape.
//
// The wire tests drive the REAL Send against the loopback fixture through the
// channel's own client, exactly like discord_test.go does. The helper tests pin
// withWaitFalse directly, including the parse-failure arm that cannot be driven
// through a live request.
//
// This file is a sibling of discord_test.go because that file crossed the
// 600-line tripwire when these tests were added; per AGENTS.md the split happens
// in the commit that grows the file.

import (
	"context"
	"net/http"
	"net/url"
	"testing"
)

// TestDiscordSendsWaitFalseExplicitlyOnTheWire pins that the outgoing request
// carries `wait=false` as an explicit query parameter — not merely that a 204 is
// treated as success.
//
// The second subtest pins that an EXISTING query string on the webhook URL is
// preserved: a webhook URL with `?thread_id=42` must come out as
// `?thread_id=42&wait=false`, not have its query dropped or overwritten.
func TestDiscordSendsWaitFalseExplicitlyOnTheWire(t *testing.T) {
	t.Run("wait=false is set on a bare webhook URL", func(t *testing.T) {
		fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusNoContent})
		channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
		fake.serveDiscord(t, channel)

		if err := channel.Send(context.Background(), discordMessage()); err != nil {
			t.Fatalf("Send over a 204 failed: %v", err)
		}
		call := fake.lastCall()
		q, err := url.ParseQuery(call.rawQuery)
		if err != nil {
			t.Fatalf("the outgoing query %q does not parse: %v", call.rawQuery, err)
		}
		if got := q.Get("wait"); got != "false" {
			t.Errorf("the outgoing query's wait = %q, want \"false\": the parameter must be sent EXPLICITLY, not relied on as a default (raw query %q)", got, call.rawQuery)
		}
	})

	t.Run("an existing query string is preserved", func(t *testing.T) {
		fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusNoContent})
		channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture + "?thread_id=42")
		fake.serveDiscord(t, channel)

		if err := channel.Send(context.Background(), discordMessage()); err != nil {
			t.Fatalf("Send over a 204 failed: %v", err)
		}
		call := fake.lastCall()
		q, err := url.ParseQuery(call.rawQuery)
		if err != nil {
			t.Fatalf("the outgoing query %q does not parse: %v", call.rawQuery, err)
		}
		if got := q.Get("wait"); got != "false" {
			t.Errorf("the outgoing query's wait = %q, want \"false\" (raw query %q)", got, call.rawQuery)
		}
		if got := q.Get("thread_id"); got != "42" {
			t.Errorf("the outgoing query's thread_id = %q, want \"42\": withWaitFalse must preserve an existing query string, not drop it (raw query %q)", got, call.rawQuery)
		}
	})
}

// TestDiscordWaitFalseHelperPinsTheQueryRewrite pins withWaitFalse directly:
// it sets wait=false, preserves an existing query string, overwrites a
// conflicting wait value, and returns the input unchanged when the URL cannot
// be parsed.
func TestDiscordWaitFalseHelperPinsTheQueryRewrite(t *testing.T) {
	t.Run("sets wait=false on a bare URL", func(t *testing.T) {
		got := withWaitFalse("https://discord.com/api/webhooks/1/token")
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("withWaitFalse returned an unparseable URL %q: %v", got, err)
		}
		if u.Query().Get("wait") != "false" {
			t.Errorf("withWaitFalse(%q) produced query %q, want wait=false", got, u.RawQuery)
		}
	})

	t.Run("preserves an existing query string", func(t *testing.T) {
		got := withWaitFalse("https://discord.com/api/webhooks/1/token?thread_id=42")
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("withWaitFalse returned an unparseable URL %q: %v", got, err)
		}
		if u.Query().Get("wait") != "false" {
			t.Errorf("withWaitFalse produced query %q, want wait=false", u.RawQuery)
		}
		if u.Query().Get("thread_id") != "42" {
			t.Errorf("withWaitFalse dropped the existing thread_id: query = %q", u.RawQuery)
		}
	})

	t.Run("overwrites a conflicting wait value", func(t *testing.T) {
		got := withWaitFalse("https://discord.com/api/webhooks/1/token?wait=true")
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("withWaitFalse returned an unparseable URL %q: %v", got, err)
		}
		if u.Query().Get("wait") != "false" {
			t.Errorf("withWaitFalse left wait=%q, want \"false\": the explicit parameter must win", u.Query().Get("wait"))
		}
	})

	t.Run("returns an unparseable URL unchanged", func(t *testing.T) {
		const bad = "://not a url"
		if got := withWaitFalse(bad); got != bad {
			t.Errorf("withWaitFalse(%q) = %q, want the input unchanged when the URL cannot be parsed", bad, got)
		}
	})
}
