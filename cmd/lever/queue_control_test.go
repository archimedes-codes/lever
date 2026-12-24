package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/store"
)

type fakeQueueControlStore struct {
	mu           sync.Mutex
	status       store.NotificationQueueStatus
	pauseErr     error
	resumeErr    error
	statusErr    error
	statusChecks int
	drainAfter   int
	resumeAfter  int
	lastReason   string
}

func (f *fakeQueueControlStore) PauseNotificationQueue(_ context.Context, reason string) (store.NotificationQueueStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastReason = reason
	if f.pauseErr != nil {
		return store.NotificationQueueStatus{}, f.pauseErr
	}
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	f.status.Paused = true
	if f.status.PausedAt == nil {
		f.status.PausedAt = &now
	}
	if reason != "" {
		f.status.PausedReason = reason
	}
	return f.status, nil
}

func (f *fakeQueueControlStore) ResumeNotificationQueue(_ context.Context) (store.NotificationQueueStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resumeErr != nil {
		return store.NotificationQueueStatus{}, f.resumeErr
	}
	f.status.Paused = false
	f.status.PausedAt = nil
	f.status.PausedReason = ""
	return f.status, nil
}

func (f *fakeQueueControlStore) NotificationQueueControlStatus(_ context.Context) (store.NotificationQueueStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusChecks++
	if f.statusErr != nil {
		return store.NotificationQueueStatus{}, f.statusErr
	}
	if f.drainAfter > 0 && f.statusChecks >= f.drainAfter {
		f.status.InFlight = 0
	}
	if f.resumeAfter > 0 && f.statusChecks >= f.resumeAfter {
		f.status.Paused = false
		f.status.InFlight = 0
	}
	return f.status, nil
}

func TestQueueControlPauseResumeAndStatus(t *testing.T) {
	fake := &fakeQueueControlStore{
		status: store.NotificationQueueStatus{InFlight: 0, Pending: 4, Dead: 1},
	}
	opener := func(_ context.Context, _ *slog.Logger) (queueControlStore, func(), error) {
		return fake, nil, nil
	}

	var out, errBuf bytes.Buffer
	if err := runQueueControlIO([]string{"pause", "-reason", "credential-rotation"}, &out, &errBuf, opener); err != nil {
		t.Fatalf("pause failed: %v", err)
	}
	if !strings.Contains(out.String(), `queue paused: paused=true`) || !strings.Contains(out.String(), `reason="credential-rotation"`) {
		t.Errorf("unexpected pause stdout: %q", out.String())
	}

	out.Reset()
	if err := runQueueControlIO([]string{"status"}, &out, &errBuf, opener); err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if !strings.Contains(out.String(), `queue status: paused=true`) || !strings.Contains(out.String(), `pending=4 dead=1`) {
		t.Errorf("unexpected status stdout: %q", out.String())
	}

	out.Reset()
	if err := runQueueControlIO([]string{"resume"}, &out, &errBuf, opener); err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	if !strings.Contains(out.String(), `queue resumed: paused=false`) {
		t.Errorf("unexpected resume stdout: %q", out.String())
	}
}

func TestQueueControlPauseWaitDrainsOrTimesOut(t *testing.T) {
	t.Run("waits until in-flight drops to zero", func(t *testing.T) {
		fake := &fakeQueueControlStore{
			status:     store.NotificationQueueStatus{InFlight: 2, Pending: 5},
			drainAfter: 2,
		}
		var out bytes.Buffer
		opts := &queueControlOptions{
			action:      "pause",
			reason:      "incident",
			wait:        true,
			waitTimeout: time.Second,
			pollEvery:   5 * time.Millisecond,
		}
		if err := executeQueueControl(context.Background(), fake, opts, &out); err != nil {
			t.Fatalf("executeQueueControl(pause -wait) err = %v", err)
		}
		if !strings.Contains(out.String(), "in_flight=0") {
			t.Errorf("stdout = %q, want in_flight=0 after drain", out.String())
		}
	})

	t.Run("returns error when in-flight does not drain within timeout", func(t *testing.T) {
		fake := &fakeQueueControlStore{
			status: store.NotificationQueueStatus{InFlight: 1, Pending: 3},
		}
		var out bytes.Buffer
		opts := &queueControlOptions{
			action:      "pause",
			wait:        true,
			waitTimeout: 30 * time.Millisecond,
			pollEvery:   5 * time.Millisecond,
		}
		err := executeQueueControl(context.Background(), fake, opts, &out)
		if err == nil || !strings.Contains(err.Error(), "timed out waiting for 1 in-flight") {
			t.Fatalf("err = %v, want timeout error mentioning 1 in-flight", err)
		}
		if !strings.Contains(out.String(), "paused=true") {
			t.Errorf("stdout = %q, want paused status printed even on wait timeout", out.String())
		}
	})

	t.Run("returns error when queue is resumed concurrently while waiting", func(t *testing.T) {
		fake := &fakeQueueControlStore{
			status:      store.NotificationQueueStatus{InFlight: 1, Pending: 2},
			resumeAfter: 1,
		}
		var out bytes.Buffer
		opts := &queueControlOptions{
			action:      "pause",
			wait:        true,
			waitTimeout: time.Second,
			pollEvery:   5 * time.Millisecond,
		}
		err := executeQueueControl(context.Background(), fake, opts, &out)
		if err == nil || !strings.Contains(err.Error(), "resumed concurrently") {
			t.Fatalf("err = %v, want concurrent-resume error", err)
		}
	})
}

func TestQueueControlRejectsInvalidArgsAndWithholdsDriverErrorText(t *testing.T) {
	const canary = "postgres://user:supersecret@db.internal/lever"
	fake := &fakeQueueControlStore{pauseErr: errors.New(canary)}
	opener := func(_ context.Context, _ *slog.Logger) (queueControlStore, func(), error) {
		return fake, nil, nil
	}

	var out, errBuf bytes.Buffer
	err := runQueueControlIO([]string{"pause"}, &out, &errBuf, opener)
	if err == nil {
		t.Fatal("expected error from failing pause")
	}
	if strings.Contains(err.Error(), canary) {
		t.Errorf("error leaked driver text: %v", err)
	}

	if err := runQueueControlIO(nil, &out, &errBuf, opener); err == nil {
		t.Error("expected error for missing subcommand")
	}
	if err := runQueueControlIO([]string{"unknown"}, &out, &errBuf, opener); err == nil {
		t.Error("expected error for unknown subcommand")
	}
	if err := runQueueControlIO([]string{"pause", "-wait", "-wait-timeout", "0s"}, &out, &errBuf, opener); err == nil {
		t.Error("expected error for non-positive -wait-timeout")
	}
}
