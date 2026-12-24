// `lever queue <pause|resume|status>` — operator control plane for
// notification_queue (ADR 0020).
//
// Dispatched BEFORE config.Load() (like `lever rewrap`) so an operator can
// pause, inspect, or resume the queue during an incident even when
// LEVER_SETTINGS_MASTER_KEY or unrelated serving configuration is unset or
// malformed. Authorization is host + database credential custody
// (LEVER_DATABASE_URL), matching `lever rewrap` and `lever -migrate`.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

const (
	queueControlOpTimeout   = 30 * time.Second
	queueControlDefaultWait = notify.QueueLease
	queueControlPollTick    = 500 * time.Millisecond
)

// queueControlStore is the narrow store seam the CLI subcommand requires so
// pause, resume, status, and -wait polling are unit-testable with no database.
type queueControlStore interface {
	PauseNotificationQueue(ctx context.Context, reason string) (store.NotificationQueueStatus, error)
	ResumeNotificationQueue(ctx context.Context) (store.NotificationQueueStatus, error)
	NotificationQueueControlStatus(ctx context.Context) (store.NotificationQueueStatus, error)
}

var _ queueControlStore = (*store.PG)(nil)

// runQueueControl is the CLI entry point dispatched from main(). It returns an
// error instead of calling os.Exit or panic.
func runQueueControl(args []string) error {
	return runQueueControlIO(args, os.Stdout, os.Stderr, openQueueControlStore)
}

type queueControlOptions struct {
	action      string
	reason      string
	wait        bool
	waitTimeout time.Duration
	pollEvery   time.Duration
}

func parseQueueControlArgs(args []string, stderr io.Writer) (*queueControlOptions, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("missing subcommand: expected one of pause, resume, status")
	}
	action := args[0]
	opts := &queueControlOptions{
		action:      action,
		waitTimeout: queueControlDefaultWait,
		pollEvery:   queueControlPollTick,
	}

	fs := flag.NewFlagSet("queue "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)

	switch action {
	case "pause":
		fs.StringVar(&opts.reason, "reason", "", "optional non-secret operator note for pausing the queue")
		fs.BoolVar(&opts.wait, "wait", false, "wait for in-flight sending rows to finish before returning")
		fs.DurationVar(&opts.waitTimeout, "wait-timeout", queueControlDefaultWait, "maximum time to wait for in-flight rows when -wait is set")
	case "resume", "status":
		// No flags.
	default:
		return nil, fmt.Errorf("unknown subcommand %q: expected one of pause, resume, status", action)
	}

	if err := fs.Parse(args[1:]); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional argument(s): %s", strings.Join(fs.Args(), " "))
	}
	if opts.wait && opts.waitTimeout <= 0 {
		return nil, fmt.Errorf("-wait-timeout must be positive, got %v", opts.waitTimeout)
	}
	return opts, nil
}

// openQueueControlStore opens the PostgreSQL store using LEVER_DATABASE_URL
// and LEVER_DATABASE_TIMEOUT validated with the same helpers config.Load uses,
// without calling config.Load so unrelated broken env vars cannot block an
// emergency pause.
func openQueueControlStore(ctx context.Context, logger *slog.Logger) (queueControlStore, func(), error) {
	cfg := &config.Config{DatabaseTimeout: 5 * time.Second}
	if v, ok := os.LookupEnv(envRewrapDatabaseURL); ok && v != "" {
		if err := config.ValidateDatabaseURL(v); err != nil {
			return nil, nil, fmt.Errorf("%s is invalid: %w (the value is not echoed: it carries a password)", envRewrapDatabaseURL, err)
		}
		cfg.DatabaseURL = v
	}
	if v, ok := os.LookupEnv(envRewrapDatabaseTimeout); ok && v != "" {
		d, err := config.ParseDatabaseTimeout(v)
		if err != nil {
			return nil, nil, fmt.Errorf("%s is invalid: %w", envRewrapDatabaseTimeout, err)
		}
		cfg.DatabaseTimeout = d
	}

	st, err := openStore(ctx, cfg, logger)
	if err != nil {
		return nil, nil, err
	}
	pg, ok := st.(*store.PG)
	if !ok {
		st.Close()
		return nil, nil, fmt.Errorf("need a postgres store, got driver %q: set LEVER_DATABASE_URL", st.Driver())
	}
	return pg, st.Close, nil
}

type queueControlOpener func(ctx context.Context, logger *slog.Logger) (queueControlStore, func(), error)

func runQueueControlIO(args []string, stdout, stderr io.Writer, opener queueControlOpener) error {
	opts, err := parseQueueControlArgs(args, stderr)
	if err != nil {
		return err
	}

	timeout := queueControlOpTimeout
	if opts.wait && opts.waitTimeout+queueControlOpTimeout > timeout {
		timeout = opts.waitTimeout + queueControlOpTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	st, cleanup, err := opener(ctx, logger)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	return executeQueueControl(ctx, st, opts, stdout)
}

func executeQueueControl(ctx context.Context, st queueControlStore, opts *queueControlOptions, stdout io.Writer) error {
	switch opts.action {
	case "status":
		status, err := st.NotificationQueueControlStatus(ctx)
		if err != nil {
			return fmt.Errorf("read status failed (error type %T)", err)
		}
		printQueueStatus(stdout, "status", status)
		return nil

	case "resume":
		status, err := st.ResumeNotificationQueue(ctx)
		if err != nil {
			return fmt.Errorf("resume failed (error type %T)", err)
		}
		printQueueStatus(stdout, "resumed", status)
		return nil

	case "pause":
		status, err := st.PauseNotificationQueue(ctx, opts.reason)
		if err != nil {
			return fmt.Errorf("pause failed (error type %T)", err)
		}
		if opts.wait && status.InFlight > 0 {
			var waitErr error
			status, waitErr = waitForInFlightDrain(ctx, st, opts.waitTimeout, opts.pollEvery, status)
			if waitErr != nil {
				printQueueStatus(stdout, "paused", status)
				return waitErr
			}
		}
		printQueueStatus(stdout, "paused", status)
		return nil

	default:
		return fmt.Errorf("unknown subcommand %q", opts.action)
	}
}

func waitForInFlightDrain(ctx context.Context, st queueControlStore, timeout, pollEvery time.Duration, last store.NotificationQueueStatus) (store.NotificationQueueStatus, error) {
	if pollEvery <= 0 {
		pollEvery = queueControlPollTick
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
				return last, fmt.Errorf("timed out waiting for %d in-flight notification(s) to finish after %v", last.InFlight, timeout)
			}
			return last, waitCtx.Err()
		case <-ticker.C:
			status, err := st.NotificationQueueControlStatus(waitCtx)
			if err != nil {
				if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
					return last, fmt.Errorf("timed out waiting for %d in-flight notification(s) to finish after %v", last.InFlight, timeout)
				}
				return last, fmt.Errorf("poll status failed (error type %T)", err)
			}
			last = status
			if !status.Paused {
				return status, fmt.Errorf("queue was resumed concurrently while waiting for in-flight notifications to drain")
			}
			if status.InFlight == 0 {
				return status, nil
			}
		}
	}
}

func printQueueStatus(w io.Writer, verb string, s store.NotificationQueueStatus) {
	pausedAt := "none"
	if s.PausedAt != nil {
		pausedAt = s.PausedAt.UTC().Format(time.RFC3339)
	}
	reason := s.PausedReason
	if reason == "" {
		reason = "none"
	}
	_, _ = fmt.Fprintf(w, "queue %s: paused=%t paused_at=%s reason=%q in_flight=%d pending=%d dead=%d\n",
		verb, s.Paused, pausedAt, reason, s.InFlight, s.Pending, s.Dead)
}
