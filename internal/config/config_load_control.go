// Package config loads lever's runtime configuration from environment
// variables. It is a leaf package: everything may import it, it imports
// nothing of ours.
//
// Every value has a default that lets lever boot with an empty environment,
// because the local development loop and the automated tests must run without
// PostgreSQL or SMTP. A missing or invalid value yields a typed *Error naming
// the offending variable; this package never calls os.Exit or panic.
//
// This file holds the control-session environment keys: LEVER_CONTROL_COMMAND_
// WINDOW and the control family's loader registrations, split out of
// config_load.go when that file crossed AGENTS.md's 600-line tripwire.
//
// THE SEAM IS THE SUBJECT, not the line count: config_load.go's load() names
// every variable it accepts, and the control family (presence TTL, presence
// sweep, re-check interval, command burst, and now the command window) is one
// family with its own defaults and its own validation shape — durations that
// refuse zero, an int that accepts zero as "disabled". Keeping them in one file
// means a reader looking for "how long before a revoked Target loses its
// stream" finds one file rather than a section in the middle of the general
// loader.
//
// WHAT STAYS IN config_load.go: the general defaults literal entries for the
// control keys (they are part of the one Config literal load() builds), and the
// other key families. What moves HERE: the key constants for the control
// window, the default, and the loader registration for LEVER_CONTROL_COMMAND_
// WINDOW. The other four control keys stay in config_load.go because they were
// already there and the file is not being re-arranged beyond what the new key
// needs.
package config

import (
	"fmt"
	"strconv"
	"time"
)

// keyControlCommandWindow is the refill period of the control command rate
// limiter, from LEVER_CONTROL_COMMAND_WINDOW.
//
// IT IS THE AttemptBudget.Interval HALF of the control command budget: Burst
// (LEVER_CONTROL_COMMAND_BURST) is how many commands one Controller may dispatch
// at once, and this is the minimum gap between refills once that burst is spent.
// The pair is what makes the burst a rate rather than a one-shot allowance.
//
// ZERO IS REFUSED, not accepted as "off", because a zero interval in
// internal/ratelimit's New means the budget is disabled — and a disabled control
// command budget is the fail-open reading the control surface cannot afford.
// The default is one minute: ten commands at once, then one per minute, which is
// a rate bound on a Controller dispatching commands, not an abuse control on an
// unauthenticated client.
const keyControlCommandWindow = "LEVER_CONTROL_COMMAND_WINDOW"

// defaultControlCommandWindow is the value load() assigns when the variable is
// absent. One minute, matching server.ControlDeps' own default for a
// hand-built set that carries a zero.
const defaultControlCommandWindow = time.Minute

// registerControlCommandWindow registers LEVER_CONTROL_COMMAND_WINDOW with the
// loader. It is called from load() beside the other control keys.
//
// THE SHAPE IS keySessionTTL's `d <= 0` refusal, not keyClaimInterval's `d < 0`
// acceptance: zero here would disable the budget, and "the control command
// budget is disabled" is not a configuration an operator may choose silently —
// it is the fail-open reading ADR 0012 argues against. A negative value is
// refused for the same reason.
func registerControlCommandWindow(l *loader, cfg *Config) {
	l.field(keyControlCommandWindow, func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("must be a Go duration such as 1m or 90s")
		}
		if d <= 0 {
			return fmt.Errorf("must be greater than zero")
		}
		cfg.ControlCommandWindow = d
		return nil
	})
}

// parseControlCommandBurst is the int parser for LEVER_CONTROL_COMMAND_BURST,
// extracted so the control family's registrations read as one block.
//
// ZERO IS ACCEPTED AND DISABLES THE LIMITER, matching a zero ClaimBurst or
// LoginBurst. It is safe because internal/ratelimit's New decides its own
// disabled case rather than delegating to rate.Every(0), which is Inf.
func parseControlCommandBurst(v string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("must be a whole number of commands")
	}
	if n < 0 {
		return 0, fmt.Errorf("must not be negative, or 0 to disable the control command budget")
	}
	return n, nil
}
