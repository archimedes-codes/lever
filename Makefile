# lever — build, test and lint entry points.
#
# Every target prints the command it runs, so a reader of a CI log (or of
# `make ci` output on their own machine) can copy the failing command out and
# run it directly. Nothing here is quiet on purpose.
#
# `make ci` is the gate AGENTS.md points at: fmt-check -> vet -> lint ->
# test-race -> test-js. The last two are the test gates: test-race runs the Go
# suite under the race detector, and test-js executes the browser assets
# internal/web/static/sync.js and internal/web/static/sync-dom.js in node:vm —
# the one place in the tree where the JavaScript actually RUNS rather than being
# read as text.

# ---- Build metadata ----------------------------------------------------------

# VERSION is `git describe --tags --always --dirty`: the nearest tag, or the
# short SHA plus "-dirty" when the repo has no tags yet (which is lever today —
# `--always` makes the SHA fallback win before the `|| echo dev` does, so a
# pre-tag build reports a SHA rather than the word "dev"). COMMIT is the short
# SHA. Both are stamped into main.version / main.commit and reported by
# GET /v1/version, and an unstamped `go build` reports "dev"/"unknown".
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

BIN      := bin/lever
LDFLAGS  := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)
GOFLAGS  := -trimpath

# DATABASE_URL is what the integration tests and the migration targets connect
# with. Override it: `make test-integration DATABASE_URL=postgres://...`.
#
# THE DEFAULT BELOW IS A DEV/CI VALUE AND NOT A RECOMMENDATION. It exists to
# match `make db-up`'s throwaway `postgres:16-alpine` — the db-up target further
# down, which takes its image from PG_IMAGE — which is started with no TLS option
# at all, so `sslmode=disable` is the only value that speaks to it. `disable` is
# one of the postures lever refuses under
# LEVER_ENV=prod (checkDatabaseTLS, internal/config/config_dbtls.go), and
# DO NOT export LEVER_ENV=prod for a local run against that container: the two
# are contradictory, not merely unusual. The policy and the accepted values are
# docs/deployment.md; the decision is ADR 0013.
#
# NOTHING HERE CAN BE REDDENED BY THAT PROD-ONLY RULE, and the reason is
# structural rather than hopeful, so a reader need not go and check:
#
#   - Every target that consumes this variable runs with LEVER_ENV UNSET, so
#     it resolves to EnvDev and the rule's first line returns nil. The four
#     consumers are the four targets test-integration, migrate-up, migrate-down
#     and verify-integration, cited BY NAME rather than by line: a line number
#     here went stale in the diff that added it, and a target name cannot.
#   - The integration targets are ALSO safe with or without the build tag,
#     because NO file behind `//go:build integration` calls config.Load():
#     they build `config.Config{DatabaseURL: …}` literals for store.Open, or
#     hand the URL straight to pgxpool.ParseConfig. The rule lives in
#     config.Load()'s tail, so it cannot reach them from either side of the
#     tag.
#
# DO NOT CHANGE THE VALUE ITSELF. It is the container's own credential and
# database name; editing it breaks `make test-integration`, `make migrate-up`
# and `make verify-integration` against the local container.
DATABASE_URL ?= postgres://lever:lever@localhost:5432/lever?sslmode=disable

.DEFAULT_GOAL := help

# ---- Help -------------------------------------------------------------------

.PHONY: help
help: ## Show this help.
	@echo "lever — targets:"
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "  ci runs fmt-check -> vet -> lint -> test-race -> test-js."
	@echo "  Everything boots without a database; set DATABASE_URL for the"
	@echo "  migration and integration targets."

# ---- Build ------------------------------------------------------------------

.PHONY: build
build: ## Build the lever binary into bin/.
	@echo "==> go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/lever"
	@mkdir -p bin
	go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/lever

.PHONY: run
run: ## Build and run lever locally (no database required).
	@echo "==> $(BIN) — press Ctrl-C to stop"
	$(MAKE) --no-print-directory build
	LEVER_LOG_LEVEL=debug ./$(BIN)

.PHONY: clean
clean: ## Remove build and coverage output.
	@echo "==> rm -rf bin dist coverage.out"
	rm -rf bin dist coverage.out

# ---- Test -------------------------------------------------------------------

.PHONY: test
test: ## Run every test that needs no database (the default loop).
	@echo "==> go test ./..."
	go test ./...

.PHONY: test-unit
test-unit: ## The same tests, verbosely — count '--- PASS' to prove they ran.
	@echo "==> go test -v ./... (no integration tag, so no database is needed)"
	go test -v ./...

.PHONY: test-race
test-race: ## Run the tests under the race detector.
	@echo "==> go test -race ./..."
	go test -race ./...

# test-js executes the browser assets internal/web/static/sync.js (the pure
# crypto half) and internal/web/static/sync-dom.js (the DOM, fetch and state
# half) in node:vm against fixed, non-secret WebCrypto vectors and a minimal
# fake DOM. It needs Node 22 or newer (for globalThis.crypto and node:test) and
# NOTHING else: no npm install, no package.json, no lockfile. The test files
# live at internal/web/sync_crypto_test.js and internal/web/sync_dom_test.js,
# OUTSIDE static/, so render.go's `//go:embed static/*` would embed them if they
# were placed there. They live beside render.go instead. The tests run the assets' actual source — not a
# reimplementation — so a framing change in an asset fails here rather than in
# a browser.
.PHONY: test-js
test-js: ## Run the browser asset tests with Node's built-in test runner.
	@echo "==> node --test internal/web/sync_crypto_test.js internal/web/sync_dom_test.js"
	@command -v node >/dev/null 2>&1 || { \
		echo "node is not installed, and 'test-js' cannot pass without it."; \
		echo "Install Node 22 or newer from https://nodejs.org/ — the tests use"; \
		echo "node:test, node:vm and the global WebCrypto, with no npm packages."; \
		exit 127; \
	}
	node --test internal/web/sync_crypto_test.js internal/web/sync_dom_test.js

.PHONY: test-integration
test-integration: ## Run the integration tests against DATABASE_URL (needs Postgres).
	@echo "==> go test -tags integration -v ./... (DATABASE_URL is redacted here on purpose)"
	LEVER_DATABASE_URL='$(DATABASE_URL)' go test -tags integration -v ./...

.PHONY: cover
cover: ## Write and summarise a coverage profile.
	@echo "==> go test -coverprofile=coverage.out ./... && go tool cover"
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1
	@echo "    go tool cover -html=coverage.out -o coverage.html for the annotated source"

# ---- Quality ----------------------------------------------------------------

.PHONY: fmt
fmt: ## Format all Go files.
	@echo "==> gofmt -w ."
	gofmt -w .

.PHONY: fmt-check
fmt-check: ## Fail if any Go file is not gofmt-clean.
	@echo "==> gofmt -l ."
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "not gofmt-clean, run 'make fmt':"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

.PHONY: vet
vet: ## Run go vet over the whole module, including the integration tag.
	@echo "==> go vet ./... && go vet -tags integration ./..."
	go vet ./...
	go vet -tags integration ./...

.PHONY: lint
lint: ## Run golangci-lint (install it first; this fails loudly if absent).
	@echo "==> golangci-lint run ./..."
	@command -v golangci-lint >/dev/null 2>&1 || { \
		echo "golangci-lint is not installed, and 'lint' cannot pass without it."; \
		echo "Install it (v2.15 or newer — the release whose analysis core can"; \
		echo "decode this toolchain's export data; older v2 releases lint nothing)"; \
		echo "from https://golangci-lint.run/welcome/install/ , e.g.:"; \
		echo "  curl -sSfL https://raw.githubusercontent.com/golangci-lint/golangci-lint/master/install.sh | sh -s -- -b \$$(go env GOPATH)/bin"; \
		echo "  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0"; \
		echo "  (on Fedora/RHEL: dnf install golangci-lint)"; \
		exit 127; \
	}
	golangci-lint run ./...
	# The integration-tagged files are counted BY COMMAND, not by number: they are
	# `grep -rl '//go:build integration' --include='*.go' . | wc -l` and the module's
	# whole Go set is `find . -name '*.go' | wc -l`. (An earlier revision of this
	# comment asserted "22 of 290 … a 268-of-290 gate", and only the numerator was
	# ever wrong: at the revision that wrote it, 054e7cb, the tagged count was
	# already 31 — not 22. The DENOMINATOR was right there, exactly 290, and its
	# half of the gate with it — 290 - 31 = 259, not 268. The module has grown since,
	# so a bare count is stale here too, whichever figure is quoted. A stale count is exactly the
	# shape of drift this file's DATABASE_URL block warns about, so the command
	# stands in place of its output.) Linting only untagged files is a partial gate
	# that reports green while the integration tests go unlinted, which is the
	# quiet-failure shape this file's header warns about. Both invocations run: the
	# second adds the tag, it does not replace.
	golangci-lint run --build-tags integration ./...

.PHONY: ci
ci: ## The gate: fmt-check -> vet -> lint -> test-race -> test-js.
	@echo "==> make ci: fmt-check -> vet -> lint -> test-race -> test-js"
	@$(MAKE) --no-print-directory fmt-check
	@$(MAKE) --no-print-directory vet
	@$(MAKE) --no-print-directory lint
	@$(MAKE) --no-print-directory test-race
	@$(MAKE) --no-print-directory test-js
	@echo "==> ci passed"

# ---- Migrations -------------------------------------------------------------

.PHONY: migrate-up
migrate-up: ## Apply pending migrations against DATABASE_URL.
	@echo "==> $(BIN) -migrate up (DATABASE_URL is redacted here on purpose)"
	$(MAKE) --no-print-directory build
	LEVER_DATABASE_URL='$(DATABASE_URL)' ./$(BIN) -migrate up

.PHONY: migrate-down
migrate-down: ## Refuse to unwind migrations, with the reason (there are no down migrations).
	@echo "==> $(BIN) -migrate down — expected to fail; see ARCHITECTURE.md, 'Rolling back'"
	$(MAKE) --no-print-directory build
	LEVER_DATABASE_URL='$(DATABASE_URL)' ./$(BIN) -migrate down

# ---- Local database ---------------------------------------------------------
# The integration tests skip without LEVER_DATABASE_URL, so this container is a
# convenience, never a requirement. internal/store/*_integration_test.go points
# at `make db-up` by name, so the target exists.
#
# THE RUNTIME IS DISCOVERED, NOT ASSUMED, AND THAT IS THE POINT OF THE CHANGE.
# These targets hard-coded `docker`, and the box that wrote the notification-queue
# integration tests had podman and no docker. `make db-up` therefore failed, the
# tests skipped, and the suite that proves the durable queue's retry cycle went
# unrun for the whole card.
#
# WHY THAT IS QUIET, stated precisely, because the obvious story is wrong. It is
# NOT that a failed database connection reports as a pass: with the integration
# tag and an unreachable URL, the tests FAIL loudly. Measured 2026-12-15 at
# 054e7cb: 95 via `make test-integration`, 101 forced with -count=1 — the two
# differ because `go test` caches results per package set, and neither figure
# should be quoted without its date and its commit. (This comment read "97
# (measured)" until it was re-measured; "(measured)" with no date and no commit
# attached is what let it drift.) The quiet case is
# the `t.Skip` one — every one of these tests calls t.Skip when LEVER_DATABASE_URL
# is UNSET, and `go test` prints `ok` for a package whose tests all skipped, exactly
# as it does for one that passed. A skipped test is indistinguishable from a green
# one in the summary line, and 'ok' is what a reader skimming for trouble looks for.
# So the two habits that matter are: run `make db-up` first, and count PASSes with
# `make verify-integration` rather than reading `ok`.

# CONTAINER_RUNTIME is the first of docker/podman that is on PATH. Override it:
# `make db-up CONTAINER_RUNTIME=podman`. Every target below goes through it, so a
# third runtime means editing one line.
#
# THE PROBES ARE BRACED, AND THAT IS NOT DECORATION. `&&` and `||` have EQUAL
# precedence in shell and associate left, so an unbraced `A && echo a || B && echo b ||
# echo none` parses as `((A && echo a) || B) && echo b) || echo none`. Measured against
# a stub, the unbraced form was WRONG IN TWO OF THE FOUR REAL CONFIGURATIONS:
#
#   PATH holding docker + podman  -> "docker\npodman"
#   PATH holding docker ONLY      -> "docker\npodman"   (podman's probe is skipped, but
#                                                         `echo podman` still succeeds,
#                                                         so the `|| echo none` arm runs
#                                                         and appends the word anyway)
#   PATH holding podman only      -> "podman"           (accidentally right)
#   PATH holding neither          -> "none"             (right)
#
# A two-word value means `make db-up` runs `docker podman run ...` and fails with the
# runtime's own "unknown command podman", which reads like a bug in the Makefile's
# arguments rather than in its shell logic. Braced, all four yield exactly one word.
# Note the shape of the mistake: it is invisible on a podman-only box, which is what
# this box is, and it appears on the more common configuration.
CONTAINER_RUNTIME ?= $(shell { command -v docker >/dev/null 2>&1 && echo docker; } || \
                              { command -v podman  >/dev/null 2>&1 && echo podman; } || \
                              echo none)

# PG_IMAGE is spelled once because db-up's echo used to print the short name while the
# recipe pulled the fully-qualified one, and a reader diffing the two could not tell
# whether that was deliberate.
PG_IMAGE := docker.io/library/postgres:16-alpine

.PHONY: db-up
db-up: ## Start a throwaway PostgreSQL 16 for the integration tests.
	@test "$(CONTAINER_RUNTIME)" != none || { \
		echo "no container runtime found: need docker or podman on PATH."; \
		echo "The integration tests SKIP without a database, which looks exactly like"; \
		echo "passing in 'go test ./...' output — so run them against a real Postgres"; \
		echo "before trusting anything that depends on it."; \
		exit 1; }
	@echo "==> $(CONTAINER_RUNTIME) run $(PG_IMAGE) on :5432 (user/pass/db: lever)"
	# Idempotency: --rm only cleans up on exit, so a container stopped some
	# other way still holds the name "lever-pg" and the run below would
	# fail with a name conflict. Remove any stale container first; tolerate the
	# common case where none exists.
	-$(CONTAINER_RUNTIME) rm -f lever-pg >/dev/null 2>&1
	$(CONTAINER_RUNTIME) run -d --name lever-pg --rm \
		-e POSTGRES_USER=lever -e POSTGRES_PASSWORD=lever -e POSTGRES_DB=lever \
		-p 5432:5432 $(PG_IMAGE)
	@echo "    then: make test-integration  (DATABASE_URL defaults to this container)"

.PHONY: db-down
db-down: ## Stop the throwaway PostgreSQL started by db-up.
	@echo "==> $(CONTAINER_RUNTIME) stop lever-pg"
	-$(CONTAINER_RUNTIME) stop lever-pg

# verify-integration is the countermeasure named above: it runs the same suite but
# counts PASS/FAIL/SKIP instead of letting a reader interpret 'ok'.
.PHONY: verify-integration
verify-integration: ## Run the integration tests and prove they actually ran.
	@echo "==> go test -tags integration -count=1 -v ./... (counting PASSes, not trusting 'ok')"
	@log=$$(mktemp -t lever-integration.XXXXXX); \
	LEVER_DATABASE_URL='$(DATABASE_URL)' go test -tags integration -count=1 -v ./... \
		> $$log 2>&1; \
		status=$$?; \
		passed=$$(grep -c -- '--- PASS' $$log || true); \
		failed=$$(grep -c -- '--- FAIL' $$log || true); \
		skipped=$$(grep -c -- '--- SKIP' $$log || true); \
		echo "    $$passed PASS, $$failed FAIL, $$skipped SKIP  (log: $$log)"; \
		if [ "$$skipped" -gt 0 ]; then \
			echo "    $$skipped test(s) SKIPPED — a database was expected and not found."; \
			echo "    A skip is not a pass. Run 'make db-up' first."; \
		fi; \
		if [ "$$failed" -gt 0 ]; then grep -- '--- FAIL' $$log; fi; \
		exit $$status

# ---- Container --------------------------------------------------------------

# docker-build goes through $(CONTAINER_RUNTIME) for the same reason db-up does: building
# the image is proof too, and a target that hard-codes one runtime fails on a podman-only
# box for a reason the reader cannot see from the error. The TARGET keeps its name —
# renaming it would break the README's deploy section and anyone's muscle memory for a
# word that means "build the container image".
.PHONY: docker-build
docker-build: ## Build the container image (uses docker or podman, whichever is present).
	@test "$(CONTAINER_RUNTIME)" != none || { echo "no container runtime found: need docker or podman on PATH."; exit 1; }
	@echo "==> $(CONTAINER_RUNTIME) build -t lever:$(VERSION) -t lever:latest ."
	$(CONTAINER_RUNTIME) build -t lever:$(VERSION) -t lever:latest .

