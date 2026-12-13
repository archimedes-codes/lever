# lever — build, test and lint entry points.
#
# Every target prints the command it runs, so a reader of a CI log (or of
# `make ci` output on their own machine) can copy the failing command out and
# run it directly. Nothing here is quiet on purpose.
#
# `make ci` is the gate AGENTS.md points at: fmt-check -> vet -> lint ->
# test-race.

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
DATABASE_URL ?= postgres://lever:lever@localhost:5432/lever?sslmode=disable

.DEFAULT_GOAL := help

# ---- Help -------------------------------------------------------------------

.PHONY: help
help: ## Show this help.
	@echo "lever — targets:"
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "  ci runs fmt-check -> vet -> lint -> test-race."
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

.PHONY: ci
ci: ## The gate: fmt-check -> vet -> lint -> test-race.
	@echo "==> make ci: fmt-check -> vet -> lint -> test-race"
	@$(MAKE) --no-print-directory fmt-check
	@$(MAKE) --no-print-directory vet
	@$(MAKE) --no-print-directory lint
	@$(MAKE) --no-print-directory test-race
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

.PHONY: db-up
db-up: ## Start a throwaway PostgreSQL 16 for the integration tests.
	@echo "==> docker run postgres:16-alpine on :5432 (user/pass/db: lever)"
	# Idempotency: --rm only cleans up on exit, so a container stopped some
	# other way still holds the name "lever-pg" and the docker run below would
	# fail with a name conflict. Remove any stale container first; tolerate the
	# common case where none exists.
	-docker rm -f lever-pg >/dev/null 2>&1
	docker run -d --name lever-pg --rm \
		-e POSTGRES_USER=lever -e POSTGRES_PASSWORD=lever -e POSTGRES_DB=lever \
		-p 5432:5432 postgres:16-alpine
	@echo "    then: make test-integration  (DATABASE_URL defaults to this container)"

.PHONY: db-down
db-down: ## Stop the throwaway PostgreSQL started by db-up.
	@echo "==> docker stop lever-pg"
	docker stop lever-pg

# ---- Container --------------------------------------------------------------

.PHONY: docker-build
docker-build: ## Build the container image (needs a docker daemon).
	@echo "==> docker build -t lever:$(VERSION) ."
	docker build -t lever:$(VERSION) -t lever:latest .
