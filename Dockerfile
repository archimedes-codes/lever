# syntax=docker/dockerfile:1
#
# Multi-stage build for lever. Stage one compiles a static binary with no cgo
# and no filesystem paths baked in; stage two copies that binary onto a
# distroless base running as a non-root user.
#
# NOTE: CI does not build this image. It was built and run by hand with
# `make docker-build` on a machine with a Docker daemon: it serves /healthz,
# runs as uid 65532, and exits on SIGTERM without escalation. `make
# docker-build` on any machine with a daemon is the proof. The Go build
# command itself is the one `make build` runs locally, and that one is
# exercised.

# ---- Build ------------------------------------------------------------------
FROM golang:1.27 AS build

WORKDIR /src

# Dependencies first, so a source-only change reuses the module download layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# VERSION and COMMIT arrive as build args so a CI build can stamp the real
# values; the defaults match the Makefile's fallbacks for an untagged tree.
ARG VERSION=dev
ARG COMMIT=unknown

# CGO_ENABLED=0 keeps the binary static, which is what lets the final stage be
# distroless. -trimpath removes this build's directory from the binary's
# debug info and panic traces. -ldflags stamps the version GET /v1/version
# reports.
ENV CGO_ENABLED=0 GOOS=linux
RUN go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/lever ./cmd/lever

# ---- Run --------------------------------------------------------------------
# gcr.io/distroless/static is the smallest base that runs a static Go binary:
# no shell, no package manager, and nothing to patch between releases. It ships
# a non-root user (uid 65532, "nonroot") and nothing else.
FROM gcr.io/distroless/static-debian12:nonroot

# lever writes nothing to disk today. When it does, this is the path to mount;
# it matches the ReadWritePaths in lever.service so one deployment note serves
# both.
COPY --from=build /out/lever /usr/local/bin/lever

# The default LEVER_ADDRESS is :8080; declared here so `docker run -P` maps it.
EXPOSE 8080

# ENTRYPOINT, not CMD, so the container is always lever; arguments (for example
# `-migrate up`) are still appendable with `docker run lever -migrate up`.
ENTRYPOINT ["/usr/local/bin/lever"]
