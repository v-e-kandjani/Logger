# Dockerfile for Valtrivo LogSeal (Go Backend + Web Dashboard)
# Multi-stage build compiles Go binary cleanly inside container without host prerequisites

# Stage 1: Compile Go binary
FROM golang:alpine AS builder

WORKDIR /app

ARG COMMIT_SHA=""
ARG VERSION=""
ARG BUILD_DATE=""

# Copy Go module manifests & vendored dependencies first to maximize build layer caching
COPY go.mod go.sum ./
COPY vendor/ ./vendor/

# Download dependencies only if vendor directory is not present
RUN if [ ! -d "vendor" ] || [ ! -f "vendor/modules.txt" ]; then \
        echo "No vendor directory found, running go mod download..."; \
        go mod download; \
    else \
        echo "Vendor directory detected. Building offline with -mod=vendor..."; \
    fi

# Copy only Go source needed for compiling the server and proxy binaries
COPY cmd/ ./cmd/
COPY internal/ ./internal/

# Build static Linux binaries (sanitize build args to prevent multiline shell syntax errors)
RUN COMMIT_SHA="$(printf '%s' "$COMMIT_SHA" | head -n1 | tr -d '\r\n')"; \
    VERSION="$(printf '%s' "$VERSION" | head -n1 | tr -d '\r\n')"; \
    BUILD_DATE="$(printf '%s' "$BUILD_DATE" | head -n1 | tr -d '\r\n')"; \
    if [ -d "vendor" ] && [ -f "vendor/modules.txt" ]; then \
        MOD_FLAG="-mod=vendor"; \
    else \
        MOD_FLAG=""; \
    fi; \
    if [ -n "$COMMIT_SHA" ] && [ -n "$VERSION" ] && [ -n "$BUILD_DATE" ]; then \
        CGO_ENABLED=0 GOOS=linux go build $MOD_FLAG -trimpath \
        -ldflags="-s -w -X github.com/syslog-platform/logger/internal/version.CommitSHA=${COMMIT_SHA} -X github.com/syslog-platform/logger/internal/version.Version=${VERSION} -X github.com/syslog-platform/logger/internal/version.BuildDate=${BUILD_DATE}" \
        -o /app/bin/syslog-platform ./cmd/server/main.go; \
    else \
        CGO_ENABLED=0 GOOS=linux go build $MOD_FLAG -trimpath -ldflags="-s -w" -o /app/bin/syslog-platform ./cmd/server/main.go; \
    fi; \
    CGO_ENABLED=0 GOOS=linux go build $MOD_FLAG -trimpath -ldflags="-s -w" -o /app/bin/logseal-proxy ./cmd/proxy/main.go; \
    CGO_ENABLED=0 GOOS=linux go build $MOD_FLAG -trimpath -ldflags="-s -w" -o /app/bin/logseal-keygen ./cmd/logseal-keygen/main.go

# Stage 2: Minimal runtime image with Git and Go toolchain for dynamic web & CLI upgrades
FROM alpine:3.20

WORKDIR /opt/syslog-platform

# Optional corporate / firewall CA certificates (e.g., FortiGate Deep SSL Inspection CA).
# Place PEM-encoded *.crt / *.cer / *.pem files in config/certs/ before building.
COPY config/certs/ /usr/local/share/ca-certificates/
RUN for f in /usr/local/share/ca-certificates/*.cer /usr/local/share/ca-certificates/*.pem; do \
        [ -f "$f" ] && mv "$f" "${f%.*}.crt"; \
    done; \
    for f in /usr/local/share/ca-certificates/*.crt; do \
        [ -f "$f" ] && { echo ""; cat "$f"; echo ""; } >> /etc/ssl/certs/ca-certificates.crt; \
    done; \
    true

# Install runtime utilities, OpenJDK 17 for TÜBİTAK KamuSM, and git (Go 1.26 toolchain copied from builder stage below).
# Falls back to HTTP transport (packages are still cryptographically verified by Alpine's built-in /etc/apk/keys/ signatures)
# if the host sits behind a corporate SSL-inspection firewall or has clock skew without a custom CA installed.
RUN (apk add --no-cache ca-certificates tzdata curl bash openjdk17-jre git || \
     (sed -i 's|https://|http://|g' /etc/apk/repositories && \
      apk add --no-cache ca-certificates tzdata curl bash openjdk17-jre git && \
      sed -i 's|http://|https://|g' /etc/apk/repositories)) && \
    update-ca-certificates

# Copy matching Go 1.26 toolchain from builder stage so in-place Web UI upgrades compile cleanly
COPY --from=builder /usr/local/go /usr/local/go

# Set environment for Go compilation
ENV CGO_ENABLED=0
ENV GOPATH=/root/go
ENV PATH="/usr/local/go/bin:${PATH}"
ENV GOTOOLCHAIN=local

# Create production directory layout
RUN mkdir -p /opt/syslog-platform/bin \
             /opt/syslog-platform/config \
             /opt/syslog-platform/data/spool \
             /opt/syslog-platform/data/branding \
             /opt/syslog-platform/archive \
             /opt/syslog-platform/timestamp-client \
             /opt/syslog-platform/web/templates \
             /opt/syslog-platform/web/static \
             /opt/syslog-platform/scripts \
             /opt/syslog-platform/docs \
             /opt/syslog-platform/cmd \
             /opt/syslog-platform/internal \
             /opt/syslog-platform/migrations

# Copy compiled Linux binaries from builder stage
COPY --from=builder /app/bin/syslog-platform /opt/syslog-platform/bin/syslog-platform
COPY --from=builder /app/bin/logseal-proxy /opt/syslog-platform/bin/logseal-proxy
COPY --from=builder /app/bin/logseal-keygen /opt/syslog-platform/bin/logseal-keygen

# Copy Go module descriptors, vendored deps, and source tree to allow instant in-place recompile
COPY go.mod go.sum /opt/syslog-platform/
COPY vendor/ /opt/syslog-platform/vendor/
COPY cmd/ /opt/syslog-platform/cmd/
COPY internal/ /opt/syslog-platform/internal/
COPY migrations/ /opt/syslog-platform/migrations/

# Copy scripts, web assets, and documentation
COPY scripts/ /opt/syslog-platform/scripts/
COPY docs/ /opt/syslog-platform/docs/
COPY *.md /opt/syslog-platform/
COPY web/templates/ /opt/syslog-platform/web/templates/
COPY web/static/ /opt/syslog-platform/web/static/

# Copy config
COPY config/ /opt/syslog-platform/config/

# Expose ports
EXPOSE 5514/udp 5514/tcp 6514/tcp 8080/tcp 8443/tcp

HEALTHCHECK --interval=10s --timeout=5s --retries=3 \
  CMD curl -f http://127.0.0.1:8080/api/v1/system/health || exit 1

ENTRYPOINT ["/opt/syslog-platform/bin/syslog-platform"]
CMD ["--config", "/opt/syslog-platform/config/config.yaml"]
