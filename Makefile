# Build binary
build:
	go build -o bin/syslog-platform cmd/server/main.go
	go build -o bin/syslog-loadtest scripts/loadtest.go
	go build -o bin/logseal-keygen cmd/logseal-keygen/main.go
	go build -o bin/logseal-license-studio ./cmd/logseal-license-studio

# Launch standalone Offline License Studio (air-gapped visual license maker on http://127.0.0.1:8099)
license-studio:
	go run ./cmd/logseal-license-studio

build-linux:
	CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o bin/syslog-platform-linux cmd/server/main.go


# Start Docker Desktop containers
docker-up:
	docker compose up -d

# Stop Docker Desktop containers
docker-down:
	docker compose down

# Run unit tests
test:
	go test -v ./internal/...

# Run local server
run:
	go run cmd/server/main.go

# Run synthetic load test (1,000 EPS for 10s)
loadtest:
	go run scripts/loadtest.go -target 127.0.0.1:514 -eps 1000 -duration 10s

# Produce test logs via CLI subcommand
produce-logs:
	go run cmd/server/main.go produce-logs --count 50 --vendor all

