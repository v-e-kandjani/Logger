package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/syslog-platform/logger/agent/internal/config"
	"github.com/syslog-platform/logger/agent/internal/transport"
	"github.com/syslog-platform/logger/agent/internal/version"
)

func TestValidatePatchID(t *testing.T) {
	valid := []string{
		"openssl",
		"KB5034441",
		"libssl3:amd64",
		"nginx-1.24.0+deb12u1",
		"python3.11_3.11.2-6",
	}
	for _, id := range valid {
		if err := ValidatePatchID(id); err != nil {
			t.Errorf("expected patch ID %q to be valid, got error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"openssl; id",
		"openssl && whoami",
		"openssl | cat /etc/shadow",
		"$(id)",
		"`whoami`",
		"KB5034441'; Start-Process calc; '",
		"-o",
		"--option=evil",
		"pkg\nid",
	}
	for _, id := range invalid {
		if err := ValidatePatchID(id); err == nil {
			t.Errorf("expected patch ID %q to be rejected", id)
		}
	}
}

func TestExecuteAgentUpgrade_ValidationAndNoOp(t *testing.T) {
	a := &Agent{
		cfg:    &config.Config{ServerURL: "https://logseal.local"},
		client: transport.NewClient("https://logseal.local", true),
	}

	// Missing download_url must fail cleanly
	code, _, _, err := a.executeAgentUpgrade(context.Background(), "v9.9.9", "", "", false)
	if err == nil || code != 1 {
		t.Fatalf("expected missing download_url error, got code=%d err=%v", code, err)
	}

	// Same or older version without force must be a clean no-op
	code, out, _, err := a.executeAgentUpgrade(context.Background(), version.Version, "/static/bin/logger-agent-linux-amd64", "", false)
	if err != nil || code != 0 || !strings.Contains(out, "no upgrade required") {
		t.Fatalf("expected clean no-op when already on %s, got code=%d out=%q err=%v", version.Version, code, out, err)
	}

	// Newer version with missing checksum must fail and reset isUpgrading
	code, _, _, err = a.executeAgentUpgrade(context.Background(), "v9.9.9", "/static/bin/logger-agent-linux-amd64", "", false)
	if err == nil || code != 1 || !strings.Contains(err.Error(), "refusing unverified upgrade") {
		t.Fatalf("expected unverified upgrade rejection, got code=%d err=%v", code, err)
	}
	if a.isUpgrading {
		t.Fatal("expected isUpgrading to be reset to false after failure")
	}
}
