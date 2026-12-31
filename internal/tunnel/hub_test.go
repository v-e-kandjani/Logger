package tunnel

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestValidateTunnelTargetPort(t *testing.T) {
	allowed := []int{22, 3389, 5900, 5985, 5986}
	for _, p := range allowed {
		if !ValidateTunnelTargetPort(p) {
			t.Errorf("expected port %d to be allowed", p)
		}
	}

	blocked := []int{-1, 0, 21, 23, 80, 443, 445, 5432, 6379, 8080, 9000, 65535}
	for _, p := range blocked {
		if ValidateTunnelTargetPort(p) {
			t.Errorf("expected port %d to be blocked", p)
		}
	}
}

func TestHubSessionCapsAntiSpoofingAndTerminate(t *testing.T) {
	hub := NewHub()
	agentUUID := "agent-uuid-alpha"

	// Create up to MaxSessionsPerAgent sessions
	createdIDs := make([]string, 0, MaxSessionsPerAgent)
	for i := 0; i < MaxSessionsPerAgent; i++ {
		s := &Session{
			ID:         uuid.New(),
			TenantSlug: "default",
			AgentID:    uuid.New(),
			AgentUUID:  agentUUID,
			Hostname:   "srv-01",
			Protocol:   "shell",
		}
		if err := hub.CreateSession(s); err != nil {
			t.Fatalf("CreateSession #%d failed: %v", i, err)
		}
		createdIDs = append(createdIDs, s.ID.String())
	}

	// Next session for same agent must be rejected
	overflow := &Session{
		ID:         uuid.New(),
		TenantSlug: "default",
		AgentID:    uuid.New(),
		AgentUUID:  agentUUID,
		Protocol:   "shell",
	}
	if err := hub.CreateSession(overflow); err == nil {
		t.Fatalf("expected per-agent session cap error")
	}

	// Anti-spoofing: another agent UUID cannot attach to this session
	if err := hub.AttachAgentStream(createdIDs[0], "attacker-agent-uuid", nil); err == nil {
		t.Fatalf("expected agent_uuid mismatch error on AttachAgentStream")
	}

	// DispatchControl fails cleanly when agent has no active control connection
	if err := hub.DispatchControl(agentUUID, ControlMessage{Type: "open_shell", SessionID: createdIDs[0]}); err == nil {
		t.Fatalf("expected DispatchControl error when agent control WS is offline")
	}

	// TerminateSession cancels waiters cleanly under -race
	var cancelled bool
	var mu sync.Mutex
	hub.SetSessionCancel(createdIDs[0], func() {
		mu.Lock()
		cancelled = true
		mu.Unlock()
	})

	waitErrCh := make(chan error, 1)
	go func() {
		_, err := hub.WaitForAgentStream(context.Background(), createdIDs[0], 5*time.Second)
		waitErrCh <- err
	}()

	time.Sleep(20 * time.Millisecond)
	if !hub.TerminateSession(createdIDs[0]) {
		t.Fatalf("expected TerminateSession to return true")
	}

	select {
	case err := <-waitErrCh:
		if err == nil {
			t.Fatalf("expected waiter to receive error after TerminateSession")
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for terminated session waiter to unblock")
	}

	mu.Lock()
	wasCancelled := cancelled
	mu.Unlock()
	if !wasCancelled {
		t.Errorf("expected session cancel callback to run on TerminateSession")
	}

	// Terminating freed a slot, so creating a new session now succeeds
	if err := hub.CreateSession(overflow); err != nil {
		t.Fatalf("expected CreateSession to succeed after freeing slot: %v", err)
	}
}

func TestValidateTunnelPortAgainstPolicy(t *testing.T) {
	// Hard security allowlist still blocks non-admin ports even if present in tenant CSV
	if ValidateTunnelPortAgainstPolicy(80, "22,80,3389") {
		t.Fatalf("expected port 80 blocked even if listed in CSV")
	}
	if ValidateTunnelPortAgainstPolicy(5432, "5432") {
		t.Fatalf("expected port 5432 blocked even if listed in CSV")
	}
	// Tenant restricting CSV to RDP only blocks SSH port 22
	if ValidateTunnelPortAgainstPolicy(22, "3389") {
		t.Fatalf("expected port 22 blocked when PAM allowed_ports is 3389 only")
	}
	if !ValidateTunnelPortAgainstPolicy(3389, "3389") {
		t.Fatalf("expected port 3389 allowed when listed in PAM allowed_ports")
	}
	// Empty CSV falls back to full safe allowlist
	if !ValidateTunnelPortAgainstPolicy(22, "") {
		t.Fatalf("expected port 22 allowed when PAM allowed_ports is empty")
	}
}

func TestHubPerTenantSessionCap(t *testing.T) {
	hub := NewHub()
	for i := 0; i < 2; i++ {
		if err := hub.CreateSession(&Session{
			ID:                uuid.New(),
			TenantSlug:        "acme",
			AgentID:           uuid.New(),
			AgentUUID:         uuid.New().String(),
			Protocol:          "rdp_html5",
			MaxTenantSessions: 2,
		}); err != nil {
			t.Fatalf("session %d failed: %v", i, err)
		}
	}
	// 3rd session for acme must be rejected by tenant PAM cap (2)
	if err := hub.CreateSession(&Session{
		ID:                uuid.New(),
		TenantSlug:        "acme",
		AgentID:           uuid.New(),
		AgentUUID:         uuid.New().String(),
		Protocol:          "rdp_html5",
		MaxTenantSessions: 2,
	}); err == nil {
		t.Fatalf("expected tenant MaxTenantSessions cap to reject 3rd session")
	}
	// Different tenant must still be allowed
	if err := hub.CreateSession(&Session{
		ID:                uuid.New(),
		TenantSlug:        "beta",
		AgentID:           uuid.New(),
		AgentUUID:         uuid.New().String(),
		Protocol:          "rdp_html5",
		MaxTenantSessions: 2,
	}); err != nil {
		t.Fatalf("expected independent tenant session to succeed: %v", err)
	}
}

func TestIsPeerAllowedForGuacd(t *testing.T) {
	guacdIPs := resolveExpectedPeerIPs("172.20.0.5:4822")
	if !isPeerAllowedForGuacd("172.20.0.5:51234", guacdIPs) {
		t.Fatalf("expected matching guacd IP to be allowed")
	}
	if !isPeerAllowedForGuacd("127.0.0.1:51234", guacdIPs) {
		t.Fatalf("expected loopback peer to be allowed")
	}
	if isPeerAllowedForGuacd("192.168.1.99:51234", guacdIPs) {
		t.Fatalf("expected unrelated LAN IP to be rejected")
	}
}
