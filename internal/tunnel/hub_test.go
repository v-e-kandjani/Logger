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
