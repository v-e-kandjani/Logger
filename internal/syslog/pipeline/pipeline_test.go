package pipeline

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/syslog-platform/logger/internal/models"
	"github.com/syslog-platform/logger/internal/siem/correlation"
	"github.com/syslog-platform/logger/internal/siem/normalizer"
	"github.com/syslog-platform/logger/internal/ueba"
)

type pipelineTestUEBAStore struct {
	mu       sync.Mutex
	profiles map[string]*models.UEBAUserProfile
}

func (s *pipelineTestUEBAStore) GetUEBAUserProfile(_ context.Context, tenant, username string) (*models.UEBAUserProfile, error) {
	return nil, errors.New("not found")
}

func (s *pipelineTestUEBAStore) UpsertUEBAUserProfile(_ context.Context, p *models.UEBAUserProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.profiles == nil {
		s.profiles = make(map[string]*models.UEBAUserProfile)
	}
	cp := *p
	s.profiles[p.TenantSlug+":"+p.Username] = &cp
	return nil
}

func (s *pipelineTestUEBAStore) RecordUEBAAnomaly(_ context.Context, _ *models.UEBAAnomaly) (int, int, error) {
	return 0, 0, nil
}

func (s *pipelineTestUEBAStore) DecayUEBARiskScores(_ context.Context, _ float64) error {
	return nil
}

func TestPipelineQueueAndIngest(t *testing.T) {
	pipe := NewPipeline(100, 2, "test-node", nil, nil, nil)
	defer pipe.Stop()

	// Ingest packet from Tenant A
	pktA := RawPacket{
		Data:       []byte("<14>Oct 11 22:00:00 server1 sshd[1234]: Failed password for root from 192.168.1.50 port 22 ssh2"),
		SourceIP:   net.ParseIP("192.168.1.50"),
		SourcePort: 514,
		Protocol:   "udp",
		ReceivedAt: time.Now(),
		Tenant:     "tenant-alpha",
	}

	pipe.Ingest(pktA)
	if pipe.PacketsReceived.Load() != 1 {
		t.Fatalf("expected 1 packet received, got %d", pipe.PacketsReceived.Load())
	}

	// Verify Queue Depth
	if pipe.QueueDepth() < 0 {
		t.Fatalf("unexpected queue depth: %d", pipe.QueueDepth())
	}
}

func TestPipelineStrictFilteringToggle(t *testing.T) {
	pipe := NewPipeline(100, 1, "test-node", nil, nil, nil)
	defer pipe.Stop()

	if pipe.IsStrictFiltering() {
		t.Fatalf("expected strict filtering to be false by default")
	}

	pipe.SetStrictFiltering(true)
	if !pipe.IsStrictFiltering() {
		t.Fatalf("expected strict filtering to be true after toggle")
	}

	pipe.SetStrictFiltering(false)
	if pipe.IsStrictFiltering() {
		t.Fatalf("expected strict filtering to be false after toggle")
	}
}

func TestSIEMWorkerRoutesNormalizedIdentityToUEBA(t *testing.T) {
	pipe := NewPipeline(100, 1, "test-node", nil, nil, nil)
	siemEng := correlation.NewEngine(normalizer.NewNormalizer(), nil)
	defer siemEng.Stop()

	store := &pipelineTestUEBAStore{}
	uebaEng := ueba.NewEngineWithStore(store)
	defer uebaEng.Stop()

	pipe.SetSIEMEngine(siemEng)
	pipe.SetUEBAEngine(uebaEng)

	// Start only siemWorkerLoop cleanly by queueing directly onto siemQueue
	pipe.wg.Add(1)
	go pipe.siemWorkerLoop()
	defer pipe.Stop()

	pipe.siemQueue <- &models.LogEvent{
		Tenant:          "acme",
		SourceIP:        net.ParseIP("10.0.0.1"), // syslog relay IP
		DeviceName:      "bastion-01",
		ApplicationName: "sshd",
		Facility:        "auth",
		RawMessage:      "Failed password for alice from 203.0.113.55 port 54321 ssh2",
		Message:         "Failed password for alice from 203.0.113.55 port 54321 ssh2",
		EventTimestamp:  time.Now().UTC(),
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		store.mu.Lock()
		prof, ok := store.profiles["acme:alice"]
		_, badDaemon := store.profiles["acme:sshd"]
		store.mu.Unlock()
		if badDaemon {
			t.Fatalf("UEBA must not profile ApplicationName 'sshd' as a username")
		}
		if ok {
			if prof.LastSeenIP != "203.0.113.55" {
				t.Fatalf("expected normalized client IP 203.0.113.55, got %s", prof.LastSeenIP)
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for normalized UEBA profile acme:alice")
}

func TestGroomDeviceSeenEvictsStaleEntries(t *testing.T) {
	pipe := NewPipeline(10, 1, "test-node", nil, nil, nil)
	defer pipe.Stop()

	now := time.Now()
	pipe.lastDeviceSeen.Store("10.0.0.1", now.Add(-20*time.Minute))
	pipe.lastDeviceSeen.Store("10.0.0.2", now.Add(-2*time.Minute))

	pipe.groomDeviceSeen(now, 10*time.Minute)

	if _, ok := pipe.lastDeviceSeen.Load("10.0.0.1"); ok {
		t.Fatalf("expected stale IP 10.0.0.1 to be evicted")
	}
	if _, ok := pipe.lastDeviceSeen.Load("10.0.0.2"); !ok {
		t.Fatalf("expected recent IP 10.0.0.2 to remain cached")
	}
}
