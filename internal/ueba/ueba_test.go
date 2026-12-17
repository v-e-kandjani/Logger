package ueba

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syslog-platform/logger/internal/models"
)

type mockUEBAStore struct {
	mu          sync.Mutex
	profiles    map[string]*models.UEBAUserProfile
	anomalies   []*models.UEBAAnomaly
	upsertCalls atomic.Int64
}

func newMockUEBAStore() *mockUEBAStore {
	return &mockUEBAStore{
		profiles: make(map[string]*models.UEBAUserProfile),
	}
}

func (m *mockUEBAStore) GetUEBAUserProfile(_ context.Context, tenant, username string) (*models.UEBAUserProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.profiles[tenant+":"+username]; ok {
		cp := *p
		return &cp, nil
	}
	return nil, errors.New("not found")
}

func (m *mockUEBAStore) UpsertUEBAUserProfile(_ context.Context, p *models.UEBAUserProfile) error {
	m.upsertCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *p
	m.profiles[p.TenantSlug+":"+p.Username] = &cp
	return nil
}

func (m *mockUEBAStore) RecordUEBAAnomaly(_ context.Context, a *models.UEBAAnomaly) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *a
	m.anomalies = append(m.anomalies, &cp)
	return nil
}

func (m *mockUEBAStore) DecayUEBARiskScores(_ context.Context, _ float64) error {
	return nil
}

type mockSIEMDispatcher struct {
	mu     sync.Mutex
	alerts []*models.SIEMAlert
}

func (d *mockSIEMDispatcher) DispatchDirectAlert(alert *models.SIEMAlert) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.alerts = append(d.alerts, alert)
}

func TestHaversineDistance(t *testing.T) {
	// Distance between Istanbul (41.0082, 28.9784) and New York (40.7128, -74.0060) is ~8,015 km
	dist := HaversineDistance(41.0082, 28.9784, 40.7128, -74.0060)
	if dist < 7900 || dist > 8150 {
		t.Fatalf("expected distance ~8015km, got %.2f", dist)
	}

	// Distance between same coordinates should be zero
	zeroDist := HaversineDistance(41.0082, 28.9784, 41.0082, 28.9784)
	if zeroDist > 0.001 {
		t.Fatalf("expected identical coordinates to have 0 distance, got %.4f", zeroDist)
	}
}

func TestCalculateVelocity(t *testing.T) {
	t1 := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 10, 25, 13, 0, 0, 0, time.UTC) // 1 hour later

	// Istanbul to New York in 1 hour -> velocity ~8015 km/h (> 900 km/h, impossible travel)
	velocity := CalculateVelocityKmPerHour(41.0082, 28.9784, 40.7128, -74.0060, t1, t2)
	if velocity < 7500 {
		t.Fatalf("expected high velocity >7500 km/h, got %.2f", velocity)
	}
}

func TestTemporalEvaluator(t *testing.T) {
	eval := NewTemporalEvaluator()

	// Sunday 03:00 is off-hours
	sundayNight := time.Date(2026, 10, 25, 3, 30, 0, 0, time.UTC)
	if !eval.IsOffHoursAccess(sundayNight) {
		t.Fatalf("expected Sunday 03:30 to be detected as off-hours")
	}

	// Wednesday 14:00 is normal business hours
	wednesdayAfternoon := time.Date(2026, 10, 28, 14, 0, 0, 0, time.UTC)
	if eval.IsOffHoursAccess(wednesdayAfternoon) {
		t.Fatalf("expected Wednesday 14:00 to be normal business hours")
	}
}

func TestProcessEventConcurrentRaceAndCooldown(t *testing.T) {
	store := newMockUEBAStore()
	eng := NewEngineWithStore(store)
	base := time.Date(2026, 10, 28, 14, 0, 0, 0, time.UTC)

	const workers = 16
	const eventsPerWorker = 50
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < eventsPerWorker; i++ {
				eng.ProcessEvent(
					context.Background(),
					"default",
					"alice",
					"10.0.0.10",
					"WS-01",
					"login",
					"user login succeeded",
					base.Add(time.Duration(i)*time.Second),
				)
			}
		}(w)
	}
	wg.Wait()

	eng.cacheMu.RLock()
	prof := eng.profiles["default:alice"]
	total := prof.TotalEvents
	eng.cacheMu.RUnlock()

	expected := int64(workers * eventsPerWorker)
	if total != expected {
		t.Fatalf("expected TotalEvents=%d, got %d", expected, total)
	}

	// Wait briefly for the async initial upsert goroutine
	time.Sleep(50 * time.Millisecond)
	if calls := store.upsertCalls.Load(); calls != 1 {
		t.Fatalf("expected write cooldown to coalesce upserts to 1 call, got %d", calls)
	}
}

func TestProcessEventImpossibleTravelAndRuleIDs(t *testing.T) {
	store := newMockUEBAStore()
	siem := &mockSIEMDispatcher{}
	eng := NewEngineWithStore(store)
	eng.SetSIEMDispatcher(siem)

	t1 := time.Date(2026, 10, 28, 10, 0, 0, 0, time.UTC)
	// First login from Istanbul (private IP -> Istanbul HQ)
	eng.ProcessEvent(context.Background(), "acme", "bob", "10.0.0.5", "VPN-GW", "login", "vpn login", t1)
	// Second login 15 minutes later from New York (b[0] % 10 == 1 -> New York)
	eng.ProcessEvent(context.Background(), "acme", "bob", "11.22.33.44", "VPN-GW", "login", "vpn login", t1.Add(15*time.Minute))

	siem.mu.Lock()
	defer siem.mu.Unlock()
	if len(siem.alerts) != 1 {
		t.Fatalf("expected 1 SIEM alert for impossible travel, got %d", len(siem.alerts))
	}
	if siem.alerts[0].RuleID != "UEBA-IMPOSSIBLE-TRAVEL" {
		t.Fatalf("expected RuleID UEBA-IMPOSSIBLE-TRAVEL, got %s", siem.alerts[0].RuleID)
	}
	if siem.alerts[0].Tenant != "acme" {
		t.Fatalf("expected Tenant acme, got %s", siem.alerts[0].Tenant)
	}
}

func TestProcessEventDormantAccountRuleID(t *testing.T) {
	store := newMockUEBAStore()
	siem := &mockSIEMDispatcher{}
	eng := NewEngineWithStore(store)
	eng.SetSIEMDispatcher(siem)

	t0 := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 12; i++ {
		eng.ProcessEvent(context.Background(), "default", "dormant-user", "10.0.0.20", "SRV-1", "login", "normal login", t0.Add(time.Duration(i)*time.Minute))
	}

	// Reactivate 45 days later
	eng.ProcessEvent(context.Background(), "default", "dormant-user", "10.0.0.20", "SRV-1", "login", "reactivated login", t0.Add(45*24*time.Hour))

	siem.mu.Lock()
	defer siem.mu.Unlock()
	if len(siem.alerts) != 1 {
		t.Fatalf("expected 1 SIEM alert for dormant account, got %d", len(siem.alerts))
	}
	if siem.alerts[0].RuleID != "UEBA-DORMANT-ACCOUNT-REACTIVATION" {
		t.Fatalf("expected RuleID UEBA-DORMANT-ACCOUNT-REACTIVATION, got %s", siem.alerts[0].RuleID)
	}
}

func TestProcessEventOffHoursAdminDriftRuleID(t *testing.T) {
	store := newMockUEBAStore()
	siem := &mockSIEMDispatcher{}
	eng := NewEngineWithStore(store)
	eng.SetSIEMDispatcher(siem)

	// Warm up baseline with 30 daytime events at 14:00 UTC
	daytime := time.Date(2026, 10, 21, 14, 0, 0, 0, time.UTC)
	for i := 0; i < 30; i++ {
		eng.ProcessEvent(context.Background(), "default", "ops-admin", "10.0.0.30", "LINUX-01", "login", "daytime login", daytime.Add(time.Duration(i)*time.Minute))
	}

	// Trigger off-hours sudo action on Sunday 03:00 UTC
	sundayNight := time.Date(2026, 10, 25, 3, 15, 0, 0, time.UTC)
	eng.ProcessEvent(context.Background(), "default", "ops-admin", "10.0.0.30", "LINUX-01", "sudo", "privilege escalation useradd", sundayNight)

	siem.mu.Lock()
	defer siem.mu.Unlock()
	if len(siem.alerts) != 1 {
		t.Fatalf("expected 1 SIEM alert for off-hours admin drift, got %d", len(siem.alerts))
	}
	if siem.alerts[0].RuleID != "UEBA-SUSPICIOUS-OFFHOURS-ADMIN" {
		t.Fatalf("expected RuleID UEBA-SUSPICIOUS-OFFHOURS-ADMIN, got %s", siem.alerts[0].RuleID)
	}
}

func TestStopIdempotent(t *testing.T) {
	eng := NewEngine(nil)
	eng.Stop()
	eng.Stop()
}
