package ueba

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/syslog-platform/logger/internal/models"
)

type mockUEBAStore struct {
	mu          sync.Mutex
	profiles    map[string]*models.UEBAUserProfile
	riskScores  map[string]int
	anomalies   []*models.UEBAAnomaly
	upsertCalls atomic.Int64
}

func newMockUEBAStore() *mockUEBAStore {
	return &mockUEBAStore{
		profiles:   make(map[string]*models.UEBAUserProfile),
		riskScores: make(map[string]int),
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

func (m *mockUEBAStore) RecordUEBAAnomaly(_ context.Context, a *models.UEBAAnomaly) (int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *a
	m.anomalies = append(m.anomalies, &cp)
	key := a.TenantSlug + ":" + a.Username
	prev := m.riskScores[key]
	next := prev + a.RiskPoints
	if next > 100 {
		next = 100
	}
	m.riskScores[key] = next
	return prev, next, nil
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
	// Raise burst threshold in this concurrency test so only initial upsert fires (no VOLUME_BURST anomaly flush)
	eng.minBurstThreshold = 10000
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

func TestHighRiskThresholdEdgeTrigger(t *testing.T) {
	store := newMockUEBAStore()
	siem := &mockSIEMDispatcher{}
	eng := NewEngineWithStore(store)
	eng.SetSIEMDispatcher(siem)

	// 1st anomaly: 0 -> 40 (below 80, no threshold alert)
	_, err := eng.SimulateAnomaly(context.Background(), "acme", "risky-user", "IMPOSSIBLE_TRAVEL", "11.1.1.1", "FW-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// 2nd anomaly: 40 -> 80 (crosses 80 -> fires UEBA-USER-HIGH-RISK-THRESHOLD once)
	_, err = eng.SimulateAnomaly(context.Background(), "acme", "risky-user", "IMPOSSIBLE_TRAVEL", "11.1.1.2", "FW-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// 3rd anomaly: 80 -> 100 (already >= 80 -> must NOT re-fire threshold alert)
	_, err = eng.SimulateAnomaly(context.Background(), "acme", "risky-user", "OFF_HOURS", "11.1.1.3", "FW-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	siem.mu.Lock()
	defer siem.mu.Unlock()
	thresholdCount := 0
	for _, al := range siem.alerts {
		if al.RuleID == "UEBA-USER-HIGH-RISK-THRESHOLD" {
			thresholdCount++
			if al.Severity != "CRITICAL" || al.RiskScore != 95 {
				t.Fatalf("unexpected threshold alert metadata: sev=%s score=%d", al.Severity, al.RiskScore)
			}
		}
	}
	if thresholdCount != 1 {
		t.Fatalf("expected exactly 1 edge-triggered threshold alert, got %d", thresholdCount)
	}
}

func TestOfflineCIDRGeoResolverAndImpossibleTravel(t *testing.T) {
	csvData := `
# comment line
cidr,country,city,latitude,longitude
198.51.100.0/24,Turkey,Istanbul,41.0082,28.9784
198.51.100.128/25,Turkey,Izmir,38.4237,27.1428
203.0.113.0/24,United States,New York,40.7128,-74.0060
`
	resolver, err := ParseCSVGeoResolver(strings.NewReader(csvData))
	if err != nil {
		t.Fatalf("ParseCSVGeoResolver failed: %v", err)
	}
	if resolver.EntryCount() != 3 {
		t.Fatalf("expected 3 entries, got %d", resolver.EntryCount())
	}

	// Most-specific /25 wins over /24
	izmir := resolver.Resolve("198.51.100.200")
	if izmir.City != "Izmir" {
		t.Fatalf("expected Izmir from /25 override, got %s", izmir.City)
	}

	// Unknown public IP must not trigger impossible travel against Null Island
	store := newMockUEBAStore()
	siem := &mockSIEMDispatcher{}
	eng := NewEngineWithStore(store)
	eng.SetGeoResolver(resolver)
	eng.SetSIEMDispatcher(siem)

	t1 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	eng.ProcessEvent(context.Background(), "default", "geo-user", "198.51.100.10", "VPN", "login", "ok", t1)
	eng.ProcessEvent(context.Background(), "default", "geo-user", "192.0.2.55", "VPN", "login", "ok", t1.Add(5*time.Minute))

	siem.mu.Lock()
	if len(siem.alerts) != 0 {
		siem.mu.Unlock()
		t.Fatalf("expected 0 alerts for unknown public IP, got %d", len(siem.alerts))
	}
	siem.mu.Unlock()

	// Real distant CIDR (New York) 10 minutes after Istanbul must fire Impossible Travel
	eng.ProcessEvent(context.Background(), "default", "geo-user", "203.0.113.42", "VPN", "login", "ok", t1.Add(10*time.Minute))

	siem.mu.Lock()
	defer siem.mu.Unlock()
	if len(siem.alerts) != 1 || siem.alerts[0].RuleID != "UEBA-IMPOSSIBLE-TRAVEL" {
		t.Fatalf("expected 1 UEBA-IMPOSSIBLE-TRAVEL alert, got %d", len(siem.alerts))
	}
}

func TestCacheGroomingTTLAndMaxCap(t *testing.T) {
	eng := NewEngineWithStore(nil)
	eng.profileIdleTTL = 2 * time.Hour
	eng.maxCachedProfiles = 2

	now := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	eng.profiles["default:stale"] = &models.UEBAUserProfile{Username: "stale", UpdatedAt: now.Add(-5 * time.Hour)}
	eng.profiles["default:older"] = &models.UEBAUserProfile{Username: "older", UpdatedAt: now.Add(-90 * time.Minute)}
	eng.profiles["default:mid"] = &models.UEBAUserProfile{Username: "mid", UpdatedAt: now.Add(-30 * time.Minute)}
	eng.profiles["default:fresh"] = &models.UEBAUserProfile{Username: "fresh", UpdatedAt: now.Add(-5 * time.Minute)}

	evicted := eng.groomCache(now)
	if evicted != 2 {
		t.Fatalf("expected 2 evicted profiles (1 stale + 1 oldest over cap), got %d", evicted)
	}
	if _, ok := eng.profiles["default:stale"]; ok {
		t.Fatalf("expected stale profile to be evicted")
	}
	if _, ok := eng.profiles["default:older"]; ok {
		t.Fatalf("expected oldest profile over cap to be evicted")
	}
	if len(eng.profiles) != 2 {
		t.Fatalf("expected 2 remaining profiles, got %d", len(eng.profiles))
	}
}

func TestNewSubnetBaselineDetection(t *testing.T) {
	store := newMockUEBAStore()
	eng := NewEngineWithStore(store)
	// Use deterministic same-city resolver so Impossible Travel doesn't confound NEW_SUBNET test
	csvData := `
cidr,country,city,latitude,longitude
198.51.100.0/24,Turkey,Istanbul,41.0082,28.9784
203.0.113.0/24,Turkey,Istanbul,41.0082,28.9784
`
	res, err := ParseCSVGeoResolver(strings.NewReader(csvData))
	if err != nil {
		t.Fatalf("resolver error: %v", err)
	}
	eng.SetGeoResolver(res)

	base := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC) // Wednesday afternoon (not off-hours)
	for i := 0; i < 26; i++ {
		eng.ProcessEvent(context.Background(), "default", "netadmin", "198.51.100.10", "FW-HQ", "login", "normal login", base.Add(time.Duration(i)*time.Minute))
	}

	// Privileged action from brand-new /24 subnet should trigger NEW_SUBNET
	eng.ProcessEvent(context.Background(), "default", "netadmin", "203.0.113.77", "FW-HQ", "sudo", "privilege change", base.Add(30*time.Minute))

	store.mu.Lock()
	defer store.mu.Unlock()
	found := false
	for _, a := range store.anomalies {
		if a.AnomalyType == "NEW_SUBNET" {
			found = true
			if a.Severity != "MEDIUM" || a.RiskPoints != 15 {
				t.Fatalf("unexpected NEW_SUBNET anomaly severity/points: %s / %d", a.Severity, a.RiskPoints)
			}
		}
	}
	if !found {
		t.Fatalf("expected NEW_SUBNET anomaly after warmup, got %d anomalies", len(store.anomalies))
	}
}

func TestVolumeBurstDetectionAndCooldown(t *testing.T) {
	store := newMockUEBAStore()
	siem := &mockSIEMDispatcher{}
	eng := NewEngineWithStore(store)
	eng.SetSIEMDispatcher(siem)

	// Warm up baseline across 35 minutes (1 event/min -> BaselineDailyEPS ~1.0)
	start := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 35; i++ {
		eng.ProcessEvent(context.Background(), "default", "burst-user", "10.0.0.50", "SRV-APP", "query", "normal activity", start.Add(time.Duration(i)*time.Minute))
	}

	// Send 25 events within a single 30-second window (crosses default minBurstThreshold=20)
	burstStart := start.Add(40 * time.Minute)
	for i := 0; i < 25; i++ {
		eng.ProcessEvent(context.Background(), "default", "burst-user", "10.0.0.50", "SRV-APP", "query", "rapid dump", burstStart.Add(time.Duration(i)*time.Second))
	}

	siem.mu.Lock()
	defer siem.mu.Unlock()
	burstAlerts := 0
	for _, al := range siem.alerts {
		if al.RuleID == "UEBA-VOLUME-BURST" {
			burstAlerts++
		}
	}
	if burstAlerts != 1 {
		t.Fatalf("expected exactly 1 UEBA-VOLUME-BURST alert (with cooldown), got %d", burstAlerts)
	}
}

func TestGeoIPStatusReporting(t *testing.T) {
	eng := NewEngineWithStore(nil)
	st := eng.GeoIPStatus()
	if st.Mode != "fallback" || st.EntryCount != 0 {
		t.Fatalf("expected fallback mode with 0 entries, got %+v", st)
	}

	res, err := ParseCSVGeoResolver(strings.NewReader("198.51.100.0/24,Turkey,Istanbul,41.0082,28.9784\n"))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	eng.SetGeoResolverWithSource(res, "config/geoip.csv")
	st = eng.GeoIPStatus()
	if st.Mode != "offline_csv" || st.EntryCount != 1 || st.SourcePath != "config/geoip.csv" {
		t.Fatalf("unexpected GeoIP status: %+v", st)
	}
}
