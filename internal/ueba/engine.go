package ueba

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/database/postgres"
	"github.com/syslog-platform/logger/internal/models"
)

// SIEMDispatcher provides an interface to emit direct security alerts
type SIEMDispatcher interface {
	DispatchDirectAlert(alert *models.SIEMAlert)
}

// Store defines the persistence operations required by the UEBA engine.
type Store interface {
	GetUEBAUserProfile(ctx context.Context, tenant, username string) (*models.UEBAUserProfile, error)
	UpsertUEBAUserProfile(ctx context.Context, p *models.UEBAUserProfile) error
	RecordUEBAAnomaly(ctx context.Context, a *models.UEBAAnomaly) (prevScore int, newScore int, err error)
	DecayUEBARiskScores(ctx context.Context, decayFactor float64) error
}

const (
	defaultProfilePersistCooldown = 15 * time.Second
	defaultProfileIdleTTL         = 24 * time.Hour
	defaultMaxCachedProfiles      = 10000
	highRiskAlertThreshold        = 80
	maxUsualCIDRs                 = 16
	defaultBurstWindow            = 1 * time.Minute
	defaultBurstAlertCooldown     = 15 * time.Minute
	defaultMinBurstThreshold      = 20
)

// GeoIPStatus summarizes the active geolocation resolver configuration.
type GeoIPStatus struct {
	Mode       string `json:"mode"`        // "offline_csv" or "fallback"
	SourcePath string `json:"source_path"` // configured file path when offline_csv is active
	EntryCount int    `json:"entries"`
}

// Engine orchestrates User & Entity Behavior Analytics
type Engine struct {
	store          Store
	temporal       *TemporalEvaluator
	geoResolver    GeoResolver
	geoSourcePath  string
	siemDispatcher SIEMDispatcher

	// In-memory cache of active user profiles to avoid constant DB roundtrips on hot packet paths
	cacheMu            sync.RWMutex
	profiles           map[string]*models.UEBAUserProfile // key: "tenant:username"
	lastPersisted      map[string]time.Time               // per-profile DB upsert cooldown tracker
	burstWindowStart   map[string]time.Time               // rolling 1m burst window start per identity
	burstWindowCount   map[string]int                     // event count within current burst window
	lastBurstAlert     map[string]time.Time               // cooldown between VOLUME_BURST alerts
	persistCooldown    time.Duration
	profileIdleTTL     time.Duration
	maxCachedProfiles  int
	minBurstThreshold  int
	burstAlertCooldown time.Duration

	stopChan chan struct{}
	stopOnce sync.Once
}

// NewEngine initializes the UEBA analytics engine backed by PostgreSQL.
func NewEngine(db *postgres.DB) *Engine {
	var store Store
	if db != nil {
		store = db
	}
	return NewEngineWithStore(store)
}

// NewEngineWithStore initializes the UEBA analytics engine with a custom Store implementation.
func NewEngineWithStore(store Store) *Engine {
	return &Engine{
		store:              store,
		temporal:           NewTemporalEvaluator(),
		geoResolver:        FallbackGeoResolver{},
		profiles:           make(map[string]*models.UEBAUserProfile),
		lastPersisted:      make(map[string]time.Time),
		burstWindowStart:   make(map[string]time.Time),
		burstWindowCount:   make(map[string]int),
		lastBurstAlert:     make(map[string]time.Time),
		persistCooldown:    defaultProfilePersistCooldown,
		profileIdleTTL:     defaultProfileIdleTTL,
		maxCachedProfiles:  defaultMaxCachedProfiles,
		minBurstThreshold:  defaultMinBurstThreshold,
		burstAlertCooldown: defaultBurstAlertCooldown,
		stopChan:           make(chan struct{}),
	}
}

// SetGeoResolver installs a custom IP geolocation resolver (e.g. offline CIDR CSV DB).
func (e *Engine) SetGeoResolver(resolver GeoResolver) {
	e.SetGeoResolverWithSource(resolver, "")
}

// SetGeoResolverWithSource installs a custom IP geolocation resolver along with its file path metadata.
func (e *Engine) SetGeoResolverWithSource(resolver GeoResolver, sourcePath string) {
	if resolver == nil {
		return
	}
	e.cacheMu.Lock()
	e.geoResolver = resolver
	e.geoSourcePath = sourcePath
	e.cacheMu.Unlock()
}

// GeoIPStatus returns live metadata about the active GeoIP resolver.
func (e *Engine) GeoIPStatus() GeoIPStatus {
	e.cacheMu.RLock()
	resolver := e.geoResolver
	sourcePath := e.geoSourcePath
	e.cacheMu.RUnlock()

	if cidrRes, ok := resolver.(*CIDRGeoResolver); ok && cidrRes != nil {
		return GeoIPStatus{
			Mode:       "offline_csv",
			SourcePath: sourcePath,
			EntryCount: cidrRes.EntryCount(),
		}
	}
	return GeoIPStatus{
		Mode:       "fallback",
		SourcePath: "",
		EntryCount: 0,
	}
}

func (e *Engine) resolveGeo(ipStr string) GeoLocation {
	e.cacheMu.RLock()
	resolver := e.geoResolver
	e.cacheMu.RUnlock()
	if resolver == nil {
		return ResolveIPGeo(ipStr)
	}
	return resolver.Resolve(ipStr)
}

// SetSIEMDispatcher wires the SIEM alert emission engine
func (e *Engine) SetSIEMDispatcher(dispatcher SIEMDispatcher) {
	e.siemDispatcher = dispatcher
}

// Start begins background maintenance routines (risk score decay and cache grooming)
func (e *Engine) Start() {
	go e.runDecayTicker()
	log.Println("[UEBA] Behavioral Analytics & Dynamic Risk Scoring Engine active")
}

// Stop terminates background tickers safely and idempotently
func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		close(e.stopChan)
	})
}

func (e *Engine) runDecayTicker() {
	decayTicker := time.NewTicker(6 * time.Hour)
	groomTicker := time.NewTicker(1 * time.Hour)
	defer decayTicker.Stop()
	defer groomTicker.Stop()

	for {
		select {
		case <-decayTicker.C:
			if e.store == nil {
				continue
			}
			// Apply a 5% decay every 6 hours (~20% decay per 24 hours of clean activity)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := e.store.DecayUEBARiskScores(ctx, 0.95); err != nil {
				log.Printf("[UEBA] Error running risk score decay: %v", err)
			}
			cancel()
		case now := <-groomTicker.C:
			evicted := e.groomCache(now)
			if evicted > 0 {
				log.Printf("[UEBA] Cache grooming evicted %d idle user profiles from memory", evicted)
			}
		case <-e.stopChan:
			return
		}
	}
}

// groomCache evicts idle profiles older than profileIdleTTL and enforces maxCachedProfiles.
// PostgreSQL remains the durable store and reloads evicted identities automatically on demand.
func (e *Engine) groomCache(now time.Time) int {
	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()

	evicted := 0
	if e.profileIdleTTL > 0 {
		for k, prof := range e.profiles {
			if prof == nil || now.Sub(prof.UpdatedAt) > e.profileIdleTTL {
				delete(e.profiles, k)
				delete(e.lastPersisted, k)
				delete(e.burstWindowStart, k)
				delete(e.burstWindowCount, k)
				delete(e.lastBurstAlert, k)
				evicted++
			}
		}
	}

	if e.maxCachedProfiles > 0 && len(e.profiles) > e.maxCachedProfiles {
		type entry struct {
			key       string
			updatedAt time.Time
		}
		entries := make([]entry, 0, len(e.profiles))
		for k, prof := range e.profiles {
			entries = append(entries, entry{key: k, updatedAt: prof.UpdatedAt})
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].updatedAt.Before(entries[j].updatedAt)
		})
		excess := len(e.profiles) - e.maxCachedProfiles
		for i := 0; i < excess; i++ {
			k := entries[i].key
			delete(e.profiles, k)
			delete(e.lastPersisted, k)
			delete(e.burstWindowStart, k)
			delete(e.burstWindowCount, k)
			delete(e.lastBurstAlert, k)
			evicted++
		}
	}

	return evicted
}

// ipToSubnetCIDR normalizes public IPs to /24 (IPv4) or /48 (IPv6) subnets.
// Returns "" for invalid, loopback, or private/RFC1918 addresses.
func ipToSubnetCIDR(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		mask := net.CIDRMask(24, 32)
		return fmt.Sprintf("%s/24", v4.Mask(mask).String())
	}
	mask := net.CIDRMask(48, 128)
	return fmt.Sprintf("%s/48", ip.Mask(mask).String())
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// ProcessEvent analyzes an incoming identity action for behavioral anomalies
func (e *Engine) ProcessEvent(ctx context.Context, tenant, username, sourceIP, deviceName, action, message string, eventTime time.Time) {
	username = strings.TrimSpace(username)
	if username == "" || username == "-" || username == "unknown" {
		return
	}
	if tenant == "" {
		tenant = "default"
	}
	if eventTime.IsZero() {
		eventTime = time.Now()
	}

	key := fmt.Sprintf("%s:%s", tenant, username)
	curGeo := e.resolveGeo(sourceIP)

	// Fast-path check for existing profile without blocking on DB I/O under lock.
	e.cacheMu.RLock()
	_, found := e.profiles[key]
	e.cacheMu.RUnlock()

	var loadedProf *models.UEBAUserProfile
	if !found && e.store != nil {
		if dbProf, err := e.store.GetUEBAUserProfile(ctx, tenant, username); err == nil && dbProf != nil {
			loadedProf = dbProf
		}
	}

	var anomalies []*models.UEBAAnomaly
	var persistSnapshot *models.UEBAUserProfile

	// Guard all profile reads, anomaly evaluations against cached state, mutations,
	// and snapshot copying under cacheMu so concurrent pipeline workers never race.
	e.cacheMu.Lock()
	prof, exists := e.profiles[key]
	isNew := false
	if !exists {
		isNew = true
		if loadedProf != nil {
			prof = loadedProf
		} else {
			now := eventTime
			prof = &models.UEBAUserProfile{
				TenantSlug:         tenant,
				Username:           username,
				PrimaryWorkstation: deviceName,
				TypicalLoginWindow: "08:00-19:00",
				UsualCIDRs:         []string{},
				BaselineDailyEPS:   1.0,
				TotalEvents:        0,
				LastSeenIP:         sourceIP,
				LastSeenCountry:    curGeo.Country,
				LastSeenCity:       curGeo.City,
				LastSeenLatitude:   curGeo.Latitude,
				LastSeenLongitude:  curGeo.Longitude,
				LastSeenAt:         &now,
				FirstSeenAt:        now,
				UpdatedAt:          now,
			}
		}
		e.profiles[key] = prof
	}

	// 1. Detect Impossible Travel / Geo-Velocity (skip unresolved "Unknown" coordinates)
	if prof.LastSeenAt != nil && prof.LastSeenIP != "" && sourceIP != "" && prof.LastSeenIP != sourceIP &&
		prof.LastSeenCountry != "" && prof.LastSeenCountry != "Unknown" &&
		curGeo.Country != "" && curGeo.Country != "Unknown" {
		diff := eventTime.Sub(*prof.LastSeenAt)
		if diff > 0 && diff < 12*time.Hour {
			velocity := CalculateVelocityKmPerHour(
				prof.LastSeenLatitude, prof.LastSeenLongitude,
				curGeo.Latitude, curGeo.Longitude,
				*prof.LastSeenAt, eventTime,
			)

			dist := HaversineDistance(prof.LastSeenLatitude, prof.LastSeenLongitude, curGeo.Latitude, curGeo.Longitude)
			if dist > 300 && velocity > 900 {
				anomalies = append(anomalies, &models.UEBAAnomaly{
					TenantSlug:  tenant,
					Username:    username,
					AnomalyType: "IMPOSSIBLE_TRAVEL",
					Severity:    "CRITICAL",
					RiskPoints:  40,
					Title:       fmt.Sprintf("Impossible Travel Detected for %s", username),
					Description: fmt.Sprintf("User relocated %.0f km from %s (%s) to %s (%s) in %.1f minutes (implied speed: %.0f km/h)",
						dist, prof.LastSeenCity, prof.LastSeenCountry, curGeo.City, curGeo.Country, diff.Minutes(), velocity),
					SourceIP:   sourceIP,
					DeviceName: deviceName,
					Evidence: map[string]interface{}{
						"previous_ip":       prof.LastSeenIP,
						"previous_location": fmt.Sprintf("%s, %s", prof.LastSeenCity, prof.LastSeenCountry),
						"current_ip":        sourceIP,
						"current_location":  fmt.Sprintf("%s, %s", curGeo.City, curGeo.Country),
						"distance_km":       dist,
						"velocity_kmh":      velocity,
						"time_delta_mins":   diff.Minutes(),
					},
					DetectedAt: eventTime,
				})
			}
		}
	}

	// 2. Detect Dormant Account Reactivation
	if prof.LastSeenAt != nil {
		dormantDuration := eventTime.Sub(*prof.LastSeenAt)
		if dormantDuration > 30*24*time.Hour && prof.TotalEvents > 10 {
			anomalies = append(anomalies, &models.UEBAAnomaly{
				TenantSlug:  tenant,
				Username:    username,
				AnomalyType: "DORMANT_ACCOUNT",
				Severity:    "HIGH",
				RiskPoints:  25,
				Title:       fmt.Sprintf("Dormant Account Reactivated: %s", username),
				Description: fmt.Sprintf("Identity %s logged in after %.0f days of total inactivity", username, dormantDuration.Hours()/24),
				SourceIP:    sourceIP,
				DeviceName:  deviceName,
				Evidence: map[string]interface{}{
					"inactive_days": dormantDuration.Hours() / 24,
					"previous_seen": prof.LastSeenAt.Format(time.RFC3339),
				},
				DetectedAt: eventTime,
			})
		}
	}

	// 3. Detect Suspicious Off-Hours Administrative Activity
	isOffHours := e.temporal.IsOffHoursAccess(eventTime)
	lowerAction := strings.ToLower(action)
	lowerMsg := strings.ToLower(message)
	isAdminAction := strings.Contains(lowerAction, "admin") ||
		strings.Contains(lowerAction, "sudo") ||
		strings.Contains(lowerMsg, "privilege") ||
		strings.Contains(lowerMsg, "useradd") ||
		strings.Contains(lowerMsg, "password")

	if isOffHours && isAdminAction {
		isDrift, prob, driftDesc := e.temporal.EvaluateDrift(eventTime.Hour(), prof.HourlyHistogram, prof.TotalEvents)
		if isDrift {
			anomalies = append(anomalies, &models.UEBAAnomaly{
				TenantSlug:  tenant,
				Username:    username,
				AnomalyType: "OFF_HOURS",
				Severity:    "HIGH",
				RiskPoints:  25,
				Title:       fmt.Sprintf("Off-Hours Administrative Action: %s", username),
				Description: fmt.Sprintf("Administrative operation conducted at %02d:%02d: %s", eventTime.Hour(), eventTime.Minute(), driftDesc),
				SourceIP:    sourceIP,
				DeviceName:  deviceName,
				Evidence: map[string]interface{}{
					"hour":        eventTime.Hour(),
					"probability": prob,
					"action":      action,
					"message":     message,
				},
				DetectedAt: eventTime,
			})
		}
	}

	// 4. Detect Privileged Activity from Unseen External Subnet (UsualCIDRs baseline)
	subnet := ipToSubnetCIDR(sourceIP)
	if subnet != "" && !containsString(prof.UsualCIDRs, subnet) {
		if prof.TotalEvents >= 25 && len(prof.UsualCIDRs) > 0 && isAdminAction {
			anomalies = append(anomalies, &models.UEBAAnomaly{
				TenantSlug:  tenant,
				Username:    username,
				AnomalyType: "NEW_SUBNET",
				Severity:    "MEDIUM",
				RiskPoints:  15,
				Title:       fmt.Sprintf("Privileged Access from New Subnet: %s", username),
				Description: fmt.Sprintf("Identity %s performed an administrative action from previously unseen external subnet %s", username, subnet),
				SourceIP:    sourceIP,
				DeviceName:  deviceName,
				Evidence: map[string]interface{}{
					"subnet":      subnet,
					"source_ip":   sourceIP,
					"usual_cidrs": append([]string(nil), prof.UsualCIDRs...),
					"action":      action,
				},
				DetectedAt: eventTime,
			})
		} else if len(prof.UsualCIDRs) < maxUsualCIDRs {
			prof.UsualCIDRs = append(prof.UsualCIDRs, subnet)
		}
	}

	// 5. Detect Abnormal Event Volume Burst against learned BaselineDailyEPS
	winStart, hasWin := e.burstWindowStart[key]
	if !hasWin || eventTime.Sub(winStart) >= defaultBurstWindow || eventTime.Before(winStart) {
		e.burstWindowStart[key] = eventTime
		e.burstWindowCount[key] = 1
	} else {
		e.burstWindowCount[key]++
	}
	burstCount := e.burstWindowCount[key]
	if prof.TotalEvents >= 30 {
		baseline := prof.BaselineDailyEPS
		if baseline < 1.0 {
			baseline = 1.0
		}
		burstThreshold := int(baseline * 5.0)
		if burstThreshold < e.minBurstThreshold {
			burstThreshold = e.minBurstThreshold
		}
		lastAlert, alerted := e.lastBurstAlert[key]
		if burstCount >= burstThreshold && (!alerted || eventTime.Sub(lastAlert) >= e.burstAlertCooldown) {
			e.lastBurstAlert[key] = eventTime
			anomalies = append(anomalies, &models.UEBAAnomaly{
				TenantSlug:  tenant,
				Username:    username,
				AnomalyType: "VOLUME_BURST",
				Severity:    "HIGH",
				RiskPoints:  20,
				Title:       fmt.Sprintf("Abnormal Activity Volume Burst: %s", username),
				Description: fmt.Sprintf("Identity %s generated %d events in 1 minute (threshold: %d, baseline EPS: %.2f)", username, burstCount, burstThreshold, baseline),
				SourceIP:    sourceIP,
				DeviceName:  deviceName,
				Evidence: map[string]interface{}{
					"events_per_minute": burstCount,
					"threshold":         burstThreshold,
					"baseline_eps":      baseline,
					"source_ip":         sourceIP,
				},
				DetectedAt: eventTime,
			})
		}
	}

	// Update in-memory profile under lock
	if prof.PrimaryWorkstation == "" && deviceName != "" {
		prof.PrimaryWorkstation = deviceName
	}
	h := eventTime.Hour()
	if h >= 0 && h < 24 {
		prof.HourlyHistogram[h]++
	}
	prof.TotalEvents++
	// Recompute learned BaselineDailyEPS (average events per active minute, floor 1.0)
	if !prof.FirstSeenAt.IsZero() {
		activeMins := eventTime.Sub(prof.FirstSeenAt).Minutes()
		if activeMins >= 5.0 {
			learned := float64(prof.TotalEvents) / activeMins
			if learned < 1.0 {
				learned = 1.0
			}
			prof.BaselineDailyEPS = learned
		}
	}
	prof.LastSeenIP = sourceIP
	if curGeo.Country != "" && curGeo.Country != "Unknown" {
		prof.LastSeenCountry = curGeo.Country
		prof.LastSeenCity = curGeo.City
		prof.LastSeenLatitude = curGeo.Latitude
		prof.LastSeenLongitude = curGeo.Longitude
	}
	now := eventTime
	prof.LastSeenAt = &now
	prof.UpdatedAt = now

	// Rate-limit PostgreSQL profile upserts per identity to avoid flooding the DB under high EPS.
	// Always persist immediately on first seen or when an anomaly was detected.
	wallNow := time.Now()
	lastFlush, flushed := e.lastPersisted[key]
	if e.store != nil && (isNew || len(anomalies) > 0 || !flushed || wallNow.Sub(lastFlush) >= e.persistCooldown) {
		e.lastPersisted[key] = wallNow
		snap := *prof
		lastSeenCopy := now
		snap.LastSeenAt = &lastSeenCopy
		if len(prof.UsualCIDRs) > 0 {
			snap.UsualCIDRs = append([]string(nil), prof.UsualCIDRs...)
		}
		persistSnapshot = &snap
	}
	e.cacheMu.Unlock()

	// Perform DB writes & SIEM dispatch outside cacheMu
	for _, anomaly := range anomalies {
		e.recordAnomaly(ctx, anomaly)
	}

	if persistSnapshot != nil {
		go func(p *models.UEBAUserProfile) {
			ctxTimeout, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = e.store.UpsertUEBAUserProfile(ctxTimeout, p)
		}(persistSnapshot)
	}
}

func ruleIDForAnomaly(anomalyType string) string {
	switch anomalyType {
	case "IMPOSSIBLE_TRAVEL":
		return "UEBA-IMPOSSIBLE-TRAVEL"
	case "OFF_HOURS":
		return "UEBA-SUSPICIOUS-OFFHOURS-ADMIN"
	case "DORMANT_ACCOUNT":
		return "UEBA-DORMANT-ACCOUNT-REACTIVATION"
	case "HIGH_RISK_THRESHOLD":
		return "UEBA-USER-HIGH-RISK-THRESHOLD"
	case "VOLUME_BURST":
		return "UEBA-VOLUME-BURST"
	default:
		return "UEBA-ANOMALY-" + anomalyType
	}
}

func (e *Engine) recordAnomaly(ctx context.Context, a *models.UEBAAnomaly) {
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	var prevScore, newScore int
	var storeErr error
	if e.store != nil {
		prevScore, newScore, storeErr = e.store.RecordUEBAAnomaly(ctx, a)
		if storeErr != nil {
			log.Printf("[UEBA] Error recording anomaly: %v", storeErr)
		}
	}

	// Dispatch SIEM Alert for High and Critical behavioral anomalies
	if e.siemDispatcher != nil && (a.Severity == "HIGH" || a.Severity == "CRITICAL") {
		ruleID := ruleIDForAnomaly(a.AnomalyType)

		alert := &models.SIEMAlert{
			ID:             uuid.New(),
			RuleID:         ruleID,
			RuleName:       a.Title,
			Severity:       a.Severity,
			RiskScore:      a.RiskPoints * 2,
			Category:       "ueba_insider_threat",
			Status:         "NEW",
			SourceIP:       a.SourceIP,
			DestinationIP:  "",
			Username:       a.Username,
			DeviceName:     a.DeviceName,
			EventCount:     1,
			FirstSeen:      a.DetectedAt,
			LastSeen:       a.DetectedAt,
			MitreTactic:    "Initial Access / Lateral Movement",
			MitreTechnique: "T1078",
			Summary:        a.Description,
			Tenant:         a.TenantSlug,
			CreatedAt:      a.DetectedAt,
			UpdatedAt:      a.DetectedAt,
			EvidenceLogs: []string{
				fmt.Sprintf("UEBA Anomaly %s: %s (Severity: %s, RiskPoints: +%d, Source: %s)", a.AnomalyType, a.Title, a.Severity, a.RiskPoints, a.SourceIP),
			},
		}
		e.siemDispatcher.DispatchDirectAlert(alert)
	}

	// Edge-triggered CRITICAL SIEM alert when aggregate identity risk crosses the threshold (>= 80)
	if e.siemDispatcher != nil && storeErr == nil && prevScore < highRiskAlertThreshold && newScore >= highRiskAlertThreshold {
		thresholdAlert := &models.SIEMAlert{
			ID:             uuid.New(),
			RuleID:         ruleIDForAnomaly("HIGH_RISK_THRESHOLD"),
			RuleName:       fmt.Sprintf("UEBA Critical Risk Threshold Exceeded: %s", a.Username),
			Severity:       "CRITICAL",
			RiskScore:      95,
			Category:       "ueba_insider_threat",
			Status:         "NEW",
			SourceIP:       a.SourceIP,
			DestinationIP:  "",
			Username:       a.Username,
			DeviceName:     a.DeviceName,
			EventCount:     1,
			FirstSeen:      a.DetectedAt,
			LastSeen:       a.DetectedAt,
			MitreTactic:    "Initial Access / Lateral Movement",
			MitreTechnique: "T1078",
			Summary:        fmt.Sprintf("Identity %s aggregate UEBA risk score crossed critical threshold (%d -> %d / 100) following %s", a.Username, prevScore, newScore, a.AnomalyType),
			Tenant:         a.TenantSlug,
			CreatedAt:      a.DetectedAt,
			UpdatedAt:      a.DetectedAt,
			EvidenceLogs: []string{
				fmt.Sprintf("UEBA Risk Threshold Crossed: %s (%d -> %d) triggered by %s: %s", a.Username, prevScore, newScore, a.AnomalyType, a.Title),
			},
		}
		e.siemDispatcher.DispatchDirectAlert(thresholdAlert)
	}
}

// SimulateAnomaly allows operators to inject synthetic anomalies for verification
func (e *Engine) SimulateAnomaly(ctx context.Context, tenant, username, anomalyType, sourceIP, deviceName string) (*models.UEBAAnomaly, error) {
	if username == "" {
		username = "sec-admin"
	}
	if tenant == "" {
		tenant = "default"
	}
	if sourceIP == "" {
		sourceIP = "198.51.100.42"
	}
	if deviceName == "" {
		deviceName = "FINANCE-SRV01"
	}

	now := time.Now()
	var a models.UEBAAnomaly

	switch anomalyType {
	case "IMPOSSIBLE_TRAVEL":
		a = models.UEBAAnomaly{
			TenantSlug:  tenant,
			Username:    username,
			AnomalyType: "IMPOSSIBLE_TRAVEL",
			Severity:    "CRITICAL",
			RiskPoints:  40,
			Title:       fmt.Sprintf("Simulated: Impossible Travel Detected for %s", username),
			Description: fmt.Sprintf("Identity %s authenticated from New York, United States (40.71, -74.00) 15 minutes after authentication from Istanbul, Turkey (41.01, 28.98). Implied velocity: 3,210 km/h.", username),
			SourceIP:    sourceIP,
			DeviceName:  deviceName,
			Evidence: map[string]interface{}{
				"origin_city":        "Istanbul",
				"origin_country":     "Turkey",
				"destination_city":   "New York",
				"destination_country":"United States",
				"implied_velocity":   3210,
				"delta_minutes":      15,
				"simulation":         true,
			},
			DetectedAt: now,
		}
	case "OFF_HOURS":
		a = models.UEBAAnomaly{
			TenantSlug:  tenant,
			Username:    username,
			AnomalyType: "OFF_HOURS",
			Severity:    "HIGH",
			RiskPoints:  25,
			Title:       fmt.Sprintf("Simulated: Off-Hours Privilege Escalation by %s", username),
			Description: fmt.Sprintf("Identity %s executed sudo group elevation at 03:22 AM on Sunday, deviating from historical baseline (P = 0.3%%).", username),
			SourceIP:    sourceIP,
			DeviceName:  deviceName,
			Evidence: map[string]interface{}{
				"hour":         3,
				"action":       "sudo /bin/bash",
				"baseline_pct": 0.3,
				"simulation":   true,
			},
			DetectedAt: now,
		}
	case "DORMANT_ACCOUNT":
		a = models.UEBAAnomaly{
			TenantSlug:  tenant,
			Username:    username,
			AnomalyType: "DORMANT_ACCOUNT",
			Severity:    "HIGH",
			RiskPoints:  25,
			Title:       fmt.Sprintf("Simulated: Dormant Account Reactivated: %s", username),
			Description: fmt.Sprintf("Identity %s logged in and changed domain policies after 64 days of inactivity.", username),
			SourceIP:    sourceIP,
			DeviceName:  deviceName,
			Evidence: map[string]interface{}{
				"inactive_days": 64,
				"simulation":    true,
			},
			DetectedAt: now,
		}
	default:
		a = models.UEBAAnomaly{
			TenantSlug:  tenant,
			Username:    username,
			AnomalyType: "PRIVILEGE_BURST",
			Severity:    "MEDIUM",
			RiskPoints:  15,
			Title:       fmt.Sprintf("Simulated: Rapid Privilege Escalation by %s", username),
			Description: fmt.Sprintf("User %s acquired 4 elevated roles within a 60-second window.", username),
			SourceIP:    sourceIP,
			DeviceName:  deviceName,
			Evidence: map[string]interface{}{
				"elevation_count": 4,
				"simulation":      true,
			},
			DetectedAt: now,
		}
	}

	e.recordAnomaly(ctx, &a)
	return &a, nil
}
