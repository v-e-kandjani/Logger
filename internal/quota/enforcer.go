package quota

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/syslog-platform/logger/internal/database/postgres"
	"github.com/syslog-platform/logger/internal/models"
)

// QuotaEnforcer manages active tenant-level rate limiting (EPS) and platform license EPS caps.
type QuotaEnforcer struct {
	mu                 sync.RWMutex
	db                 *postgres.DB
	tenantEPS          map[string]*tenantRateBucket
	tenantCache        map[string]*cachedTenant
	cacheTTL           time.Duration
	platformMaxEPSFunc func() int
}

type cachedTenant struct {
	tenant   *models.Tenant
	cachedAt time.Time
}

type tenantRateBucket struct {
	mu         sync.Mutex
	lastSec    int64
	secCount   int
	avgEPS     float64
	history    [10]int
	historyIdx int
}

// NewQuotaEnforcer creates a new quota enforcer instance
func NewQuotaEnforcer(db *postgres.DB) *QuotaEnforcer {
	return &QuotaEnforcer{
		db:          db,
		tenantEPS:   make(map[string]*tenantRateBucket),
		tenantCache: make(map[string]*cachedTenant),
		cacheTTL:    10 * time.Second,
	}
}

// SetPlatformMaxEPSProvider configures a dynamic callback (e.g. from offline license manager)
// returning the platform-wide maximum EPS cap (0 = unlimited).
func (q *QuotaEnforcer) SetPlatformMaxEPSProvider(fn func() int) {
	q.mu.Lock()
	q.platformMaxEPSFunc = fn
	q.mu.Unlock()
}

func (q *QuotaEnforcer) platformMaxEPS() int {
	q.mu.RLock()
	fn := q.platformMaxEPSFunc
	q.mu.RUnlock()
	if fn == nil {
		return 0
	}
	return fn()
}

func (q *QuotaEnforcer) checkBucket(bucketKey string, maxEPS, incomingCount int) (bool, float64, int) {
	bucket := q.getRateBucket(bucketKey)
	bucket.mu.Lock()
	defer bucket.mu.Unlock()

	nowSec := time.Now().Unix()
	if bucket.lastSec != nowSec {
		bucket.historyIdx = (bucket.historyIdx + 1) % 10
		bucket.history[bucket.historyIdx] = bucket.secCount
		bucket.secCount = 0
		bucket.lastSec = nowSec

		sum := 0
		for _, c := range bucket.history {
			sum += c
		}
		bucket.avgEPS = float64(sum) / 10.0
	}

	if bucket.secCount+incomingCount > maxEPS {
		return false, bucket.avgEPS, bucket.secCount + incomingCount
	}
	bucket.secCount += incomingCount
	return true, bucket.avgEPS, bucket.secCount
}

// CheckIngestQuota verifies platform license EPS cap, tenant status, and tenant EPS rate limit.
func (q *QuotaEnforcer) CheckIngestQuota(ctx context.Context, tenantSlug string, incomingCount int) (allowed bool, currentEPS float64, maxEPS int, err error) {
	// 1. Platform-wide offline license MaxEPS enforcement (applies across all tenants when > 0)
	if platMax := q.platformMaxEPS(); platMax > 0 {
		ok, cur, burst := q.checkBucket("__platform__", platMax, incomingCount)
		if !ok {
			return false, cur, platMax, fmt.Errorf("platform licensed EPS limit exceeded: burst %d EPS > license cap %d EPS", burst, platMax)
		}
	}

	// Root 'default' tenant has unlimited per-tenant quotas (0 = ∞)
	if tenantSlug == "" || tenantSlug == "default" {
		return true, 0, 0, nil
	}

	tenant, err := q.getTenant(ctx, tenantSlug)
	if err != nil {
		// Fail-open to avoid dropping valid syslog traffic if database is unreachable
		return true, 0, 0, nil
	}
	if tenant == nil {
		return false, 0, 0, fmt.Errorf("tenant '%s' not found", tenantSlug)
	}

	if tenant.Status == "suspended" {
		return false, 0, tenant.MaxEPS, fmt.Errorf("tenant '%s' is suspended", tenantSlug)
	}

	maxEPS = tenant.MaxEPS
	// 0 means unlimited
	if maxEPS <= 0 {
		return true, 0, 0, nil
	}

	ok, cur, burst := q.checkBucket(tenantSlug, maxEPS, incomingCount)
	if !ok {
		return false, cur, maxEPS, fmt.Errorf("tenant '%s' EPS quota exceeded: burst %d EPS > limit %d EPS", tenantSlug, burst, maxEPS)
	}
	return true, cur, maxEPS, nil
}

// RecordIngest increments the counter for a tenant
func (q *QuotaEnforcer) RecordIngest(tenantSlug string, count int) {
	if tenantSlug == "" || tenantSlug == "default" {
		return
	}
	bucket := q.getRateBucket(tenantSlug)
	bucket.mu.Lock()
	defer bucket.mu.Unlock()

	nowSec := time.Now().Unix()
	if bucket.lastSec != nowSec {
		bucket.historyIdx = (bucket.historyIdx + 1) % 10
		bucket.history[bucket.historyIdx] = bucket.secCount
		bucket.secCount = 0
		bucket.lastSec = nowSec
	}
	bucket.secCount += count
}

// GetCurrentEPS returns the real-time EPS calculation for a tenant
func (q *QuotaEnforcer) GetCurrentEPS(tenantSlug string) float64 {
	q.mu.RLock()
	bucket, ok := q.tenantEPS[tenantSlug]
	q.mu.RUnlock()
	if !ok {
		return 0
	}
	bucket.mu.Lock()
	defer bucket.mu.Unlock()
	return bucket.avgEPS
}

func (q *QuotaEnforcer) getRateBucket(tenantSlug string) *tenantRateBucket {
	q.mu.Lock()
	defer q.mu.Unlock()
	b, ok := q.tenantEPS[tenantSlug]
	if !ok {
		b = &tenantRateBucket{lastSec: time.Now().Unix()}
		q.tenantEPS[tenantSlug] = b
	}
	return b
}

func (q *QuotaEnforcer) getTenant(ctx context.Context, tenantSlug string) (*models.Tenant, error) {
	q.mu.RLock()
	cached, ok := q.tenantCache[tenantSlug]
	q.mu.RUnlock()

	if ok && time.Since(cached.cachedAt) < q.cacheTTL {
		return cached.tenant, nil
	}

	if q.db == nil {
		return nil, nil
	}

	t, err := q.db.GetTenantBySlug(ctx, tenantSlug)
	if err != nil {
		return nil, err
	}

	q.mu.Lock()
	q.tenantCache[tenantSlug] = &cachedTenant{
		tenant:   t,
		cachedAt: time.Now(),
	}
	q.mu.Unlock()

	return t, nil
}
