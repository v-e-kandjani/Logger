package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/syslog-platform/logger/internal/auth/ad"
	"github.com/syslog-platform/logger/internal/models"
	"golang.org/x/crypto/bcrypt"
)

const (
	SessionCookieName        = "syslog_session"
	SessionDuration          = 24 * time.Hour
	authRateLimitMaxAttempts = 10
	authRateLimitWindow      = 5 * time.Minute
)

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

type authAttemptRecord struct {
	failures []time.Time
}

// AuthRateLimiter provides per-IP sliding-window brute-force protection for authentication endpoints.
type AuthRateLimiter struct {
	mu          sync.Mutex
	records     map[string]*authAttemptRecord
	maxAttempts int
	window      time.Duration
}

func NewAuthRateLimiter(maxAttempts int, window time.Duration) *AuthRateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = authRateLimitMaxAttempts
	}
	if window <= 0 {
		window = authRateLimitWindow
	}
	rl := &AuthRateLimiter{
		records:     make(map[string]*authAttemptRecord),
		maxAttempts: maxAttempts,
		window:      window,
	}
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			rl.cleanup()
		}
	}()
	return rl
}

func (rl *AuthRateLimiter) Allow(key string) (bool, int) {
	if rl == nil {
		return true, 0
	}
	now := time.Now()
	cutoff := now.Add(-rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rec, ok := rl.records[key]
	if !ok {
		return true, 0
	}
	kept := rec.failures[:0]
	for _, ts := range rec.failures {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	rec.failures = kept
	if len(rec.failures) == 0 {
		delete(rl.records, key)
		return true, 0
	}
	if len(rec.failures) >= rl.maxAttempts {
		retryAfter := int(rec.failures[0].Add(rl.window).Sub(now).Seconds())
		if retryAfter < 1 {
			retryAfter = 1
		}
		return false, retryAfter
	}
	return true, 0
}

func (rl *AuthRateLimiter) RecordFailure(key string) {
	if rl == nil {
		return
	}
	now := time.Now()
	cutoff := now.Add(-rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rec, ok := rl.records[key]
	if !ok {
		rec = &authAttemptRecord{}
		rl.records[key] = rec
	}
	kept := rec.failures[:0]
	for _, ts := range rec.failures {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	rec.failures = append(kept, now)
}

func (rl *AuthRateLimiter) Reset(key string) {
	if rl == nil {
		return
	}
	rl.mu.Lock()
	delete(rl.records, key)
	rl.mu.Unlock()
}

func (rl *AuthRateLimiter) cleanup() {
	cutoff := time.Now().Add(-rl.window)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	for k, rec := range rl.records {
		kept := rec.failures[:0]
		for _, ts := range rec.failures {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(rl.records, k)
		} else {
			rec.failures = kept
		}
	}
}

func (h *Handler) checkAuthRateLimit(w http.ResponseWriter, r *http.Request, scope string) (string, bool) {
	key := scope + ":" + getClientIP(r)
	if h.authLimiter == nil {
		return key, true
	}
	allowed, retryAfter := h.authLimiter.Allow(key)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "too many failed authentication attempts; please try again later",
		})
		return key, false
	}
	return key, true
}

type Session struct {
	ID            string    `json:"id"`
	UserID        uuid.UUID `json:"user_id"`
	Username      string    `json:"username"`
	FullName      string    `json:"full_name"`
	Role          string    `json:"role"`
	TenantSlug    string    `json:"tenant_slug"`
	IsTenantAdmin bool      `json:"is_tenant_admin"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// IsRootOperator reports whether the session belongs to the root (MSSP) organization,
// which may view and manage every tenant's nodes, devices and logs without quotas.
func (s *Session) IsRootOperator() bool {
	return s.TenantSlug == "" || s.TenantSlug == "default"
}

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

func NewSessionManager() *SessionManager {
	sm := &SessionManager{
		sessions: make(map[string]*Session),
	}
	// Background cleanup of expired sessions
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		for range ticker.C {
			sm.cleanup()
		}
	}()
	return sm
}

func (sm *SessionManager) Create(user *models.User) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)

	tenant := user.TenantSlug
	if tenant == "" {
		tenant = "default"
	}
	s := &Session{
		ID:            token,
		UserID:        user.ID,
		Username:      user.Username,
		FullName:      user.FullName,
		Role:          user.Role,
		TenantSlug:    tenant,
		IsTenantAdmin: user.IsTenantAdmin,
		ExpiresAt:     time.Now().Add(SessionDuration),
	}

	sm.mu.Lock()
	sm.sessions[token] = s
	sm.mu.Unlock()

	return token
}

func (sm *SessionManager) Get(token string) (*Session, bool) {
	if token == "" {
		return nil, false
	}
	sm.mu.RLock()
	s, ok := sm.sessions[token]
	sm.mu.RUnlock()

	if !ok || time.Now().After(s.ExpiresAt) {
		if ok {
			sm.Delete(token)
		}
		return nil, false
	}
	return s, true
}

func (sm *SessionManager) Delete(token string) {
	sm.mu.Lock()
	delete(sm.sessions, token)
	sm.mu.Unlock()
}

func (sm *SessionManager) cleanup() {
	now := time.Now()
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for k, s := range sm.sessions {
		if now.After(s.ExpiresAt) {
			delete(sm.sessions, k)
		}
	}
}

// Authentication HTTP Handlers

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (h *Handler) handleLoginAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	limitKey, allowed := h.checkAuthRateLimit(w, r, "login")
	if !allowed {
		return
	}

	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username and password required"})
		return
	}

	ctx, cancel := contextWithTimeout(r, 8*time.Second)
	defer cancel()

	user, err := h.pgDB.GetUserByUsername(ctx, req.Username)
	var authenticatedUser *models.User

	if err == nil {
		if !user.IsEnabled {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "user account is disabled"})
			return
		}

		if user.AuthSource == "ad" {
			// Authenticate against Active Directory domain controller
			settings, setErr := h.pgDB.GetSettings(ctx)
			if setErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed loading directory settings"})
				return
			}
			adCfg := ad.LoadConfigFromSettings(settings)
			if !adCfg.Enabled {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Active Directory authentication is currently disabled in system settings"})
				return
			}
			client := ad.NewClient(adCfg)
			adUser, authErr := client.AuthenticateUser(req.Username, req.Password)
			if authErr != nil {
				h.authLimiter.RecordFailure(limitKey)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid active directory username or password"})
				return
			}
			if adUser.FullName != "" && adUser.FullName != user.FullName {
				user.FullName = adUser.FullName
			}
			authenticatedUser = user
		} else {
			// Local password check
			if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
				h.authLimiter.RecordFailure(limitKey)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
				return
			}
			authenticatedUser = user
		}
	} else {
		// User does not exist locally; attempt dynamic Active Directory login if enabled
		settings, setErr := h.pgDB.GetSettings(ctx)
		if setErr == nil {
			adCfg := ad.LoadConfigFromSettings(settings)
			if adCfg.Enabled {
				client := ad.NewClient(adCfg)
				adUser, authErr := client.AuthenticateUser(req.Username, req.Password)
				if authErr == nil {
					provisioned, provErr := h.pgDB.UpsertADUser(ctx, adUser.Username, adUser.FullName, adUser.Email, adUser.Role)
					if provErr == nil {
						authenticatedUser = provisioned
					}
				}
			}
		}
		if authenticatedUser == nil {
			h.authLimiter.RecordFailure(limitKey)
			h.recordAudit(r, "AUTH_LOGIN", "auth/login", "FAILED", map[string]interface{}{"username": req.Username, "reason": "invalid credentials"})
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
			return
		}
	}

	h.authLimiter.Reset(limitKey)

	// Multi-Factor Authentication (MFA) Enforcement Check
	if authenticatedUser.MFAEnabled {
		ticket := h.mfaTickets.Create(authenticatedUser.ID, authenticatedUser.Username)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":       "mfa_required",
			"mfa_required": true,
			"mfa_ticket":   ticket,
			"username":     authenticatedUser.Username,
			"mfa_provider": authenticatedUser.MFAProvider,
		})
		return
	}

	// Create authenticated session
	token := h.sessions.Create(authenticatedUser)
	_ = h.pgDB.UpdateUserLastLogin(ctx, authenticatedUser.ID)

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(SessionDuration),
		MaxAge:   int(SessionDuration.Seconds()),
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})

	h.recordAudit(r, "AUTH_LOGIN", "auth/login", "SUCCESS", map[string]interface{}{"username": authenticatedUser.Username, "role": authenticatedUser.Role})

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"user": map[string]any{
			"username":  authenticatedUser.Username,
			"full_name": authenticatedUser.FullName,
			"role":      authenticatedUser.Role,
		},
	})
}

func (h *Handler) handleLogoutAPI(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
		if sess, ok := h.sessions.Get(cookie.Value); ok && sess != nil {
			h.recordAudit(r, "AUTH_LOGOUT", "auth/logout", "SUCCESS", map[string]interface{}{"username": sess.Username})
		}
		h.sessions.Delete(cookie.Value)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ValidatePasswordPolicy verifies that a password meets enterprise complexity rules
func ValidatePasswordPolicy(pw string) error {
	if len(pw) < 8 {
		return errors.New("password must be at least 8 characters long")
	}
	var hasUpper, hasLower, hasNumber, hasSpecial bool
	for _, ch := range pw {
		switch {
		case ch >= 'A' && ch <= 'Z':
			hasUpper = true
		case ch >= 'a' && ch <= 'z':
			hasLower = true
		case ch >= '0' && ch <= '9':
			hasNumber = true
		case strings.ContainsRune("!@#$%^&*()-_=+[]{}|;:,.<>?/~`", ch):
			hasSpecial = true
		}
	}
	if !hasUpper {
		return errors.New("password must contain at least one uppercase letter (A-Z)")
	}
	if !hasLower {
		return errors.New("password must contain at least one lowercase letter (a-z)")
	}
	if !hasNumber {
		return errors.New("password must contain at least one number (0-9)")
	}
	if !hasSpecial {
		return errors.New("password must contain at least one special character (!@#$%^&*...)")
	}
	return nil
}

// handleSelfChangePasswordAPI allows an authenticated user to change their own password
func (h *Handler) handleSelfChangePasswordAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	session, ok := h.getSession(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}

	if strings.TrimSpace(req.CurrentPassword) == "" || strings.TrimSpace(req.NewPassword) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "current password and new password are required"})
		return
	}

	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()

	user, err := h.pgDB.GetUserByID(ctx, session.UserID)
	if err != nil || user == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}

	// Verify current password
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.CurrentPassword)); err != nil {
		h.recordAudit(r, "AUTH_PASSWORD_CHANGE", "user/"+session.Username, "FAILED", map[string]interface{}{"reason": "current password incorrect"})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "current password is incorrect"})
		return
	}

	// Validate complexity
	if err := ValidatePasswordPolicy(req.NewPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// Prevent reusing current password
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.NewPassword)); err == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new password cannot be the same as your current password"})
		return
	}

	if err := h.pgDB.ResetUserPassword(ctx, session.UserID, req.NewPassword); err != nil {
		h.recordAudit(r, "AUTH_PASSWORD_CHANGE", "user/"+session.Username, "FAILED", map[string]interface{}{"error": err.Error()})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed changing password: " + err.Error()})
		return
	}

	h.recordAudit(r, "AUTH_PASSWORD_CHANGE", "user/"+session.Username, "SUCCESS", map[string]interface{}{"username": session.Username})
	writeJSON(w, http.StatusOK, map[string]string{"status": "password_changed_successfully"})
}

func (h *Handler) getSession(r *http.Request) (*Session, bool) {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, false
	}
	return h.sessions.Get(cookie.Value)
}

func (h *Handler) requireAdmin(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	session, ok := h.getSession(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	if session.Role != "Super Administrator" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "access denied: administrator privileges required"})
		return nil, false
	}
	return session, true
}

func sessionHasRole(session *Session, allowedRoles []string) bool {
	if session == nil {
		return false
	}
	if session.Role == "Super Administrator" {
		return true
	}
	for _, role := range allowedRoles {
		if role == "TenantAdmin" && session.IsTenantAdmin {
			return true
		}
		if strings.EqualFold(session.Role, role) {
			return true
		}
	}
	return false
}

// requireRoles wraps a handler and restricts access to authenticated users holding one of allowedRoles.
// Super Administrator is always permitted.
func (h *Handler) requireRoles(next http.HandlerFunc, allowedRoles ...string) http.HandlerFunc {
	return h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		session, ok := h.getSession(r)
		if !ok || !sessionHasRole(session, allowedRoles) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "access denied: insufficient role privileges"})
			return
		}
		next(w, r)
	})
}

// requireWriteRoles allows GET/HEAD for any authenticated session while requiring one of allowedRoles
// for state-mutating HTTP methods (POST, PUT, PATCH, DELETE).
func (h *Handler) requireWriteRoles(next http.HandlerFunc, allowedRoles ...string) http.HandlerFunc {
	return h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		session, ok := h.getSession(r)
		if !ok || !sessionHasRole(session, allowedRoles) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "access denied: insufficient role privileges"})
			return
		}
		next(w, r)
	})
}

// requireRootSuperAdmin restricts global, cross-tenant operations to root-organization Super Administrators.
func (h *Handler) requireRootSuperAdmin(next http.HandlerFunc) http.HandlerFunc {
	return h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		session, ok := h.getSession(r)
		if !ok || session.Role != "Super Administrator" || !session.IsRootOperator() {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "access denied: root super administrator privileges required"})
			return
		}
		next(w, r)
	})
}

// requireWriteRootSuperAdmin allows GET/HEAD for authenticated users while restricting mutations
// to root-organization Super Administrators.
func (h *Handler) requireWriteRootSuperAdmin(next http.HandlerFunc) http.HandlerFunc {
	return h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		session, ok := h.getSession(r)
		if !ok || session.Role != "Super Administrator" || !session.IsRootOperator() {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "access denied: root super administrator privileges required"})
			return
		}
		next(w, r)
	})
}

func (h *Handler) handleMeAPI(w http.ResponseWriter, r *http.Request) {
	session, ok := h.getSession(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":   true,
		"user_id":         session.UserID,
		"username":        session.Username,
		"full_name":       session.FullName,
		"role":            session.Role,
		"tenant_slug":     session.TenantSlug,
		"is_tenant_admin": session.IsTenantAdmin,
		"is_root":         session.IsRootOperator(),
	})
}

// tenantScope resolves which tenant's data a request may see.
// Returns "" for the global (all tenants) view.
//   - Tenant users are always locked to their own tenant (header/query ignored).
//   - Root operators may pick a tenant via the X-Tenant header or ?tenant= query;
//     empty or "all" means every tenant aggregated.
func (h *Handler) tenantScope(r *http.Request) string {
	if session, ok := h.getSession(r); ok && !session.IsRootOperator() {
		return session.TenantSlug
	}
	t := strings.TrimSpace(r.Header.Get("X-Tenant"))
	if q := strings.TrimSpace(r.URL.Query().Get("tenant")); q != "" {
		t = q
	}
	if t == "all" || t == "*" {
		return ""
	}
	return t
}

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
		if _, ok := h.sessions.Get(cookie.Value); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	http.ServeFile(w, r, "./web/templates/login.html")
}
