package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const (
	DefaultIdleTimeout    = 30 * time.Minute
	MaxSessionsPerAgent   = 6
	MaxGlobalSessions     = 128
	controlWriteWait      = 10 * time.Second
	streamWriteWait       = 15 * time.Second
	controlPingPeriod     = 25 * time.Second
	maxWebSocketFrameSize = 1024 * 1024 // 1 MiB
)

// ControlMessage is pushed over the agent's outbound control WebSocket for sub-second session startup.
type ControlMessage struct {
	Type       string `json:"type"` // open_shell, open_tcp, wake_tasks, ping
	SessionID  string `json:"session_id,omitempty"`
	TargetHost string `json:"target_host,omitempty"`
	TargetPort int    `json:"target_port,omitempty"`
	Cols       int    `json:"cols,omitempty"`
	Rows       int    `json:"rows,omitempty"`
}

// ShellFrame is exchanged as JSON text frames between Browser <-> LogSeal <-> Agent during interactive shell sessions.
type ShellFrame struct {
	Type  string `json:"type"` // input, output, resize, error, exit
	Data  string `json:"data,omitempty"`
	Cols  int    `json:"cols,omitempty"`
	Rows  int    `json:"rows,omitempty"`
	Error string `json:"error,omitempty"`
}

// ValidateTunnelTargetPort enforces an explicit allowlist of safe remote administration ports on loopback.
func ValidateTunnelTargetPort(port int) bool {
	switch port {
	case 22, 3389, 5900, 5985, 5986:
		return true
	default:
		return false
	}
}

// ValidateTunnelPortAgainstPolicy enforces both the hardcoded safe loopback allowlist
// and the tenant's configured PAM allowed_ports CSV list (e.g. "22,3389").
func ValidateTunnelPortAgainstPolicy(port int, allowedCSV string) bool {
	if !ValidateTunnelTargetPort(port) {
		return false
	}
	trimmed := strings.TrimSpace(allowedCSV)
	if trimmed == "" {
		return true
	}
	hasValidEntry := false
	for _, tok := range strings.Split(trimmed, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		p, err := strconv.Atoi(tok)
		if err != nil || p <= 0 {
			continue
		}
		hasValidEntry = true
		if p == port {
			return true
		}
	}
	return !hasValidEntry
}

// Session tracks a single audited remote shell or TCP proxy session brokered by the Hub.
type Session struct {
	ID                uuid.UUID
	TenantSlug        string
	AgentID           uuid.UUID
	AgentUUID         string
	Hostname          string
	Protocol          string // shell, rdp_native, rdp_html5, ssh
	TargetPort        int
	CreatedBy         string
	SourceIP          string
	CreatedAt         time.Time
	ConnectedAt       *time.Time
	IdleTimeout       time.Duration
	MaxTenantSessions int // optional per-tenant concurrent session cap from pam_settings (0 = default)

	streamCh chan *websocket.Conn

	mu        sync.Mutex
	cancel    context.CancelFunc
	agentConn *websocket.Conn
	closed    bool
}

type controlClient struct {
	agentUUID string
	conn      *websocket.Conn
	writeMu   sync.Mutex
}

func (c *controlClient) sendJSON(v any) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(controlWriteWait))
	return c.conn.WriteJSON(v)
}

func (c *controlClient) ping() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(controlWriteWait))
	return c.conn.WriteMessage(websocket.PingMessage, nil)
}

// Hub manages persistent outbound agent control channels and active remote tunnel sessions.
type Hub struct {
	mu       sync.RWMutex
	controls map[string]*controlClient
	sessions map[string]*Session
}

func NewHub() *Hub {
	return &Hub{
		controls: make(map[string]*controlClient),
		sessions: make(map[string]*Session),
	}
}

// RegisterControl attaches an agent's persistent outbound control WebSocket.
// Returns a cleanup callback that removes this exact connection when it closes.
func (h *Hub) RegisterControl(agentUUID string, conn *websocket.Conn) (cleanup func()) {
	client := &controlClient{
		agentUUID: agentUUID,
		conn:      conn,
	}

	h.mu.Lock()
	old := h.controls[agentUUID]
	h.controls[agentUUID] = client
	h.mu.Unlock()

	if old != nil && old.conn != conn {
		_ = old.conn.Close()
	}

	return func() {
		h.mu.Lock()
		if cur, ok := h.controls[agentUUID]; ok && cur == client {
			delete(h.controls, agentUUID)
		}
		h.mu.Unlock()
		_ = conn.Close()
	}
}

// ServeControlLoop maintains keepalive pings and reads control frames until disconnect.
func (h *Hub) ServeControlLoop(ctx context.Context, agentUUID string, conn *websocket.Conn) {
	cleanup := h.RegisterControl(agentUUID, conn)
	defer cleanup()

	conn.SetReadLimit(64 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(controlPingPeriod * 3))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(controlPingPeriod * 3))
		return nil
	})

	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(controlPingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				_ = conn.Close()
				return
			case <-ticker.C:
				h.mu.RLock()
				c := h.controls[agentUUID]
				h.mu.RUnlock()
				if c == nil || c.conn != conn {
					return
				}
				if err := c.ping(); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	defer close(done)
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(controlPingPeriod * 3))
	}
}

// IsAgentOnline returns true if the agent currently holds an active outbound control tunnel.
func (h *Hub) IsAgentOnline(agentUUID string) bool {
	if h == nil || agentUUID == "" {
		return false
	}
	h.mu.RLock()
	_, ok := h.controls[agentUUID]
	h.mu.RUnlock()
	return ok
}

// OnlineAgentUUIDs returns all agent UUIDs currently connected to the control hub.
func (h *Hub) OnlineAgentUUIDs() []string {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.controls))
	for u := range h.controls {
		out = append(out, u)
	}
	return out
}

// DispatchControl pushes a control command instantaneously to a connected agent.
func (h *Hub) DispatchControl(agentUUID string, msg ControlMessage) error {
	if h == nil {
		return errors.New("tunnel hub unavailable")
	}
	h.mu.RLock()
	c, ok := h.controls[agentUUID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return fmt.Errorf("agent %s does not have an active outbound control tunnel", agentUUID)
	}
	return c.sendJSON(msg)
}

// CreateSession registers a new pending tunnel session with per-agent and global caps.
func (h *Hub) CreateSession(s *Session) error {
	if h == nil || s == nil {
		return errors.New("invalid session")
	}
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	if s.IdleTimeout <= 0 {
		s.IdleTimeout = DefaultIdleTimeout
	}
	s.streamCh = make(chan *websocket.Conn, 1)

	h.mu.Lock()
	defer h.mu.Unlock()

	if len(h.sessions) >= MaxGlobalSessions {
		return errors.New("maximum global concurrent remote sessions reached")
	}
	agentCount := 0
	tenantCount := 0
	for _, existing := range h.sessions {
		if existing.AgentUUID == s.AgentUUID {
			agentCount++
		}
		if s.TenantSlug != "" && existing.TenantSlug == s.TenantSlug {
			tenantCount++
		}
	}
	if s.MaxTenantSessions > 0 && tenantCount >= s.MaxTenantSessions {
		return fmt.Errorf("maximum concurrent remote sessions (%d) reached for this tenant policy", s.MaxTenantSessions)
	}
	if agentCount >= MaxSessionsPerAgent {
		return errors.New("maximum concurrent remote sessions for this endpoint reached")
	}

	h.sessions[s.ID.String()] = s
	return nil
}

// GetSession retrieves an active or pending session by ID.
func (h *Hub) GetSession(sessionID string) (*Session, bool) {
	if h == nil {
		return nil, false
	}
	h.mu.RLock()
	s, ok := h.sessions[sessionID]
	h.mu.RUnlock()
	return s, ok
}

// AttachAgentStream delivers the agent's outbound data WebSocket to the waiting session bridge.
func (h *Hub) AttachAgentStream(sessionID, agentUUID string, conn *websocket.Conn) error {
	s, ok := h.GetSession(sessionID)
	if !ok {
		return errors.New("remote session not found or expired")
	}
	if s.AgentUUID != agentUUID {
		return errors.New("agent_uuid mismatch for remote session")
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("remote session already closed")
	}
	now := time.Now().UTC()
	s.ConnectedAt = &now
	s.agentConn = conn
	s.mu.Unlock()

	select {
	case s.streamCh <- conn:
		return nil
	default:
		return errors.New("agent stream already attached to session")
	}
}

// WaitForAgentStream blocks until the agent connects its data tunnel or the timeout expires.
func (h *Hub) WaitForAgentStream(ctx context.Context, sessionID string, timeout time.Duration) (*websocket.Conn, error) {
	s, ok := h.GetSession(sessionID)
	if !ok {
		return nil, errors.New("remote session not found")
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, errors.New("timed out waiting for agent outbound tunnel connection")
	case conn := <-s.streamCh:
		if conn == nil {
			return nil, errors.New("session terminated before agent connected")
		}
		return conn, nil
	}
}

// SetSessionCancel attaches a cancellation callback so admins can forcefully terminate the live session.
func (h *Hub) SetSessionCancel(sessionID string, cancel context.CancelFunc) {
	s, ok := h.GetSession(sessionID)
	if !ok {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return
	}
	s.cancel = cancel
	s.mu.Unlock()
}

// TerminateSession forcefully closes an active or pending session.
func (h *Hub) TerminateSession(sessionID string) bool {
	h.mu.Lock()
	s, ok := h.sessions[sessionID]
	if ok {
		delete(h.sessions, sessionID)
	}
	h.mu.Unlock()
	if !ok {
		return false
	}

	s.mu.Lock()
	s.closed = true
	cancel := s.cancel
	agentConn := s.agentConn
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if agentConn != nil {
		_ = agentConn.Close()
	}
	select {
	case s.streamCh <- nil:
	default:
	}
	return true
}

// RemoveSession removes a finished session from the active registry.
func (h *Hub) RemoveSession(sessionID string) {
	h.mu.Lock()
	s, ok := h.sessions[sessionID]
	if ok {
		delete(h.sessions, sessionID)
	}
	h.mu.Unlock()
	if ok {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
	}
}

// BridgeWebSockets proxies WebSocket frames bidirectionally between client (browser) and agent.
func BridgeWebSockets(ctx context.Context, clientConn, agentConn *websocket.Conn, idleTimeout time.Duration) (txBytes, rxBytes int64) {
	if idleTimeout <= 0 {
		idleTimeout = DefaultIdleTimeout
	}
	clientConn.SetReadLimit(maxWebSocketFrameSize)
	agentConn.SetReadLimit(maxWebSocketFrameSize)

	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		tx atomic.Int64
		rx atomic.Int64
		wg sync.WaitGroup
	)

	go func() {
		<-bridgeCtx.Done()
		_ = clientConn.Close()
		_ = agentConn.Close()
	}()

	pump := func(src, dst *websocket.Conn, counter *atomic.Int64) {
		defer wg.Done()
		defer cancel()
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			mt, payload, err := src.ReadMessage()
			if err != nil {
				return
			}
			counter.Add(int64(len(payload)))
			_ = dst.SetWriteDeadline(time.Now().Add(streamWriteWait))
			if err := dst.WriteMessage(mt, payload); err != nil {
				return
			}
		}
	}

	wg.Add(2)
	go pump(clientConn, agentConn, &tx)
	go pump(agentConn, clientConn, &rx)
	wg.Wait()

	return tx.Load(), rx.Load()
}

// BridgeTCPToWebSocket proxies raw bytes between a TCP socket and a binary WebSocket tunnel (for RDP/SSH).
func BridgeTCPToWebSocket(ctx context.Context, tcpConn net.Conn, agentWS *websocket.Conn, idleTimeout time.Duration) (txBytes, rxBytes int64) {
	if idleTimeout <= 0 {
		idleTimeout = DefaultIdleTimeout
	}
	agentWS.SetReadLimit(maxWebSocketFrameSize)

	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		tx atomic.Int64
		rx atomic.Int64
		wg sync.WaitGroup
	)

	go func() {
		<-bridgeCtx.Done()
		_ = tcpConn.Close()
		_ = agentWS.Close()
	}()

	// TCP -> Agent WS (binary frames)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 32*1024)
		for {
			_ = tcpConn.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := tcpConn.Read(buf)
			if n > 0 {
				tx.Add(int64(n))
				_ = agentWS.SetWriteDeadline(time.Now().Add(streamWriteWait))
				if wErr := agentWS.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
					return
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					return
				}
				return
			}
		}
	}()

	// Agent WS -> TCP
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			_ = agentWS.SetReadDeadline(time.Now().Add(idleTimeout))
			mt, payload, err := agentWS.ReadMessage()
			if err != nil {
				return
			}
			if mt != websocket.BinaryMessage && mt != websocket.TextMessage {
				continue
			}
			rx.Add(int64(len(payload)))
			_ = tcpConn.SetWriteDeadline(time.Now().Add(streamWriteWait))
			if _, wErr := tcpConn.Write(payload); wErr != nil {
				return
			}
		}
	}()

	wg.Wait()
	return tx.Load(), rx.Load()
}
