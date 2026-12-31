package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	DefaultProxyPortMin   = 20000
	DefaultProxyPortMax   = 20050
	DefaultAcceptTimeout  = 5 * time.Minute
	MaxProxySessionWindow = 60 * time.Minute
)

// NativeProxyEntry describes a short-lived, single-use TCP proxy listener for native RDP/SSH clients.
type NativeProxyEntry struct {
	SessionID   string    `json:"session_id"`
	TenantSlug  string    `json:"tenant_slug"`
	Hostname    string    `json:"hostname"`
	Protocol    string    `json:"protocol"` // rdp_native, ssh
	TargetPort  int       `json:"target_port"`
	ListenPort  int       `json:"listen_port"`
	AllowedIP   string    `json:"allowed_ip"`
	ExpiresAt   time.Time `json:"expires_at"`
	listener    net.Listener
	cancel      context.CancelFunc
}

// TCPProxyManager manages ephemeral IP-locked TCP proxy listeners bridged into outbound agent tunnels.
type TCPProxyManager struct {
	portMin int
	portMax int

	mu      sync.Mutex
	entries map[string]*NativeProxyEntry
	inUse   map[int]string
}

func NewTCPProxyManager() *TCPProxyManager {
	minP := DefaultProxyPortMin
	maxP := DefaultProxyPortMax
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("REMOTE_PROXY_PORT_MIN"))); err == nil && v >= 1024 && v < 65000 {
		minP = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("REMOTE_PROXY_PORT_MAX"))); err == nil && v >= minP && v <= 65535 {
		maxP = v
	}
	return &TCPProxyManager{
		portMin: minP,
		portMax: maxP,
		entries: make(map[string]*NativeProxyEntry),
		inUse:   make(map[int]string),
	}
}

func (m *TCPProxyManager) PortRange() (int, int) {
	if m == nil {
		return DefaultProxyPortMin, DefaultProxyPortMax
	}
	return m.portMin, m.portMax
}

func (m *TCPProxyManager) GetEntry(sessionID string) (*NativeProxyEntry, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	e, ok := m.entries[sessionID]
	m.mu.Unlock()
	return e, ok
}

func (m *TCPProxyManager) release(sessionID string) {
	m.mu.Lock()
	e, ok := m.entries[sessionID]
	if ok {
		delete(m.entries, sessionID)
		delete(m.inUse, e.ListenPort)
	}
	m.mu.Unlock()
	if ok && e.listener != nil {
		_ = e.listener.Close()
	}
}

// isClientIPAllowed checks whether the incoming TCP peer IP matches the authenticated operator's source IP.
// Localhost / Docker bridge NAT gateways are accepted when the operator itself connected via loopback/bridge.
func isClientIPAllowed(allowedIP, peerAddr string) bool {
	allowed := strings.TrimSpace(allowedIP)
	if allowed == "" {
		return true
	}
	host, _, err := net.SplitHostPort(peerAddr)
	if err != nil {
		host = peerAddr
	}
	peerIP := net.ParseIP(strings.TrimSpace(host))
	wantIP := net.ParseIP(allowed)
	if peerIP == nil || wantIP == nil {
		return strings.EqualFold(host, allowed)
	}
	if peerIP.Equal(wantIP) {
		return true
	}
	// Docker Desktop / local loopback NAT: allow loopback <-> private bridge when operator is local
	if wantIP.IsLoopback() && (peerIP.IsLoopback() || peerIP.IsPrivate()) {
		return true
	}
	if peerIP.IsLoopback() && wantIP.IsPrivate() {
		return true
	}
	return false
}

// StartNativeProxy allocates an ephemeral TCP port, enforces source-IP lock, and bridges the connection
// directly into the agent's outbound binary WebSocket tunnel once the native RDP/SSH client connects.
func (m *TCPProxyManager) StartNativeProxy(
	hub *Hub,
	sess *Session,
	allowedIP string,
	onActive func(),
	onFinish func(status string, txBytes, rxBytes int64, errMsg string),
) (*NativeProxyEntry, error) {
	if m == nil || hub == nil || sess == nil {
		return nil, errors.New("proxy manager, hub, and session are required")
	}

	m.mu.Lock()
	var (
		ln   net.Listener
		port int
	)
	for p := m.portMin; p <= m.portMax; p++ {
		if _, busy := m.inUse[p]; busy {
			continue
		}
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", p))
		if err != nil {
			continue
		}
		ln = l
		port = p
		m.inUse[p] = sess.ID.String()
		break
	}
	if ln == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("no free proxy port available in range %d-%d", m.portMin, m.portMax)
	}

	proxyCtx, cancel := context.WithTimeout(context.Background(), MaxProxySessionWindow)
	entry := &NativeProxyEntry{
		SessionID:  sess.ID.String(),
		TenantSlug: sess.TenantSlug,
		Hostname:   sess.Hostname,
		Protocol:   sess.Protocol,
		TargetPort: sess.TargetPort,
		ListenPort: port,
		AllowedIP:  allowedIP,
		ExpiresAt:  time.Now().UTC().Add(DefaultAcceptTimeout),
		listener:   ln,
		cancel:     cancel,
	}
	m.entries[entry.SessionID] = entry
	m.mu.Unlock()

	hub.SetSessionCancel(entry.SessionID, func() {
		cancel()
		_ = ln.Close()
	})

	go func() {
		defer cancel()
		defer m.release(entry.SessionID)
		defer hub.RemoveSession(entry.SessionID)

		// Wait for the agent's outbound binary WS tunnel concurrently with native client accept
		agentCh := make(chan struct {
			ws  *websocket.Conn
			err error
		}, 1)
		go func() {
			ws, err := hub.WaitForAgentStream(proxyCtx, entry.SessionID, 45*time.Second)
			agentCh <- struct {
				ws  *websocket.Conn
				err error
			}{ws: ws, err: err}
		}()

		// Accept single authorized TCP connection within DefaultAcceptTimeout
		if tcpLn, ok := ln.(*net.TCPListener); ok {
			_ = tcpLn.SetDeadline(time.Now().Add(DefaultAcceptTimeout))
		}

		var clientConn net.Conn
		for {
			c, err := ln.Accept()
			if err != nil {
				if onFinish != nil {
					status := "failed"
					if proxyCtx.Err() != nil {
						status = "terminated"
					}
					onFinish(status, 0, 0, "native client did not connect before expiry: "+err.Error())
				}
				return
			}
			if !isClientIPAllowed(allowedIP, c.RemoteAddr().String()) {
				_ = c.Close()
				continue
			}
			clientConn = c
			break
		}
		// Single-use port: close listener immediately after authorized client connects
		_ = ln.Close()
		defer clientConn.Close()

		ar := <-agentCh
		if ar.err != nil || ar.ws == nil {
			if onFinish != nil {
				msg := "agent tunnel failed"
				if ar.err != nil {
					msg += ": " + ar.err.Error()
				}
				onFinish("failed", 0, 0, msg)
			}
			return
		}
		defer ar.ws.Close()

		if onActive != nil {
			onActive()
		}

		tx, rx := BridgeTCPToWebSocket(proxyCtx, clientConn, ar.ws, sess.IdleTimeout)
		status := "closed"
		if proxyCtx.Err() != nil {
			status = "terminated"
		}
		if onFinish != nil {
			onFinish(status, tx, rx, "")
		}
	}()

	return entry, nil
}

// BuildRDPFileContent builds a safe, ready-to-launch Microsoft Remote Desktop (.rdp) file.
func BuildRDPFileContent(host string, port int, username string) string {
	clean := func(s string) string {
		s = strings.ReplaceAll(s, "\r", "")
		s = strings.ReplaceAll(s, "\n", "")
		return strings.TrimSpace(s)
	}
	h := clean(host)
	u := clean(username)
	var b strings.Builder
	fmt.Fprintf(&b, "full address:s:%s:%d\r\n", h, port)
	b.WriteString("prompt for credentials:i:1\r\n")
	b.WriteString("administrative session:i:0\r\n")
	b.WriteString("authentication level:i:2\r\n")
	b.WriteString("enablecredsspsupport:i:1\r\n")
	b.WriteString("negotiate security layer:i:1\r\n")
	b.WriteString("desktopwidth:i:1280\r\n")
	b.WriteString("desktopheight:i:800\r\n")
	b.WriteString("session bpp:i:32\r\n")
	b.WriteString("compression:i:1\r\n")
	b.WriteString("redirectclipboard:i:1\r\n")
	b.WriteString("smart sizing:i:1\r\n")
	if u != "" {
		fmt.Fprintf(&b, "username:s:%s\r\n", u)
	}
	return b.String()
}
