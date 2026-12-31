package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

// GuacConnectParams holds short-lived in-memory credentials for an HTML5 RDP/SSH session.
// These are NEVER persisted to PostgreSQL or audit logs and are consumed once on WS connect.
type GuacConnectParams struct {
	SessionID        string
	TenantSlug       string
	Protocol         string // rdp, ssh
	Username         string
	Password         string
	PrivateKey       string // optional PEM SSH private key from Light PAM vault (RAM only)
	Domain           string
	Width            int
	Height           int
	DPI              int
	Security         string // any, nla, tls, rdp
	IgnoreCert       bool
	DisableClipboard bool
	ExpiresAt        time.Time
}

// GuacParamStore holds ephemeral one-time connect credentials in RAM only.
type GuacParamStore struct {
	mu    sync.Mutex
	items map[string]*GuacConnectParams
}

func NewGuacParamStore() *GuacParamStore {
	return &GuacParamStore{items: make(map[string]*GuacConnectParams)}
}

func (s *GuacParamStore) Put(p *GuacConnectParams) {
	if s == nil || p == nil || p.SessionID == "" {
		return
	}
	if p.ExpiresAt.IsZero() {
		p.ExpiresAt = time.Now().UTC().Add(2 * time.Minute)
	}
	s.mu.Lock()
	now := time.Now().UTC()
	for k, v := range s.items {
		if now.After(v.ExpiresAt) {
			delete(s.items, k)
		}
	}
	s.items[p.SessionID] = p
	s.mu.Unlock()
}

// Take retrieves and immediately deletes the one-time connect parameters from memory.
func (s *GuacParamStore) Take(sessionID string) (*GuacConnectParams, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	p, ok := s.items[sessionID]
	if ok {
		delete(s.items, sessionID)
	}
	s.mu.Unlock()
	if !ok || time.Now().UTC().After(p.ExpiresAt) {
		return nil, false
	}
	return p, true
}

// GuacdAddress returns the configured Apache Guacamole daemon TCP address.
func GuacdAddress() string {
	if v := strings.TrimSpace(os.Getenv("GUACD_ADDR")); v != "" {
		return v
	}
	return "guacd:4822"
}

// GuacdBridgeHost returns the hostname/IP that guacd should dial to reach LogSeal's local tunnel bridge.
func GuacdBridgeHost() string {
	if v := strings.TrimSpace(os.Getenv("GUACD_BRIDGE_HOST")); v != "" {
		return v
	}
	addr := GuacdAddress()
	if strings.HasPrefix(addr, "127.0.0.1:") || strings.HasPrefix(addr, "localhost:") {
		return "127.0.0.1"
	}
	return "syslog-app"
}

// CheckGuacdAvailable tests TCP connectivity to guacd.
func CheckGuacdAvailable(addr string, timeout time.Duration) bool {
	if addr == "" {
		addr = GuacdAddress()
	}
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// EncodeInstruction serializes a Guacamole protocol instruction: `<len>.<val>,<len>.<val>;`.
func EncodeInstruction(elems ...string) string {
	var b strings.Builder
	for i, el := range elems {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(utf8.RuneCountInString(el)))
		b.WriteByte('.')
		b.WriteString(el)
	}
	b.WriteByte(';')
	return b.String()
}

// ReadInstruction reads one framed Guacamole protocol instruction (`...;`) from a buffered reader.
func ReadInstruction(r *bufio.Reader) ([]string, error) {
	var elems []string
	var totalBytes int
	const maxInstrBytes = 2 * 1024 * 1024

	for {
		lenStr, err := r.ReadString('.')
		if err != nil {
			return nil, err
		}
		lenStr = strings.TrimSpace(strings.TrimSuffix(lenStr, "."))
		runeLen, err := strconv.Atoi(lenStr)
		if err != nil || runeLen < 0 || runeLen > maxInstrBytes {
			return nil, fmt.Errorf("invalid guacamole element length %q", lenStr)
		}

		var elemBuf strings.Builder
		for i := 0; i < runeLen; i++ {
			ch, sz, rErr := r.ReadRune()
			if rErr != nil {
				return nil, rErr
			}
			totalBytes += sz
			if totalBytes > maxInstrBytes {
				return nil, errors.New("guacamole instruction exceeded max size")
			}
			elemBuf.WriteRune(ch)
		}
		elems = append(elems, elemBuf.String())

		sep, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if sep == ';' {
			return elems, nil
		}
		if sep != ',' {
			return nil, fmt.Errorf("unexpected guacamole separator %q", sep)
		}
	}
}

// ReadRawInstruction reads a complete raw Guacamole instruction string (including trailing ';').
func ReadRawInstruction(r *bufio.Reader) (string, error) {
	elems, err := ReadInstruction(r)
	if err != nil {
		return "", err
	}
	return EncodeInstruction(elems...), nil
}

// BridgeGuacamoleWS connects Browser WebSocket <-> guacd:4822 <-> Local Bridge <-> Agent Outbound WS Tunnel.
func BridgeGuacamoleWS(
	ctx context.Context,
	guacdAddr string,
	bridgeHost string,
	params *GuacConnectParams,
	browserWS *websocket.Conn,
	hub *Hub,
	sessionID string,
	idleTimeout time.Duration,
) (txBytes, rxBytes int64, err error) {
	if idleTimeout <= 0 {
		idleTimeout = DefaultIdleTimeout
	}
	if params == nil {
		return 0, 0, errors.New("missing guacamole connection parameters")
	}

	// 1. Wait for the agent's outbound binary WS tunnel first so RDP/SSH target is ready immediately
	agentWS, err := hub.WaitForAgentStream(ctx, sessionID, 35*time.Second)
	if err != nil {
		return 0, 0, fmt.Errorf("agent tunnel did not connect: %w", err)
	}
	defer agentWS.Close()

	// 2. Open single-use internal TCP bridge listener for guacd -> agentWS.
	// Bind strictly to loopback when guacd connects locally; otherwise verify peer IP matches guacd's host.
	listenAddr := ":0"
	if bh := strings.ToLower(strings.TrimSpace(bridgeHost)); bh == "127.0.0.1" || bh == "localhost" || bh == "::1" {
		listenAddr = "127.0.0.1:0"
	}
	bridgeLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return 0, 0, fmt.Errorf("creating internal guacd bridge listener: %w", err)
	}
	defer bridgeLn.Close()
	bridgePort := bridgeLn.Addr().(*net.TCPAddr).Port

	allowedGuacIPs := resolveExpectedPeerIPs(guacdAddr)

	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Background goroutine accepts guacd's single authorized TCP connection and pumps it into agentWS
	go func() {
		defer cancel()
		if tcpLn, ok := bridgeLn.(*net.TCPListener); ok {
			_ = tcpLn.SetDeadline(time.Now().Add(20 * time.Second))
		}
		var guacTargetConn net.Conn
		for {
			c, aErr := bridgeLn.Accept()
			if aErr != nil {
				_ = bridgeLn.Close()
				return
			}
			if !isPeerAllowedForGuacd(c.RemoteAddr().String(), allowedGuacIPs) {
				_ = c.Close()
				continue
			}
			guacTargetConn = c
			break
		}
		_ = bridgeLn.Close()
		defer guacTargetConn.Close()
		BridgeTCPToWebSocket(bridgeCtx, guacTargetConn, agentWS, idleTimeout)
	}()

	// 3. Connect to guacd and run Guacamole protocol handshake
	guacConn, err := net.DialTimeout("tcp", guacdAddr, 8*time.Second)
	if err != nil {
		return 0, 0, fmt.Errorf("guacd unreachable at %s: %w", guacdAddr, err)
	}
	defer guacConn.Close()

	guacReader := bufio.NewReaderSize(guacConn, 64*1024)
	proto := strings.ToLower(strings.TrimSpace(params.Protocol))
	if proto != "ssh" {
		proto = "rdp"
	}

	_ = guacConn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(guacConn, EncodeInstruction("select", proto)); err != nil {
		return 0, 0, fmt.Errorf("guacd select failed: %w", err)
	}

	argsInstr, err := ReadInstruction(guacReader)
	if err != nil || len(argsInstr) == 0 || argsInstr[0] != "args" {
		return 0, 0, fmt.Errorf("guacd args handshake failed: %v", err)
	}

	width := params.Width
	if width <= 0 || width > 4096 {
		width = 1280
	}
	if width < 640 {
		width = 640
	}
	width &^= 1 // Windows RDPEDISP display-update requires even dimensions

	height := params.Height
	if height <= 0 || height > 2160 {
		height = 800
	}
	if height < 480 {
		height = 480
	}
	height &^= 1

	dpi := params.DPI
	if dpi < 72 || dpi > 240 {
		dpi = 96
	}
	secMode := strings.ToLower(strings.TrimSpace(params.Security))
	if secMode == "" {
		secMode = "any"
	}

	argValues := map[string]string{
		"hostname":          bridgeHost,
		"port":              strconv.Itoa(bridgePort),
		"username":          params.Username,
		"password":          params.Password,
		"domain":            params.Domain,
		"width":             strconv.Itoa(width),
		"height":            strconv.Itoa(height),
		"dpi":               strconv.Itoa(dpi),
		"security":          secMode,
		"ignore-cert":       "true",
		"resize-method":     "display-update",
		"color-depth":       "24",
		"enable-wallpaper":  "false",
		"enable-theming":    "true",
		"enable-font-smoothing": "true",
		"server-layout":         "",
	}
	if params.DisableClipboard {
		argValues["disable-copy"] = "true"
		argValues["disable-paste"] = "true"
	}
	if proto == "ssh" && strings.TrimSpace(params.PrivateKey) != "" {
		argValues["private-key"] = params.PrivateKey
	}

	// Build dynamic connect instruction matching exact order guacd advertised in `args`
	connectElems := make([]string, 0, len(argsInstr))
	connectElems = append(connectElems, "connect")
	argStart := 1
	// Guacamole 1.1+ includes VERSION_x_y_z as args[1]; echo it back as connect[1]
	if len(argsInstr) > 1 && strings.HasPrefix(argsInstr[1], "VERSION_") {
		connectElems = append(connectElems, argsInstr[1])
		argStart = 2
	}
	for i := argStart; i < len(argsInstr); i++ {
		argName := argsInstr[i]
		connectElems = append(connectElems, argValues[argName])
	}

	handshakePayload := EncodeInstruction("size", strconv.Itoa(width), strconv.Itoa(height), strconv.Itoa(dpi)) +
		EncodeInstruction("audio") +
		EncodeInstruction("video") +
		EncodeInstruction("image", "image/png", "image/jpeg", "image/webp") +
		EncodeInstruction(connectElems...)

	if _, err := io.WriteString(guacConn, handshakePayload); err != nil {
		return 0, 0, fmt.Errorf("guacd connect write failed: %w", err)
	}

	readyInstr, err := ReadInstruction(guacReader)
	if err != nil {
		return 0, 0, fmt.Errorf("guacd ready handshake failed: %w", err)
	}
	if len(readyInstr) == 0 || readyInstr[0] != "ready" {
		return 0, 0, fmt.Errorf("guacd rejected connection: %v", readyInstr)
	}
	_ = guacConn.SetDeadline(time.Time{})

	// Notify browser that Guacamole stream is ready
	_ = browserWS.WriteMessage(websocket.TextMessage, []byte(EncodeInstruction(readyInstr...)))

	// 4. Full-duplex instruction pump: Browser WS <-> guacd TCP
	var (
		tx atomic.Int64
		rx atomic.Int64
		wg sync.WaitGroup
	)

	go func() {
		<-bridgeCtx.Done()
		_ = guacConn.Close()
		_ = browserWS.Close()
	}()

	// guacd -> Browser WS
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			_ = guacConn.SetReadDeadline(time.Now().Add(idleTimeout))
			raw, rErr := ReadRawInstruction(guacReader)
			if rErr != nil {
				return
			}
			rx.Add(int64(len(raw)))
			_ = browserWS.SetWriteDeadline(time.Now().Add(streamWriteWait))
			if wErr := browserWS.WriteMessage(websocket.TextMessage, []byte(raw)); wErr != nil {
				return
			}
		}
	}()

	// Browser WS -> guacd
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		browserWS.SetReadLimit(maxWebSocketFrameSize)
		for {
			_ = browserWS.SetReadDeadline(time.Now().Add(idleTimeout))
			_, payload, rErr := browserWS.ReadMessage()
			if rErr != nil {
				return
			}
			if len(payload) == 0 {
				continue
			}
			tx.Add(int64(len(payload)))
			_ = guacConn.SetWriteDeadline(time.Now().Add(streamWriteWait))
			if _, wErr := guacConn.Write(payload); wErr != nil {
				return
			}
		}
	}()

	wg.Wait()
	return tx.Load(), rx.Load(), nil
}

func resolveExpectedPeerIPs(guacdAddr string) []net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(guacdAddr))
	if err != nil {
		host = strings.TrimSpace(guacdAddr)
	}
	if host == "" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	return ips
}

func isPeerAllowedForGuacd(remoteAddr string, expectedIPs []net.IP) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	peerIP := net.ParseIP(strings.TrimSpace(host))
	if peerIP == nil {
		return false
	}
	if peerIP.IsLoopback() {
		return true
	}
	if len(expectedIPs) == 0 {
		// DNS lookup unavailable; restrict to private/Docker-bridge addresses only
		return peerIP.IsPrivate()
	}
	for _, want := range expectedIPs {
		if want != nil && peerIP.Equal(want) {
			return true
		}
	}
	return false
}
