package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/syslog-platform/logger/agent/internal/version"
	srvtunnel "github.com/syslog-platform/logger/internal/tunnel"
)

type shellSession interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	Wait() error
}

// Client manages the agent's outbound persistent control WebSocket and per-session reverse tunnels.
type Client struct {
	serverURL   string
	authToken   string
	agentUUID   string
	insecureTLS bool
	onWakeTasks func()
}

func NewClient(serverURL, authToken, agentUUID string, insecureTLS bool, onWakeTasks func()) *Client {
	return &Client{
		serverURL:   strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		authToken:   strings.TrimSpace(authToken),
		agentUUID:   strings.TrimSpace(agentUUID),
		insecureTLS: insecureTLS,
		onWakeTasks: onWakeTasks,
	}
}

func (c *Client) wsURL(pathWithQuery string) (string, error) {
	u, err := url.Parse(c.serverURL)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "ws", "wss":
	default:
		u.Scheme = "ws"
	}
	base := strings.TrimRight(u.String(), "/")
	return base + pathWithQuery, nil
}

func (c *Client) dialWS(ctx context.Context, pathWithQuery string) (*websocket.Conn, error) {
	targetURL, err := c.wsURL(pathWithQuery)
	if err != nil {
		return nil, err
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: c.insecureTLS,
		},
	}
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.authToken)
	headers.Set("X-Agent-UUID", c.agentUUID)
	headers.Set("User-Agent", version.UserAgent())

	conn, _, err := dialer.DialContext(ctx, targetURL, headers)
	return conn, err
}

// RunControlLoop maintains a persistent outbound control WebSocket with exponential backoff reconnect.
func (c *Client) RunControlLoop(ctx context.Context) {
	backoff := 2 * time.Second
	const maxBackoff = 30 * time.Second

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		connectedAt := time.Now()
		err := c.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(connectedAt) > 15*time.Second {
			backoff = 2 * time.Second
		}
		if err != nil {
			log.Printf("[Tunnel] Control channel disconnected (%v); reconnecting in %s...", err, backoff)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) runOnce(ctx context.Context) error {
	conn, err := c.dialWS(ctx, "/api/agent/v1/control")
	if err != nil {
		return err
	}
	defer conn.Close()
	log.Printf("[Tunnel] Connected outbound control channel to %s", c.serverURL)

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	conn.SetReadLimit(64 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(5*time.Second))
	})

	for {
		_, payload, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))

		var msg srvtunnel.ControlMessage
		if err := json.Unmarshal(payload, &msg); err != nil {
			continue
		}

		switch msg.Type {
		case "open_shell":
			if msg.SessionID != "" {
				go c.HandleShellSession(ctx, msg.SessionID, msg.Cols, msg.Rows)
			}
		case "open_tcp":
			if msg.SessionID != "" {
				go c.HandleTCPSession(ctx, msg.SessionID, msg.TargetHost, msg.TargetPort)
			}
		case "wake_tasks":
			if c.onWakeTasks != nil {
				go c.onWakeTasks()
			}
		}
	}
}

// HandleShellSession opens an outbound session tunnel and bridges an interactive PTY shell.
func (c *Client) HandleShellSession(parentCtx context.Context, sessionID string, cols, rows int) {
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	wsConn, err := c.dialWS(ctx, "/api/agent/v1/tunnel/connect?session_id="+url.QueryEscape(sessionID))
	if err != nil {
		log.Printf("[Tunnel] Failed connecting shell tunnel %s: %v", sessionID, err)
		return
	}
	defer wsConn.Close()

	var writeMu sync.Mutex
	sendFrame := func(frame srvtunnel.ShellFrame) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = wsConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return wsConn.WriteJSON(frame)
	}

	sh, err := startPlatformShell(ctx, cols, rows)
	if err != nil {
		_ = sendFrame(srvtunnel.ShellFrame{Type: "error", Error: "failed starting shell: " + err.Error()})
		return
	}
	defer sh.Close()

	log.Printf("[Tunnel] Interactive shell session %s started", sessionID)

	var wg sync.WaitGroup
	wg.Add(2)

	// Shell stdout/PTY -> Server WebSocket
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 8192)
		for {
			n, rErr := sh.Read(buf)
			if n > 0 {
				if err := sendFrame(srvtunnel.ShellFrame{
					Type: "output",
					Data: string(buf[:n]),
				}); err != nil {
					return
				}
			}
			if rErr != nil {
				_ = sendFrame(srvtunnel.ShellFrame{Type: "exit", Data: "\r\n[Session exited]\r\n"})
				return
			}
		}
	}()

	// Server WebSocket -> Shell stdin/PTY
	go func() {
		defer wg.Done()
		defer cancel()
		wsConn.SetReadLimit(512 * 1024)
		for {
			_ = wsConn.SetReadDeadline(time.Now().Add(srvtunnel.DefaultIdleTimeout))
			_, payload, rErr := wsConn.ReadMessage()
			if rErr != nil {
				_ = sh.Close()
				return
			}
			var frame srvtunnel.ShellFrame
			if err := json.Unmarshal(payload, &frame); err != nil {
				continue
			}
			switch frame.Type {
			case "input":
				if frame.Data != "" {
					if _, wErr := sh.Write([]byte(frame.Data)); wErr != nil {
						return
					}
				}
			case "resize":
				if frame.Cols > 0 && frame.Rows > 0 {
					_ = sh.Resize(frame.Cols, frame.Rows)
				}
			case "exit":
				_ = sh.Close()
				return
			}
		}
	}()

	<-ctx.Done()
	_ = sh.Close()
	_ = wsConn.Close()
	wg.Wait()
	_ = sh.Wait()
	log.Printf("[Tunnel] Interactive shell session %s closed", sessionID)
}

// HandleTCPSession bridges a binary WebSocket tunnel to an allowlisted local loopback port (RDP 3389 / SSH 22).
func (c *Client) HandleTCPSession(parentCtx context.Context, sessionID, targetHost string, targetPort int) {
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	// Security enforcement: loopback only + strict remote-admin port allowlist
	host := strings.TrimSpace(strings.ToLower(targetHost))
	if host == "" || host == "localhost" || host == "::1" {
		host = "127.0.0.1"
	}
	if host != "127.0.0.1" {
		log.Printf("[Tunnel] Blocked non-loopback TCP tunnel target %s:%d for session %s", host, targetPort, sessionID)
		return
	}
	if !srvtunnel.ValidateTunnelTargetPort(targetPort) {
		log.Printf("[Tunnel] Blocked disallowed TCP tunnel port %d for session %s", targetPort, sessionID)
		return
	}

	wsConn, err := c.dialWS(ctx, "/api/agent/v1/tunnel/connect?session_id="+url.QueryEscape(sessionID))
	if err != nil {
		log.Printf("[Tunnel] Failed connecting TCP tunnel %s: %v", sessionID, err)
		return
	}
	defer wsConn.Close()

	tcpConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 8*time.Second)
	if err != nil {
		log.Printf("[Tunnel] Failed dialing 127.0.0.1:%d for session %s: %v", targetPort, sessionID, err)
		return
	}
	defer tcpConn.Close()

	log.Printf("[Tunnel] Bridging TCP session %s <-> 127.0.0.1:%d", sessionID, targetPort)
	srvtunnel.BridgeTCPToWebSocket(ctx, tcpConn, wsConn, srvtunnel.DefaultIdleTimeout)
	log.Printf("[Tunnel] Closed TCP session %s (127.0.0.1:%d)", sessionID, targetPort)
}
