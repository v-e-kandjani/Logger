package listener

import (
	"bufio"
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/syslog-platform/logger/internal/config"
	"github.com/syslog-platform/logger/internal/syslog/pipeline"
)

func TestReadBoundedLine_TruncatesOversizedFrames(t *testing.T) {
	const limit = 128
	oversized := strings.Repeat("A", 512) + "\nnext-short-line\n"
	reader := bufio.NewReaderSize(bytes.NewBufferString(oversized), limit)

	first, truncated, err := readBoundedLine(reader, limit)
	if err != nil {
		t.Fatalf("unexpected error on oversized line: %v", err)
	}
	if !truncated {
		t.Fatalf("expected oversized line to be marked truncated")
	}
	if len(first) != limit {
		t.Fatalf("expected truncated line length %d, got %d", limit, len(first))
	}

	second, truncated2, err := readBoundedLine(reader, limit)
	if err != nil {
		t.Fatalf("unexpected error on follow-up line: %v", err)
	}
	if truncated2 {
		t.Fatalf("expected follow-up line not to be truncated")
	}
	if string(second) != "next-short-line\n" {
		t.Fatalf("expected follow-up line 'next-short-line\\n', got %q", string(second))
	}
}

func TestHandleTCPConnection_IdleTimeoutAndBoundedIngest(t *testing.T) {
	pipe := pipeline.NewPipeline(64, 1, "test-node", nil, nil, nil)
	srv := NewServer(config.SyslogConfig{}, pipe)
	srv.tcpReadTimeout = 80 * time.Millisecond
	srv.maxLineBytes = 128

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	srv.tcpSem <- struct{}{}
	srv.wg.Add(1)
	go srv.handleTCPConnection(serverConn, "TCP")

	// Write a normal syslog line, then go idle and verify read deadline closes handler cleanly
	if _, err := clientConn.Write([]byte("<134>Dec 31 12:00:00 fw01 test message\n")); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		srv.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleTCPConnection did not exit after idle read timeout")
	}

	if got := pipe.PacketsReceived.Load(); got != 1 {
		t.Fatalf("expected 1 ingested packet, got %d", got)
	}
	if len(srv.tcpSem) != 0 {
		t.Fatalf("expected TCP semaphore to be released, len=%d", len(srv.tcpSem))
	}
}
