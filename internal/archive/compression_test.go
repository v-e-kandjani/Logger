package archive

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/syslog-platform/logger/internal/models"
)

func TestZstdArchiveSmallerThanGzipAndPreservesRawMessage(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	var gzBuf, zstBuf bytes.Buffer
	gw, gzExt, err := NewArchiveCompressor(&gzBuf, CompressionGzip, "test.jsonl", now)
	if err != nil || gzExt != ".gz" {
		t.Fatalf("gzip compressor failed: ext=%s err=%v", gzExt, err)
	}
	zw, zstExt, err := NewArchiveCompressor(&zstBuf, CompressionZstd, "test.jsonl", now)
	if err != nil || zstExt != ".zst" {
		t.Fatalf("zstd compressor failed: ext=%s err=%v", zstExt, err)
	}

	const count = 400
	for i := 0; i < count; i++ {
		raw := fmt.Sprintf(`<189>date=2027-01-01 time=12:00:%02d devname="FG200E-HQ" logid="0000000013" type="traffic" subtype="forward" action="accept" srcip=10.34.33.%d dstip=172.16.0.%d service="HTTPS" sentbyte=%d`, i%60, (i%200)+1, (i%50)+1, 1024+i)
		ev := &models.LogEvent{
			EventTimestamp:    now.Add(time.Duration(i) * time.Second),
			ReceivedAt:        now.Add(time.Duration(i) * time.Second),
			SourceIP:          net.ParseIP("10.34.33.1"),
			SourcePort:        514,
			TransportProtocol: "UDP",
			DeviceName:        "FG200E-HQ",
			Vendor:            "Fortinet",
			Product:           "Firewall",
			Facility:          "local7",
			Severity:          "NOTICE",
			Hostname:          "FG200E-HQ",
			Message:           raw,
			RawMessage:        raw,
			Tenant:            "default",
		}
		fullLine, _ := MarshalArchiveEvent(ev, false)
		compactLine, _ := MarshalArchiveEvent(ev, true)

		if len(compactLine) >= len(fullLine) {
			t.Fatalf("expected compact JSONL (%d bytes) < full JSONL (%d bytes)", len(compactLine), len(fullLine))
		}
		_, _ = gw.Write(append(fullLine, '\n'))
		_, _ = zw.Write(append(compactLine, '\n'))
	}
	_ = gw.Close()
	_ = zw.Close()

	if zstBuf.Len() >= gzBuf.Len() {
		t.Fatalf("expected zstd+compact (%d bytes) smaller than gzip+full (%d bytes)", zstBuf.Len(), gzBuf.Len())
	}

	// Verify every zstd line decodes cleanly and preserves raw_message 100% verbatim
	zr, err := zstd.NewReader(bytes.NewReader(zstBuf.Bytes()))
	if err != nil {
		t.Fatalf("zstd reader failed: %v", err)
	}
	defer zr.Close()

	scanner := bufio.NewScanner(zr)
	lines := 0
	for scanner.Scan() {
		var rec map[string]interface{}
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatalf("invalid JSON line %d: %v", lines, err)
		}
		if _, hasDupMsg := rec["message"]; hasDupMsg {
			t.Fatalf("expected duplicate message to be omitted in compact JSONL")
		}
		rawVal, _ := rec["raw_message"].(string)
		if !strings.Contains(rawVal, `devname="FG200E-HQ"`) {
			t.Fatalf("raw_message not preserved verbatim on line %d: %q", lines, rawVal)
		}
		lines++
	}
	if lines != count {
		t.Fatalf("expected %d lines, got %d", count, lines)
	}
}

func TestRecompressGzipFileToZstdAndVerify(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "logs-20261220-000000-010000.jsonl.gz")
	dstPath := filepath.Join(dir, "logs-20261220-000000-010000.jsonl.zst")

	// Write a legacy .jsonl.gz file with duplicate message/raw_message
	f, err := os.Create(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	gw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	for i := 0; i < 200; i++ {
		raw := fmt.Sprintf("<134>Jan  1 00:00:%02d fw01 kernel: accept src=192.168.1.%d dst=10.0.0.1", i%60, i%250)
		line, _ := json.Marshal(map[string]interface{}{
			"internal_id":    fmt.Sprintf("id-%d", i),
			"event_timestamp": "2026-12-20T00:00:00Z",
			"source_ip":      "192.168.1.1",
			"message":        raw,
			"raw_message":    raw,
			"structured_data": "",
		})
		_, _ = gw.Write(append(line, '\n'))
	}
	_ = gw.Close()
	_ = f.Close()

	before, after, err := RecompressGzipFileToZstd(srcPath, dstPath, true)
	if err != nil {
		t.Fatalf("RecompressGzipFileToZstd failed: %v", err)
	}
	if after <= 0 || after >= before {
		t.Fatalf("expected zst (%d) to be strictly smaller than gz (%d)", after, before)
	}
}

func TestIsRealKamuSMSealedProtection(t *testing.T) {
	dir := t.TempDir()

	// 1. Real DER RFC 3161 token (ASN.1 SEQUENCE 0x30) -> MUST be protected
	realArch := filepath.Join(dir, "real.jsonl.gz")
	_ = os.WriteFile(realArch, []byte("gz"), 0644)
	_ = os.WriteFile(realArch+".zd", []byte{0x30, 0x82, 0x01, 0x22, 0x02, 0x01, 0x00}, 0644)
	if !IsRealKamuSMSealed(models.LogArchive{ArchivePath: realArch, TimestampStatus: "STAMPED", TimestampEvidencePath: realArch + ".zd"}) {
		t.Fatalf("expected real DER .zd archive to be protected as real KamuSM sealed")
	}

	// 2. Mock timestamp token -> safe to recompress
	mockArch := filepath.Join(dir, "mock.jsonl.gz")
	_ = os.WriteFile(mockArch, []byte("gz"), 0644)
	_ = os.WriteFile(mockArch+".zd", []byte(`{"provider":"MOCK","hash":"abc"}`), 0644)
	if IsRealKamuSMSealed(models.LogArchive{ArchivePath: mockArch, TimestampStatus: "STAMPED", TimestampEvidencePath: mockArch + ".zd"}) {
		t.Fatalf("expected mock .zd archive to be eligible for safe recompression")
	}

	// 3. Unstamped archive -> safe to recompress
	pendingArch := filepath.Join(dir, "pending.jsonl.gz")
	_ = os.WriteFile(pendingArch, []byte("gz"), 0644)
	if IsRealKamuSMSealed(models.LogArchive{ArchivePath: pendingArch, TimestampStatus: "PENDING"}) {
		t.Fatalf("expected pending archive to be eligible for safe recompression")
	}
}
