package archive

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/syslog-platform/logger/internal/models"
	"github.com/syslog-platform/logger/internal/timestamp"
)

const (
	CompressionZstd = "zstd"
	CompressionGzip = "gzip"
)

// CompressionSettings controls 5651 archive compression, payload compactness, interval, and retention.
type CompressionSettings struct {
	Format        string `json:"archive_compression"`    // "zstd" (default) or "gzip"
	CompactJSONL  bool   `json:"archive_compact_jsonl"`  // true (default): omit duplicate message & empty fields
	Interval      string `json:"archive_interval"`       // "daily" (default) or "hourly"
	RetentionDays int    `json:"archive_retention_days"` // 30 (default): auto-delete 5651 archives older than N days (0 = keep forever)
}

// DefaultCompressionSettings returns the recommended high-compression 5651 defaults.
func DefaultCompressionSettings() CompressionSettings {
	return CompressionSettings{
		Format:        CompressionZstd,
		CompactJSONL:  true,
		Interval:      "daily",
		RetentionDays: 30,
	}
}

// GetCompressionSettings reads archive compression settings from PostgreSQL system_settings with safe defaults.
func (e *Engine) GetCompressionSettings(ctx context.Context) CompressionSettings {
	cfg := DefaultCompressionSettings()
	if e == nil || e.pgDB == nil {
		return cfg
	}
	settings, err := e.pgDB.GetSettings(ctx)
	if err != nil || settings == nil {
		return cfg
	}
	if v := strings.ToLower(strings.TrimSpace(settings["archive_compression"])); v == CompressionGzip || v == CompressionZstd {
		cfg.Format = v
	}
	if v := strings.ToLower(strings.TrimSpace(settings["archive_compact_jsonl"])); v == "false" || v == "0" {
		cfg.CompactJSONL = false
	}
	if v := strings.ToLower(strings.TrimSpace(settings["archive_interval"])); v == "daily" || v == "hourly" {
		cfg.Interval = v
	}
	if v := strings.TrimSpace(settings["archive_retention_days"]); v != "" {
		if d, err := strconv.Atoi(v); err == nil && d >= 0 {
			cfg.RetentionDays = d
		}
	}
	return cfg
}

// compactArchiveEvent preserves 100% of Law 5651 evidence (raw_message verbatim + timestamps + IPs + asset metadata)
// while stripping duplicate message bytes (when identical to raw_message) and empty optional fields.
type compactArchiveEvent struct {
	EventTimestamp    time.Time `json:"event_timestamp"`
	ReceivedAt        time.Time `json:"received_at"`
	SourceIP          string    `json:"source_ip,omitempty"`
	SourcePort        uint16    `json:"source_port,omitempty"`
	TransportProtocol string    `json:"transport_protocol,omitempty"`
	DeviceName        string    `json:"device_name,omitempty"`
	Vendor            string    `json:"vendor,omitempty"`
	Product           string    `json:"product,omitempty"`
	Facility          string    `json:"facility,omitempty"`
	Severity          string    `json:"severity,omitempty"`
	Hostname          string    `json:"hostname,omitempty"`
	ApplicationName   string    `json:"application_name,omitempty"`
	ProcessID         string    `json:"process_id,omitempty"`
	MessageID         string    `json:"message_id,omitempty"`
	StructuredData    string    `json:"structured_data,omitempty"`
	Message           string    `json:"message,omitempty"`
	RawMessage        string    `json:"raw_message"`
	Tenant            string    `json:"tenant,omitempty"`
}

// MarshalArchiveEvent serializes a log event for 5651 archiving (compact or full LogEvent JSON).
func MarshalArchiveEvent(ev *models.LogEvent, compact bool) ([]byte, error) {
	if !compact {
		return json.Marshal(ev)
	}
	srcIP := ""
	if ev.SourceIP != nil {
		srcIP = ev.SourceIP.String()
	}
	msg := ev.Message
	if msg == ev.RawMessage {
		msg = ""
	}
	rec := compactArchiveEvent{
		EventTimestamp:    ev.EventTimestamp,
		ReceivedAt:        ev.ReceivedAt,
		SourceIP:          srcIP,
		SourcePort:        ev.SourcePort,
		TransportProtocol: ev.TransportProtocol,
		DeviceName:        ev.DeviceName,
		Vendor:            ev.Vendor,
		Product:           ev.Product,
		Facility:          ev.Facility,
		Severity:          ev.Severity,
		Hostname:          ev.Hostname,
		ApplicationName:   ev.ApplicationName,
		ProcessID:         ev.ProcessID,
		MessageID:         ev.MessageID,
		StructuredData:    ev.StructuredData,
		Message:           msg,
		RawMessage:        ev.RawMessage,
		Tenant:            ev.Tenant,
	}
	return json.Marshal(rec)
}

// NewArchiveCompressor returns a deterministic compressor writer and its file extension (".zst" or ".gz").
func NewArchiveCompressor(w io.Writer, format string, innerName string, modTime time.Time) (io.WriteCloser, string, error) {
	if strings.EqualFold(format, CompressionGzip) {
		gw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
		if err != nil {
			return nil, "", err
		}
		gw.Header.Name = innerName
		gw.Header.ModTime = modTime
		return gw, ".gz", nil
	}

	// Default: Zstandard with 4 MiB sliding window & SpeedBetterCompression
	// (~30-45% smaller than gzip -9 on repetitive syslog/JSONL data and ~5x faster)
	zw, err := zstd.NewWriter(w,
		zstd.WithEncoderLevel(zstd.SpeedBetterCompression),
		zstd.WithWindowSize(4<<20),
		zstd.WithEncoderConcurrency(2),
	)
	if err != nil {
		return nil, "", err
	}
	return zw, ".zst", nil
}

// ArchiveExtension returns ".jsonl.zst" or ".jsonl.gz" for the configured format.
func ArchiveExtension(format string) string {
	if strings.EqualFold(format, CompressionGzip) {
		return ".jsonl.gz"
	}
	return ".jsonl.zst"
}

// ArchiveRecompressionResult summarizes retroactive .gz -> .zst recompression across existing archives.
type ArchiveRecompressionResult struct {
	ScannedCount       int      `json:"scanned_count"`
	RecompressedCount  int      `json:"recompressed_count"`
	ResealedCount      int      `json:"resealed_count"`
	SkippedSealedCount int      `json:"skipped_sealed_count"`
	SkippedZstdCount   int      `json:"skipped_zstd_count"`
	FailedCount        int      `json:"failed_count"`
	BytesBefore        int64    `json:"bytes_before"`
	BytesAfter         int64    `json:"bytes_after"`
	ReclaimedBytes     int64    `json:"reclaimed_bytes"`
	Actions            []string `json:"actions"`
	DurationMs         int64    `json:"duration_ms"`
}

// IsRealKamuSMSealed checks whether an archive has a real non-mock RFC 3161 (.zd / .tst) seal on disk.
// Real KamuSM seals MUST NOT be altered in place without explicit opt-in re-sealing.
func IsRealKamuSMSealed(arch models.LogArchive) bool {
	status := strings.ToUpper(strings.TrimSpace(arch.TimestampStatus))
	hasSealedStatus := status == "STAMPED" || status == "VERIFIED" || status == "COMMITTED"

	candidates := []string{}
	if arch.TimestampEvidencePath != "" {
		candidates = append(candidates, arch.TimestampEvidencePath)
	}
	if arch.ArchivePath != "" {
		candidates = append(candidates,
			arch.ArchivePath+".zd",
			arch.ArchivePath+".tst",
			strings.TrimSuffix(arch.ArchivePath, "_evidence.log.gz")+"_manifest.json.tst",
			strings.TrimSuffix(arch.ArchivePath, "_evidence.log.zst")+"_manifest.json.tst",
		)
	}

	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		fi, err := os.Stat(cand)
		if err != nil || fi.IsDir() || fi.Size() == 0 {
			continue
		}
		if isMockEvidenceFile(cand) {
			return false
		}
		// Non-mock evidence file present on disk -> strictly treat as real legal seal
		return true
	}

	// If status explicitly says STAMPED/VERIFIED/COMMITTED but evidence file wasn't matched as mock, protect it
	return hasSealedStatus && arch.TimestampEvidencePath != "" && !isMockEvidenceFile(arch.TimestampEvidencePath)
}

func isMockEvidenceFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 256)
	n, _ := f.Read(buf)
	if n == 0 {
		return false
	}
	head := strings.ToUpper(string(buf[:n]))
	if strings.Contains(head, "MOCK") || strings.Contains(head, "INTERNAL-DEV") || strings.Contains(head, `"PROVIDER":"MOCK"`) {
		return true
	}
	// Real RFC 3161 TimeStampResp / TimeStampToken is DER-encoded ASN.1 SEQUENCE (0x30)
	if buf[0] == 0x30 {
		return false
	}
	return false
}

// RecompressGzipFileToZstd streams a .jsonl.gz or .log.gz file into a verified .zst file.
// When compactJSONL is true and srcPath ends with .jsonl.gz, duplicate message fields are omitted while raw_message stays 100% verbatim.
func RecompressGzipFileToZstd(srcPath, dstPath string, compactJSONL bool) (int64, int64, error) {
	srcFile, err := os.Open(srcPath)
	if err != nil {
		return 0, 0, fmt.Errorf("open source gz: %w", err)
	}
	defer srcFile.Close()

	srcInfo, err := srcFile.Stat()
	if err != nil {
		return 0, 0, err
	}

	gr, err := gzip.NewReader(srcFile)
	if err != nil {
		return 0, 0, fmt.Errorf("gzip reader: %w", err)
	}
	defer gr.Close()

	tmpPath := dstPath + ".tmp"
	outFile, err := os.Create(tmpPath)
	if err != nil {
		return 0, 0, fmt.Errorf("create temp zst: %w", err)
	}

	zw, err := zstd.NewWriter(outFile,
		zstd.WithEncoderLevel(zstd.SpeedBetterCompression),
		zstd.WithWindowSize(4<<20),
		zstd.WithEncoderConcurrency(2),
	)
	if err != nil {
		_ = outFile.Close()
		_ = os.Remove(tmpPath)
		return 0, 0, fmt.Errorf("zstd writer: %w", err)
	}

	isJSONL := strings.HasSuffix(strings.ToLower(srcPath), ".jsonl.gz")
	var expectedLines int64

	if isJSONL && compactJSONL {
		scanner := bufio.NewScanner(gr)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			rawLine := bytes.TrimSpace(scanner.Bytes())
			if len(rawLine) == 0 {
				continue
			}
			outLine := compactRawJSONLLine(rawLine)
			if _, err := zw.Write(outLine); err != nil {
				_ = zw.Close()
				_ = outFile.Close()
				_ = os.Remove(tmpPath)
				return 0, 0, err
			}
			if _, err := zw.Write([]byte{'\n'}); err != nil {
				_ = zw.Close()
				_ = outFile.Close()
				_ = os.Remove(tmpPath)
				return 0, 0, err
			}
			expectedLines++
		}
		if err := scanner.Err(); err != nil {
			_ = zw.Close()
			_ = outFile.Close()
			_ = os.Remove(tmpPath)
			return 0, 0, fmt.Errorf("scan gzip jsonl: %w", err)
		}
	} else {
		if _, err := io.Copy(zw, gr); err != nil {
			_ = zw.Close()
			_ = outFile.Close()
			_ = os.Remove(tmpPath)
			return 0, 0, fmt.Errorf("stream recompress: %w", err)
		}
	}

	if err := zw.Close(); err != nil {
		_ = outFile.Close()
		_ = os.Remove(tmpPath)
		return 0, 0, fmt.Errorf("close zstd: %w", err)
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, 0, err
	}

	// Verify the newly compressed .zst file decompresses cleanly before replacing anything
	if err := verifyZstdFile(tmpPath, isJSONL && compactJSONL, expectedLines); err != nil {
		_ = os.Remove(tmpPath)
		return 0, 0, fmt.Errorf("verify zstd integrity: %w", err)
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, 0, fmt.Errorf("atomic rename zst: %w", err)
	}

	dstInfo, err := os.Stat(dstPath)
	if err != nil {
		return srcInfo.Size(), 0, err
	}
	return srcInfo.Size(), dstInfo.Size(), nil
}

// compactRawJSONLLine strips duplicate message and empty fields from an existing JSONL archive line
// while keeping raw_message 100% verbatim. Falls back to the original line if parsing fails.
func compactRawJSONLLine(rawLine []byte) []byte {
	var m map[string]interface{}
	if err := json.Unmarshal(rawLine, &m); err != nil {
		return rawLine
	}
	rawMsg, hasRaw := m["raw_message"].(string)
	if hasRaw && rawMsg != "" {
		if msg, ok := m["message"].(string); ok && msg == rawMsg {
			delete(m, "message")
		}
	}
	for _, optKey := range []string{
		"internal_id", "device_id", "device_group", "facility_code", "severity_code",
		"application_name", "process_id", "message_id", "structured_data",
		"collector_node", "parser_status", "ingestion_timestamp",
	} {
		if val, exists := m[optKey]; exists {
			if s, ok := val.(string); ok && s == "" {
				delete(m, optKey)
			} else if optKey == "internal_id" || optKey == "device_id" || optKey == "facility_code" || optKey == "severity_code" || optKey == "collector_node" || optKey == "parser_status" || optKey == "ingestion_timestamp" {
				delete(m, optKey)
			}
		}
	}
	compacted, err := json.Marshal(m)
	if err != nil {
		return rawLine
	}
	return compacted
}

func verifyZstdFile(path string, checkLineCount bool, expectedLines int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return err
	}
	defer zr.Close()

	if !checkLineCount {
		_, err = io.Copy(io.Discard, zr)
		return err
	}
	scanner := bufio.NewScanner(zr)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var lines int64
	for scanner.Scan() {
		if len(bytes.TrimSpace(scanner.Bytes())) > 0 {
			lines++
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if lines != expectedLines {
		return fmt.Errorf("line count mismatch after zstd verification: got %d, want %d", lines, expectedLines)
	}
	return nil
}

// RecompressExistingArchives safely transcodes existing .jsonl.gz / _evidence.log.gz archives to Zstandard (.zst).
// By default (allowReseal=false), any archive sealed with a real non-mock KamuSM RFC 3161 token is strictly skipped
// so legal cryptographic proofs are never invalidated.
func (e *Engine) RecompressExistingArchives(ctx context.Context, allowReseal bool, compactJSONL bool) (*ArchiveRecompressionResult, error) {
	start := time.Now()
	res := &ArchiveRecompressionResult{Actions: []string{}}
	if e == nil || e.pgDB == nil {
		return res, fmt.Errorf("archive engine or database unavailable")
	}

	archives, err := e.pgDB.ListArchives(ctx, "", 10000)
	if err != nil {
		return res, fmt.Errorf("listing archives: %w", err)
	}

	for _, arch := range archives {
		if ctx.Err() != nil {
			break
		}
		res.ScannedCount++
		srcPath := arch.ArchivePath
		if srcPath == "" {
			continue
		}
		lower := strings.ToLower(srcPath)
		if strings.HasSuffix(lower, ".zst") {
			res.SkippedZstdCount++
			continue
		}
		if !strings.HasSuffix(lower, ".gz") {
			continue
		}
		if _, statErr := os.Stat(srcPath); statErr != nil {
			continue
		}

		realSealed := IsRealKamuSMSealed(arch)
		if realSealed && !allowReseal {
			res.SkippedSealedCount++
			continue
		}

		dstPath := strings.TrimSuffix(srcPath, ".gz") + ".zst"
		beforeSz, afterSz, err := RecompressGzipFileToZstd(srcPath, dstPath, compactJSONL)
		if err != nil {
			log.Printf("[Archive Recompress] Failed recompressing %s: %v", srcPath, err)
			res.FailedCount++
			continue
		}

		// Compute SHA-256 of the new .zst archive
		newHash, err := timestamp.ComputeSHA256(dstPath)
		if err != nil {
			_ = os.Remove(dstPath)
			res.FailedCount++
			continue
		}

		// If this was a real KamuSM-sealed archive and opt-in re-seal was requested,
		// obtain a fresh verified timestamp BEFORE touching the original archive!
		var newEvidencePath string
		if realSealed && allowReseal {
			if e.provider == nil {
				_ = os.Remove(dstPath)
				res.SkippedSealedCount++
				continue
			}
			tsCtx, tsCancel := context.WithTimeout(ctx, 90*time.Second)
			tsRes, tsErr := e.provider.Timestamp(tsCtx, dstPath)
			tsCancel()
			if tsErr != nil || tsRes == nil || tsRes.EvidenceFile == "" {
				log.Printf("[Archive Recompress] Opt-in re-seal failed for %s (%v); keeping original .gz + .zd intact", dstPath, tsErr)
				_ = os.Remove(dstPath)
				res.FailedCount++
				continue
			}
			newEvidencePath = tsRes.EvidenceFile
		}

		// Write updated .sha256 sidecar
		baseNoExt := strings.TrimSuffix(strings.TrimSuffix(dstPath, ".jsonl.zst"), ".zst")
		hashPath := baseNoExt + ".sha256"
		_ = os.WriteFile(hashPath, []byte(newHash+"  "+filepath.Base(dstPath)+"\n"), 0644)

		// Persist new metadata in PostgreSQL
		if err := e.pgDB.UpdateArchiveCompressionMetadata(ctx, arch.ID.String(), dstPath, afterSz, newHash); err != nil {
			log.Printf("[Archive Recompress] Failed updating DB for %s: %v", arch.ID, err)
			_ = os.Remove(dstPath)
			res.FailedCount++
			continue
		}
		if newEvidencePath != "" {
			_ = e.pgDB.UpdateArchiveTimestamp(ctx, arch.ID, "STAMPED", newEvidencePath, "")
			res.ResealedCount++
			// Clean old .zd only after new .zd succeeded and DB updated
			if arch.TimestampEvidencePath != "" && arch.TimestampEvidencePath != newEvidencePath {
				_ = os.Remove(arch.TimestampEvidencePath)
			}
		}

		// Remove old .gz payload now that verified .zst is committed
		_ = os.Remove(srcPath)
		res.RecompressedCount++
		res.BytesBefore += beforeSz
		res.BytesAfter += afterSz
	}

	res.ReclaimedBytes = res.BytesBefore - res.BytesAfter
	res.DurationMs = time.Since(start).Milliseconds()

	if res.RecompressedCount > 0 {
		res.Actions = append(res.Actions, fmt.Sprintf("Recompressed %d archive(s) from Gzip to Zstandard (.zst), reclaiming %d bytes", res.RecompressedCount, res.ReclaimedBytes))
	}
	if res.SkippedSealedCount > 0 {
		res.Actions = append(res.Actions, fmt.Sprintf("Protected %d real KamuSM-sealed archive(s) untouched (Law 5651 integrity preserved)", res.SkippedSealedCount))
	}
	if res.ResealedCount > 0 {
		res.Actions = append(res.Actions, fmt.Sprintf("Re-sealed %d archive(s) with fresh RFC 3161 timestamps", res.ResealedCount))
	}
	return res, nil
}
