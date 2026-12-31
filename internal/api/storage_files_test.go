package api

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/syslog-platform/logger/internal/models"
)

func TestPruneExpiredCustomExportsAndReportsFourDays(t *testing.T) {
	tmp := t.TempDir()
	archiveDir := filepath.Join(tmp, "archive")
	exportsDir := filepath.Join(archiveDir, "exports", "2026", "12", "20")
	officialDir := filepath.Join(archiveDir, "2026", "12", "20")
	reportsDir := filepath.Join(tmp, "reports")

	for _, d := range []string{exportsDir, officialDir, reportsDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-5 * 24 * time.Hour)   // 5 days old -> MUST be auto-deleted
	freshTime := now.Add(-2 * 24 * time.Hour) // 2 days old -> MUST be kept

	oldExport := filepath.Join(exportsDir, "old-custom.zip")
	freshExport := filepath.Join(exportsDir, "fresh-custom.zip")
	official5651 := filepath.Join(officialDir, "2026-12-20_00.jsonl.gz")
	oldReport := filepath.Join(reportsDir, "old-report.pdf")
	freshReport := filepath.Join(reportsDir, "fresh-report.pdf")

	for _, f := range []struct {
		path string
		mod  time.Time
	}{
		{oldExport, oldTime},
		{freshExport, freshTime},
		{official5651, oldTime}, // Official 5651 archive older than 4 days MUST stay intact!
		{oldReport, oldTime},
		{freshReport, freshTime},
	} {
		if err := os.WriteFile(f.path, []byte("payload-bytes-12345"), 0644); err != nil {
			t.Fatalf("write %s: %v", f.path, err)
		}
		if err := os.Chtimes(f.path, f.mod, f.mod); err != nil {
			t.Fatalf("chtimes %s: %v", f.path, err)
		}
	}

	// Seed in-memory report history with 1 expired (5d) and 1 fresh (2d)
	reportHistoryMu.Lock()
	reportHistory = []models.GeneratedReportSummary{
		{ID: "rep-fresh", GeneratedAt: freshTime, TenantSlug: "default"},
		{ID: "rep-old", GeneratedAt: oldTime, TenantSlug: "default"},
	}
	reportHistoryMu.Unlock()

	deleted, freed, expHist := PruneExpiredCustomExportsAndReports(
		context.Background(), nil, archiveDir, reportsDir, CustomReportRetention, now,
	)

	if deleted != 2 || freed == 0 || expHist != 1 {
		t.Fatalf("expected 2 deleted files + 1 expired history, got deleted=%d freed=%d expHist=%d", deleted, freed, expHist)
	}
	if _, err := os.Stat(oldExport); !os.IsNotExist(err) {
		t.Errorf("expected 5-day-old custom export to be deleted")
	}
	if _, err := os.Stat(oldReport); !os.IsNotExist(err) {
		t.Errorf("expected 5-day-old custom report to be deleted")
	}
	if _, err := os.Stat(freshExport); err != nil {
		t.Errorf("expected 2-day-old custom export to remain: %v", err)
	}
	if _, err := os.Stat(freshReport); err != nil {
		t.Errorf("expected 2-day-old custom report to remain: %v", err)
	}
	if _, err := os.Stat(official5651); err != nil {
		t.Errorf("expected official 5651 hourly archive to be protected from 4-day cleanup: %v", err)
	}
}

func TestResolveSafeArtifactPathBlocksTraversal(t *testing.T) {
	tmp := t.TempDir()
	arch := filepath.Join(tmp, "archive")
	supp := filepath.Join(tmp, "support_bundles")
	reps := filepath.Join(tmp, "reports")

	badKeys := []string{
		"custom_export:../../etc/passwd",
		"support_tar:../archive/secret.gz",
		"archive_5651:.",
		"unknown_cat:file.tar.gz",
		"no-colon-key",
	}
	for _, k := range badKeys {
		if _, _, err := resolveSafeArtifactPath(k, arch, supp, reps); err == nil {
			t.Errorf("expected path traversal / invalid key %q to be rejected", k)
		}
	}

	cat, full, err := resolveSafeArtifactPath("support_tar:bundle-01.tar.gz", arch, supp, reps)
	if err != nil || cat != "support_tar" || filepath.Base(full) != "bundle-01.tar.gz" {
		t.Fatalf("expected valid support_tar path to resolve, got cat=%s full=%s err=%v", cat, full, err)
	}
}

func TestPruneOld5651ArchivesThirtyDays(t *testing.T) {
	tmp := t.TempDir()
	archiveDir := filepath.Join(tmp, "archive")
	oldDir := filepath.Join(archiveDir, "2026", "11", "20")
	recentDir := filepath.Join(archiveDir, "2026", "12", "25")
	exportsDir := filepath.Join(archiveDir, "exports", "2026", "11", "20")

	for _, d := range []string{oldDir, recentDir, exportsDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-42 * 24 * time.Hour)
	recentTime := now.Add(-7 * 24 * time.Hour)

	oldArch := filepath.Join(oldDir, "logs-20261120-000000-235959.jsonl.gz")
	oldSidecar := filepath.Join(oldDir, "logs-20261120-000000-235959.sha256")
	recentArch := filepath.Join(recentDir, "logs-20261225-000000-235959.jsonl.zst")
	exportFile := filepath.Join(exportsDir, "custom.zip")

	for _, f := range []struct {
		p string
		m time.Time
	}{
		{oldArch, oldTime},
		{oldSidecar, now}, // Even with fresh mtime, path date 2026/11/20 is >30d old -> pruned
		{recentArch, recentTime},
		{exportFile, oldTime}, // Under exports/ -> skipped by 5651 pruner
	} {
		_ = os.WriteFile(f.p, []byte("archive-data-0123456789"), 0644)
		_ = os.Chtimes(f.p, f.m, f.m)
	}

	deleted, freed, _ := PruneOld5651Archives(context.Background(), nil, archiveDir, 30, now)
	if deleted != 2 || freed == 0 {
		t.Fatalf("expected 2 old 5651 files deleted, got deleted=%d freed=%d", deleted, freed)
	}
	if _, err := os.Stat(oldArch); !os.IsNotExist(err) {
		t.Errorf("expected >30d 5651 archive to be deleted")
	}
	if _, err := os.Stat(oldSidecar); !os.IsNotExist(err) {
		t.Errorf("expected >30d 5651 sidecar to be deleted")
	}
	if _, err := os.Stat(recentArch); err != nil {
		t.Errorf("expected 7d-old 5651 archive to remain: %v", err)
	}
	if _, err := os.Stat(exportFile); err != nil {
		t.Errorf("expected exports/ file to be untouched by 5651 pruner: %v", err)
	}
}
