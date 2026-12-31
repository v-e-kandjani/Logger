package postgres

import (
	"testing"

	"github.com/syslog-platform/logger/internal/models"
)

func TestMergeModulePolicyConfigFIMAndDLP(t *testing.T) {
	base := models.EndpointPolicyConfig{
		HeartbeatIntervalSec: 45,
		MaxCPUPercent:        15,
		USBControlEnabled:    true,
		USBStorageMode:       "read_only",
		FIMEnabled:           true,
		FIMPaths:             []string{"/etc/passwd"},
	}

	// Overlay FIM only -> preserves USB/DLP & base telemetry settings
	fimOverlay := models.EndpointPolicyConfig{
		FIMEnabled:           true,
		FIMScanIntervalSec:   120,
		FIMPaths:             []string{"/etc/passwd", "/etc/ssh/sshd_config"},
		FIMExcludePaths:      []string{"/var/log/*"},
		FIMRegistryKeys:      []string{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		FIMSeverityThreshold: "high",
	}
	gotFIM := MergeModulePolicyConfig(base, fimOverlay, "fim")
	if gotFIM.HeartbeatIntervalSec != 45 || gotFIM.MaxCPUPercent != 15 {
		t.Errorf("base telemetry fields should be preserved, got %+v", gotFIM)
	}
	if gotFIM.USBStorageMode != "read_only" {
		t.Errorf("USBStorageMode should remain read_only when patching FIM, got %q", gotFIM.USBStorageMode)
	}
	if gotFIM.FIMScanIntervalSec != 120 || gotFIM.FIMSeverityThreshold != "HIGH" || len(gotFIM.FIMPaths) != 2 {
		t.Errorf("unexpected merged FIM config: %+v", gotFIM)
	}

	// Overlay DLP only -> preserves FIM paths & normalizes invalid storage mode
	dlpOverlay := models.EndpointPolicyConfig{
		USBControlEnabled:   true,
		USBStorageMode:      "BLOCK",
		USBEnforceWhitelist: true,
		USBAlertOnInsertion: true,
		USBScanIntervalSec:  15,
		USBBlockedClasses:   []string{"mass_storage", "mtp"},
		USBAllowedDevices:   []string{"0781:5583"},
	}
	gotDLP := MergeModulePolicyConfig(gotFIM, dlpOverlay, "dlp")
	if len(gotDLP.FIMPaths) != 2 || gotDLP.FIMScanIntervalSec != 120 {
		t.Errorf("FIM config should be preserved when patching DLP, got %+v", gotDLP)
	}
	if gotDLP.USBStorageMode != "block" || !gotDLP.USBEnforceWhitelist || len(gotDLP.USBBlockedClasses) != 2 {
		t.Errorf("unexpected merged DLP config: %+v", gotDLP)
	}

	// Invalid mode falls back safely to "allow"
	invalidDLP := MergeModulePolicyConfig(base, models.EndpointPolicyConfig{USBStorageMode: "invalid_mode"}, "dlp")
	if invalidDLP.USBStorageMode != "allow" {
		t.Errorf("expected invalid USBStorageMode to normalize to 'allow', got %q", invalidDLP.USBStorageMode)
	}
}
