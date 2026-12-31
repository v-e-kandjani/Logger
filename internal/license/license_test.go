package license

import (
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOfflineSignAndVerifyRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	p := Payload{
		LicenseID:      "LS-TEST-001",
		CustomerName:   "Valtrivo Corp",
		SubCompany:     "Istanbul Branch",
		DeploymentMode: ModeSingle,
		Modules:        []string{"core_syslog", "siem_soc", "remote_pam"},
		MaxAgents:      250,
		MaxEPS:         10000,
		MachineID:      "ABCD1234-567890EF-11223344-55667788",
		ExpiresAt:      time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339),
	}

	keyStr, err := Sign(p, priv)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if !strings.HasPrefix(keyStr, LicensePrefix) {
		t.Fatalf("unexpected license prefix: %s", keyStr)
	}

	// Verify with matching machine ID
	verified, err := Verify(keyStr, pub, p.MachineID)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if verified.CustomerName != "Valtrivo Corp" || verified.SubCompany != "Istanbul Branch" {
		t.Fatalf("customer/subcompany mismatch: %+v", verified)
	}
	if verified.DeploymentMode != ModeSingle || verified.MaxTenants != 1 {
		t.Fatalf("expected single mode max_tenants=1, got mode=%s max=%d", verified.DeploymentMode, verified.MaxTenants)
	}

	// Verify portable across any host (no machine ID lock)
	if _, err := Verify(keyStr, pub, "00000000-00000000-00000000-00000000"); err != nil {
		t.Fatalf("expected portable license to verify on any host, got: %v", err)
	}

	// Tamper signature must fail
	tampered := keyStr[:len(keyStr)-2] + "AA"
	if tampered == keyStr {
		tampered = keyStr[:len(keyStr)-2] + "BB"
	}
	if _, err := Verify(tampered, pub, p.MachineID); err == nil {
		t.Fatalf("expected tampered signature to fail")
	}

	// Wrong public key must fail
	pub2, _, _ := GenerateKeyPair()
	if _, err := Verify(keyStr, pub2, p.MachineID); err == nil {
		t.Fatalf("expected wrong public key to fail")
	}
}

func TestExpiredLicenseRejected(t *testing.T) {
	pub, priv, _ := GenerateKeyPair()
	p := Payload{
		CustomerName:   "Expired Customer",
		DeploymentMode: ModeMSSP,
		Modules:        []string{"siem_soc"},
		MachineID:      "*",
		ExpiresAt:      time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339),
	}
	keyStr, err := Sign(p, priv)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if _, err := Verify(keyStr, pub, "ANY-HOST"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired error, got %v", err)
	}
}

func TestManagerActivationSubTenantIntersectionAndPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	pub, priv, _ := GenerateKeyPair()

	mgr := NewManagerWithPubKey(tmpDir, pub)
	// Starts in evaluation mode
	if st := mgr.Status(); st.State != "evaluation" {
		t.Fatalf("expected evaluation state initially, got %s", st.State)
	}

	// Issue MSSP license with siem_soc, endpoint_edr, remote_pam (NO ueba, NO threat_intel)
	keyStr, err := Sign(Payload{
		LicenseID:      "LS-MSSP-99",
		CustomerName:   "Global MSSP",
		DeploymentMode: ModeMSSP,
		Modules:        []string{"siem_soc", "endpoint_edr", "remote_pam"},
		MaxTenants:     2,
		MachineID:      mgr.MachineID(),
	}, priv)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	st, err := mgr.ActivateOfflineKey(keyStr)
	if err != nil {
		t.Fatalf("ActivateOfflineKey failed: %v", err)
	}
	if st.State != "active" || st.DeploymentMode != ModeMSSP {
		t.Fatalf("unexpected active status: %+v", st)
	}

	// Sub-tenant granted only remote_pam + ueba (ueba is NOT licensed on platform!)
	subMods := []string{"remote_pam", "ueba"}
	if !mgr.IsModuleAllowed("remote_pam", subMods, false) {
		t.Fatalf("expected remote_pam allowed for sub-tenant")
	}
	if mgr.IsModuleAllowed("ueba", subMods, false) {
		t.Fatalf("expected unlicensed ueba blocked even if requested by sub-tenant")
	}
	if mgr.IsModuleAllowed("siem_soc", subMods, false) {
		t.Fatalf("expected siem_soc blocked for sub-tenant not assigned siem_soc")
	}

	// Tenant quota check
	if err := mgr.CanCreateTenant(1); err != nil {
		t.Fatalf("expected tenant creation allowed below limit: %v", err)
	}
	if err := mgr.CanCreateTenant(2); err == nil {
		t.Fatalf("expected tenant creation blocked at limit 2")
	}

	// Reload Manager from disk (simulating restart) using persisted public key
	if err := mgr.SetPublicKey(hex.EncodeToString(pub)); err != nil {
		t.Fatalf("SetPublicKey failed: %v", err)
	}
	mgr2 := NewManager(tmpDir)
	st2 := mgr2.Status()
	if st2.State != "active" || st2.LicenseID != "LS-MSSP-99" {
		t.Fatalf("expected persisted active license after reload, got %+v", st2)
	}

	// Concurrent reads under -race
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = mgr2.Status()
			_ = mgr2.IsModuleAllowed("remote_pam", subMods, false)
		}()
	}
	wg.Wait()
}

func TestSingleCustomerModeBlocksMultiTenantCreation(t *testing.T) {
	tmpDir := t.TempDir()
	pub, priv, _ := GenerateKeyPair()
	mgr := NewManagerWithPubKey(tmpDir, pub)

	keyStr, err := Sign(Payload{
		CustomerName:   "Acme Holdings",
		SubCompany:     "Acme Logistics Ltd",
		DeploymentMode: ModeSingle,
		Modules:        []string{"core_syslog", "compliance_5651", "remote_pam"},
		MachineID:      "*",
	}, priv)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if _, err := mgr.ActivateOfflineKey(keyStr); err != nil {
		t.Fatalf("ActivateOfflineKey failed: %v", err)
	}
	if err := mgr.CanCreateTenant(1); err == nil {
		t.Fatalf("expected Single-Customer mode to block creating additional tenants")
	}
}
