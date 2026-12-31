package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLicenseStudioWorkflow(t *testing.T) {
	tmpDir := t.TempDir()
	studio := newStudioServer(tmpDir)
	handler := studio.routes()

	// 1. Initial status: no private key yet
	req := httptest.NewRequest(http.MethodGet, "/api/studio/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status failed: %d", rec.Code)
	}
	var st map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st["has_private_key"].(bool) {
		t.Fatalf("expected has_private_key=false initially")
	}

	// 2. Generate keypair
	req = httptest.NewRequest(http.MethodPost, "/api/studio/init-keys", bytes.NewBufferString(`{"overwrite":false}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("init-keys failed: %d %s", rec.Code, rec.Body.String())
	}

	// Second init-keys without overwrite must return 409 Conflict
	req = httptest.NewRequest(http.MethodPost, "/api/studio/init-keys", bytes.NewBufferString(`{"overwrite":false}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when keypair exists without overwrite, got %d", rec.Code)
	}

	// 3. Sign a Single-Customer license with chosen modules
	signBody := `{
		"customer_name": "Acme Holding",
		"sub_company": "Acme Logistics",
		"deployment_mode": "single",
		"modules": ["core_syslog", "compliance_5651", "remote_pam"],
		"machine_id": "ABCD1234-567890EF-11223344-55667788",
		"days": 365
	}`
	req = httptest.NewRequest(http.MethodPost, "/api/studio/sign", bytes.NewBufferString(signBody))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign failed: %d %s", rec.Code, rec.Body.String())
	}
	var signResp struct {
		Record IssuedRecord `json:"record"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &signResp)
	if signResp.Record.DeploymentMode != "single" || signResp.Record.SubCompany != "Acme Logistics" {
		t.Fatalf("unexpected signed record: %+v", signResp.Record)
	}
	if len(signResp.Record.Modules) != 3 {
		t.Fatalf("expected 3 modules, got %v", signResp.Record.Modules)
	}

	// 4. Verify the signed license
	verPayload, _ := json.Marshal(map[string]string{
		"license_key": signResp.Record.LicenseBlock,
		"machine_id":  "ABCD1234-567890EF-11223344-55667788",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/studio/verify", bytes.NewBuffer(verPayload))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var verResp struct {
		Valid bool `json:"valid"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &verResp)
	if !verResp.Valid {
		t.Fatalf("expected valid=true, got body=%s", rec.Body.String())
	}

	// 5. Verify ledger persistence across reload
	studio2 := newStudioServer(tmpDir)
	if len(studio2.issued) != 1 || studio2.issued[0].LicenseID != signResp.Record.LicenseID {
		t.Fatalf("expected persisted ledger entry after reload, got %+v", studio2.issued)
	}
}
