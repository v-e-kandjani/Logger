package main

import (
	"crypto/ed25519"
	"embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/syslog-platform/logger/internal/license"
)

//go:embed ui.html
var uiFS embed.FS

var safeSlugRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// IssuedRecord stores local history of generated offline licenses on the vendor workstation.
type IssuedRecord struct {
	LicenseID      string   `json:"license_id"`
	CustomerName   string   `json:"customer_name"`
	SubCompany     string   `json:"sub_company,omitempty"`
	DeploymentMode string   `json:"deployment_mode"`
	Modules        []string `json:"modules"`
	MaxTenants     int      `json:"max_tenants"`
	MaxAgents      int      `json:"max_agents"`
	MaxEPS         int      `json:"max_eps"`
	MachineID      string   `json:"machine_id"`
	IssuedAt       string   `json:"issued_at"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	Notes          string   `json:"notes,omitempty"`
	LicenseBlock   string   `json:"license_block"`
	Filename       string   `json:"filename"`
}

type studioServer struct {
	mu      sync.RWMutex
	keysDir string
	privKey ed25519.PrivateKey
	pubKey  ed25519.PublicKey
	issued  []IssuedRecord
}

func newStudioServer(keysDir string) *studioServer {
	_ = os.MkdirAll(keysDir, 0700)
	s := &studioServer{keysDir: keysDir}
	s.loadKeysLocked()
	s.loadLedgerLocked()
	return s
}

func (s *studioServer) privPath() string   { return filepath.Join(s.keysDir, "vendor_private.key") }
func (s *studioServer) pubPath() string    { return filepath.Join(s.keysDir, "vendor_public.key") }
func (s *studioServer) ledgerPath() string { return filepath.Join(s.keysDir, "issued_licenses.json") }

func (s *studioServer) loadKeysLocked() {
	if raw, err := os.ReadFile(s.privPath()); err == nil {
		if b, dErr := hex.DecodeString(strings.TrimSpace(string(raw))); dErr == nil && len(b) == ed25519.PrivateKeySize {
			s.privKey = ed25519.PrivateKey(b)
			s.pubKey = s.privKey.Public().(ed25519.PublicKey)
			return
		}
	}
	if raw, err := os.ReadFile(s.pubPath()); err == nil {
		if b, dErr := hex.DecodeString(strings.TrimSpace(string(raw))); dErr == nil && len(b) == ed25519.PublicKeySize {
			s.pubKey = ed25519.PublicKey(b)
		}
	}
}

func (s *studioServer) loadLedgerLocked() {
	raw, err := os.ReadFile(s.ledgerPath())
	if err != nil {
		s.issued = []IssuedRecord{}
		return
	}
	var list []IssuedRecord
	if err := json.Unmarshal(raw, &list); err == nil {
		s.issued = list
	} else {
		s.issued = []IssuedRecord{}
	}
}

func (s *studioServer) saveLedgerLocked() {
	data, err := json.MarshalIndent(s.issued, "", "  ")
	if err == nil {
		_ = os.WriteFile(s.ledgerPath(), data, 0600)
	}
}

func (s *studioServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/studio/status", s.handleStatus)
	mux.HandleFunc("/api/studio/init-keys", s.handleInitKeys)
	mux.HandleFunc("/api/studio/sign", s.handleSign)
	mux.HandleFunc("/api/studio/verify", s.handleVerify)
	mux.HandleFunc("/api/studio/issued/", s.handleIssuedDetail)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (s *studioServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	raw, err := uiFS.ReadFile("ui.html")
	if err != nil {
		http.Error(w, "UI missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *studioServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	pubHex := ""
	if len(s.pubKey) == ed25519.PublicKeySize {
		pubHex = hex.EncodeToString(s.pubKey)
	}
	absDir, _ := filepath.Abs(s.keysDir)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"has_private_key": len(s.privKey) == ed25519.PrivateKeySize,
		"has_public_key":  len(s.pubKey) == ed25519.PublicKeySize,
		"public_key_hex":  pubHex,
		"keys_dir":        absDir,
		"catalog":         license.AllModules,
		"issued":          s.issued,
	})
}

func (s *studioServer) handleInitKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Overwrite bool `json:"overwrite"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.privKey) == ed25519.PrivateKeySize && !req.Overwrite {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "A vendor signing keypair already exists. Confirm overwrite to replace it (existing licenses signed with the old key will no longer verify under the new key).",
		})
		return
	}

	pub, priv, err := license.GenerateKeyPair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := os.WriteFile(s.privPath(), []byte(hex.EncodeToString(priv)+"\n"), 0600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "writing private key: " + err.Error()})
		return
	}
	if err := os.WriteFile(s.pubPath(), []byte(hex.EncodeToString(pub)+"\n"), 0644); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "writing public key: " + err.Error()})
		return
	}

	s.privKey = priv
	s.pubKey = pub

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"generated":      true,
		"public_key_hex": hex.EncodeToString(pub),
		"priv_path":      s.privPath(),
		"pub_path":       s.pubPath(),
	})
}

func (s *studioServer) handleSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		LicenseID      string   `json:"license_id"`
		CustomerName   string   `json:"customer_name"`
		SubCompany     string   `json:"sub_company"`
		DeploymentMode string   `json:"deployment_mode"`
		Modules        []string `json:"modules"`
		MaxTenants     int      `json:"max_tenants"`
		MaxAgents      int      `json:"max_agents"`
		MaxEPS         int      `json:"max_eps"`
		MachineID      string   `json:"machine_id"`
		Days           int      `json:"days"`
		ExpiresAt      string   `json:"expires_at"`
		Notes          string   `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.privKey) != ed25519.PrivateKeySize {
		writeJSON(w, http.StatusPreconditionFailed, map[string]string{
			"error": "No vendor private signing key found. Generate a keypair first.",
		})
		return
	}

	now := time.Now().UTC()
	expStr := strings.TrimSpace(req.ExpiresAt)
	if expStr != "" {
		if len(expStr) == 10 {
			expStr = expStr + "T23:59:59Z"
		}
	} else if req.Days > 0 {
		expStr = now.Add(time.Duration(req.Days) * 24 * time.Hour).Format(time.RFC3339)
	}

	licID := strings.TrimSpace(req.LicenseID)
	if licID == "" {
		licID = fmt.Sprintf("LS-%s", now.Format("20060102-150405"))
	}

	p := license.Payload{
		Version:        1,
		LicenseID:      licID,
		CustomerName:   strings.TrimSpace(req.CustomerName),
		SubCompany:     strings.TrimSpace(req.SubCompany),
		DeploymentMode: req.DeploymentMode,
		Modules:        req.Modules,
		MaxTenants:     req.MaxTenants,
		MaxAgents:      req.MaxAgents,
		MaxEPS:         req.MaxEPS,
		MachineID:      strings.TrimSpace(req.MachineID),
		IssuedAt:       now.Format(time.RFC3339),
		ExpiresAt:      expStr,
		Notes:          strings.TrimSpace(req.Notes),
	}

	signed, err := license.Sign(p, s.privKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// Re-parse normalized payload via Verify (with empty localMachineID so machine-bound keys still inspect cleanly)
	norm, _ := license.Verify(signed, s.pubKey, "")
	if norm != nil {
		p = *norm
	}

	block := fmt.Sprintf("-----BEGIN LOGSEAL LICENSE-----\n%s\n-----END LOGSEAL LICENSE-----\n", signed)
	slugBase := strings.ToLower(safeSlugRe.ReplaceAllString(p.CustomerName, "-"))
	slugBase = strings.Trim(slugBase, "-")
	if slugBase == "" {
		slugBase = "logseal"
	}
	if p.SubCompany != "" {
		subSlug := strings.Trim(strings.ToLower(safeSlugRe.ReplaceAllString(p.SubCompany, "-")), "-")
		if subSlug != "" {
			slugBase += "-" + subSlug
		}
	}
	filename := fmt.Sprintf("%s-%s.lic", slugBase, p.DeploymentMode)

	rec := IssuedRecord{
		LicenseID:      p.LicenseID,
		CustomerName:   p.CustomerName,
		SubCompany:     p.SubCompany,
		DeploymentMode: p.DeploymentMode,
		Modules:        p.Modules,
		MaxTenants:     p.MaxTenants,
		MaxAgents:      p.MaxAgents,
		MaxEPS:         p.MaxEPS,
		MachineID:      p.MachineID,
		IssuedAt:       p.IssuedAt,
		ExpiresAt:      p.ExpiresAt,
		Notes:          p.Notes,
		LicenseBlock:   block,
		Filename:       filename,
	}
	// Prepend newest record
	s.issued = append([]IssuedRecord{rec}, s.issued...)
	s.saveLedgerLocked()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"record":         rec,
		"public_key_hex": hex.EncodeToString(s.pubKey),
	})
}

func (s *studioServer) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		LicenseKey   string `json:"license_key"`
		PublicKeyHex string `json:"public_key_hex"`
		MachineID    string `json:"machine_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}

	s.mu.RLock()
	pub := s.pubKey
	s.mu.RUnlock()

	if custom := strings.TrimSpace(req.PublicKeyHex); custom != "" {
		b, err := hex.DecodeString(custom)
		if err != nil || len(b) != ed25519.PublicKeySize {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid custom public key hex"})
			return
		}
		pub = ed25519.PublicKey(b)
	}
	if len(pub) != ed25519.PublicKeySize {
		writeJSON(w, http.StatusPreconditionFailed, map[string]string{"error": "no public verification key available"})
		return
	}

	p, err := license.Verify(req.LicenseKey, pub, strings.TrimSpace(req.MachineID))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"valid":   false,
			"error":   err.Error(),
			"payload": p,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"valid":   true,
		"payload": p,
	})
}

func (s *studioServer) handleIssuedDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/studio/issued/"), "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	filtered := make([]IssuedRecord, 0, len(s.issued))
	found := false
	for _, rec := range s.issued {
		if rec.LicenseID == id {
			found = true
			continue
		}
		filtered = append(filtered, rec)
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "record not found"})
		return
	}
	s.issued = filtered
	s.saveLedgerLocked()
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8099", "Local loopback bind address for License Studio")
	keysDir := flag.String("keys-dir", "license-keys", "Directory to store vendor Ed25519 keys & issued license ledger")
	noBrowser := flag.Bool("no-browser", false, "Do not automatically open browser on startup")
	flag.Parse()

	studio := newStudioServer(*keysDir)
	url := "http://" + *addr
	log.Printf("[LogSeal License Studio] Offline Ed25519 License Generator listening on %s (keys dir: %s)", url, *keysDir)
	if !*noBrowser {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openBrowser(url)
		}()
	}

	srv := &http.Server{
		Addr:         *addr,
		Handler:      studio.routes(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("server failed: %v", err)
	}
}
