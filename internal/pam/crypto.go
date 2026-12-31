package pam

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const encPrefix = "v1:"

// Vault provides AES-256-GCM authenticated encryption for Light PAM credentials.
type Vault struct {
	mu        sync.RWMutex
	key       []byte
	keySource string
}

// KeySource returns how the vault master key was loaded ("env" or "keyfile").
func (v *Vault) KeySource() string {
	if v == nil || v.keySource == "" {
		return "unknown"
	}
	return v.keySource
}

// NewVault initializes the PAM vault using PAM_MASTER_KEY env var or a persisted 0600 key file.
func NewVault(keyFilePath string) (*Vault, error) {
	if envKey := strings.TrimSpace(os.Getenv("PAM_MASTER_KEY")); envKey != "" {
		return &Vault{key: deriveKey32(envKey), keySource: "env"}, nil
	}

	if strings.TrimSpace(keyFilePath) == "" {
		keyFilePath = defaultKeyFilePath()
	}

	if raw, err := os.ReadFile(keyFilePath); err == nil {
		trimmed := strings.TrimSpace(string(raw))
		if trimmed != "" {
			return &Vault{key: deriveKey32(trimmed), keySource: "keyfile"}, nil
		}
	}

	// Generate a fresh 256-bit random master key and persist with 0600 permissions
	keyBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, keyBytes); err != nil {
		return nil, fmt.Errorf("generating PAM master key: %w", err)
	}
	hexKey := hex.EncodeToString(keyBytes)

	if dir := filepath.Dir(keyFilePath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0700)
	}
	// Best-effort persist; if running in read-only test dir, still operate in memory
	_ = os.WriteFile(keyFilePath, []byte(hexKey+"\n"), 0600)

	return &Vault{key: keyBytes, keySource: "keyfile"}, nil
}

// NewVaultWithKey creates a deterministic Vault instance for unit tests.
func NewVaultWithKey(secret string) *Vault {
	return &Vault{key: deriveKey32(secret), keySource: "test"}
}

func defaultKeyFilePath() string {
	candidates := []string{
		"/opt/syslog-platform/config/.pam_master.key",
		"config/.pam_master.key",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if _, err := os.Stat("/opt/syslog-platform/config"); err == nil {
		return "/opt/syslog-platform/config/.pam_master.key"
	}
	return "config/.pam_master.key"
}

func deriveKey32(raw string) []byte {
	raw = strings.TrimSpace(raw)
	if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded
	}
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

// Encrypt seals plaintext using AES-256-GCM with a random 96-bit nonce.
func (v *Vault) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if v == nil || len(v.key) != 32 {
		return "", errors.New("PAM vault key unavailable")
	}

	v.mu.RLock()
	block, err := aes.NewCipher(v.key)
	v.mu.RUnlock()
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens an AES-256-GCM sealed secret.
func (v *Vault) Decrypt(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if v == nil || len(v.key) != 32 {
		return "", errors.New("PAM vault key unavailable")
	}
	if !strings.HasPrefix(encoded, encPrefix) {
		return "", errors.New("unrecognized PAM secret format")
	}

	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, encPrefix))
	if err != nil {
		return "", fmt.Errorf("decoding PAM secret: %w", err)
	}

	v.mu.RLock()
	block, err := aes.NewCipher(v.key)
	v.mu.RUnlock()
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("corrupted PAM secret payload")
	}

	nonce := raw[:gcm.NonceSize()]
	ciphertext := raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypting PAM secret: %w", err)
	}
	return string(plain), nil
}
