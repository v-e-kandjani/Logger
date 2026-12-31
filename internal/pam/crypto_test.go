package pam

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestVaultEncryptDecryptRoundTrip(t *testing.T) {
	v := NewVaultWithKey("test-pam-master-secret-key-2026")

	cases := []struct {
		name      string
		plaintext string
	}{
		{"empty", ""},
		{"ascii_password", "Sup3r!S3cur3#P@ssw0rd"},
		{"turkish_utf8", "GüvenliŞifre-İçerik-ÖÜÇĞ-2026!"},
		{"ssh_private_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := v.Encrypt(tc.plaintext)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			if tc.plaintext == "" {
				if enc != "" {
					t.Fatalf("expected empty ciphertext for empty plaintext, got %q", enc)
				}
			} else {
				if !strings.HasPrefix(enc, encPrefix) {
					t.Fatalf("expected prefix %q, got %q", encPrefix, enc)
				}
				if enc == tc.plaintext || strings.Contains(enc, tc.plaintext) {
					t.Fatalf("ciphertext leaked plaintext")
				}
			}

			dec, err := v.Decrypt(enc)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if dec != tc.plaintext {
				t.Fatalf("round-trip mismatch: got %q, want %q", dec, tc.plaintext)
			}
		})
	}
}

func TestVaultRandomNonceUniqueness(t *testing.T) {
	v := NewVaultWithKey("nonce-uniqueness-test-key")
	plain := "IdenticalSecretPassword123!"

	enc1, err := v.Encrypt(plain)
	if err != nil {
		t.Fatalf("first encrypt failed: %v", err)
	}
	enc2, err := v.Encrypt(plain)
	if err != nil {
		t.Fatalf("second encrypt failed: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("expected distinct ciphertexts due to random 96-bit GCM nonce, got identical outputs")
	}

	dec1, err := v.Decrypt(enc1)
	if err != nil || dec1 != plain {
		t.Fatalf("decrypt 1 failed: %v (%q)", err, dec1)
	}
	dec2, err := v.Decrypt(enc2)
	if err != nil || dec2 != plain {
		t.Fatalf("decrypt 2 failed: %v (%q)", err, dec2)
	}
}

func TestVaultTamperAndWrongKeyDetection(t *testing.T) {
	v1 := NewVaultWithKey("key-alpha-1")
	v2 := NewVaultWithKey("key-beta-2")

	enc, err := v1.Encrypt("AdministratorSecret#99")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	// Wrong key must fail authentication tag check
	if _, err := v2.Decrypt(enc); err == nil {
		t.Fatalf("expected decryption with wrong key to fail")
	}

	// Unrecognized prefix must fail
	if _, err := v1.Decrypt("raw:" + strings.TrimPrefix(enc, encPrefix)); err == nil {
		t.Fatalf("expected unrecognized prefix to fail")
	}

	// Flipping a byte in ciphertext payload must fail GCM auth tag verification
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, encPrefix))
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	raw[len(raw)-1] ^= 0xFF
	tampered := encPrefix + base64.StdEncoding.EncodeToString(raw)
	if _, err := v1.Decrypt(tampered); err == nil {
		t.Fatalf("expected tampered ciphertext to fail GCM authentication")
	}
}

func TestNewVaultPersistsAndReloadsKey(t *testing.T) {
	t.Setenv("PAM_MASTER_KEY", "")

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "nested", ".pam_master.key")

	v1, err := NewVault(keyPath)
	if err != nil {
		t.Fatalf("NewVault initial create failed: %v", err)
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("expected persisted key file at %s: %v", keyPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected key file permissions 0600, got %o", perm)
	}

	enc, err := v1.Encrypt("RDP-Domain-Admin-Pass!42")
	if err != nil {
		t.Fatalf("v1 encrypt failed: %v", err)
	}

	// Reload vault from the same persisted key file (simulating container restart)
	v2, err := NewVault(keyPath)
	if err != nil {
		t.Fatalf("NewVault reload failed: %v", err)
	}

	dec, err := v2.Decrypt(enc)
	if err != nil {
		t.Fatalf("v2 decrypt failed: %v", err)
	}
	if dec != "RDP-Domain-Admin-Pass!42" {
		t.Fatalf("reloaded vault mismatch: got %q", dec)
	}
}

func TestNewVaultEnvOverride(t *testing.T) {
	t.Setenv("PAM_MASTER_KEY", "env-provided-master-key-xyz")
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, ".should_not_be_created")

	v, err := NewVault(keyPath)
	if err != nil {
		t.Fatalf("NewVault with env key failed: %v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("expected key file not to be created when PAM_MASTER_KEY env is set")
	}

	enc, err := v.Encrypt("ssh-secret-token")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	dec, err := v.Decrypt(enc)
	if err != nil || dec != "ssh-secret-token" {
		t.Fatalf("decrypt failed: %v (%q)", err, dec)
	}
}

func TestVaultConcurrentAccess(t *testing.T) {
	v := NewVaultWithKey("concurrent-race-check-key")

	const workers = 16
	const iterations = 40
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				plain := "secret-payload-" + string(rune('A'+id))
				enc, err := v.Encrypt(plain)
				if err != nil {
					errCh <- err
					return
				}
				dec, err := v.Decrypt(enc)
				if err != nil {
					errCh <- err
					return
				}
				if dec != plain {
					errCh <- os.ErrInvalid
					return
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent vault error: %v", err)
	}
}
