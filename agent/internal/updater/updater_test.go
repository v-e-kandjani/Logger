package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestValidateAndVerifySHA256(t *testing.T) {
	sum := sha256.Sum256([]byte("test-binary"))
	hexSum := hex.EncodeToString(sum[:])

	if err := VerifyFileSHA256(hexSum, strings.ToUpper(hexSum)); err != nil {
		t.Fatalf("expected matching checksum to verify, got: %v", err)
	}
	if err := VerifyFileSHA256(hexSum, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected mismatched checksum to fail")
	}
	if _, err := ValidateSHA256Hex("short"); err == nil {
		t.Fatal("expected short checksum to fail")
	}
	if _, err := ValidateSHA256Hex(strings.Repeat("z", 64)); err == nil {
		t.Fatal("expected non-hex checksum to fail")
	}
}

func TestApplyUpgradeRejectsMissingChecksum(t *testing.T) {
	err := ApplyUpgrade(context.Background(), "https://logseal.local", "/static/bin/logger-agent", "v0.1.13", "", nil)
	if err == nil || !strings.Contains(err.Error(), "refusing unverified upgrade") {
		t.Fatalf("expected unverified upgrade error, got: %v", err)
	}
}

func TestApplyUpgradeRejectsTamperedPayload(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 1024*1024+16)
	wrongExpected := strings.Repeat("f", 64)

	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(payload)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	err := ApplyUpgrade(context.Background(), "https://logseal.local", "/static/bin/logger-agent", "v0.1.13", wrongExpected, client)
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error on tampered payload, got: %v", err)
	}
}
