package tunnel

import (
	"bufio"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGuacamoleInstructionEncodeAndRead(t *testing.T) {
	cases := [][]string{
		{"select", "rdp"},
		{"size", "1280", "800", "96"},
		{"connect", "VERSION_1_5_0", "syslog-app", "20001", "Administrator", "", "İstanbul"},
		{"audio"},
		{"sync", "1735660800000"},
	}

	var wire strings.Builder
	for _, tc := range cases {
		wire.WriteString(EncodeInstruction(tc...))
	}

	r := bufio.NewReader(strings.NewReader(wire.String()))
	for i, want := range cases {
		got, err := ReadInstruction(r)
		if err != nil {
			t.Fatalf("case %d: ReadInstruction failed: %v", i, err)
		}
		if len(got) != len(want) {
			t.Fatalf("case %d: len mismatch got %v want %v", i, got, want)
		}
		for j := range want {
			if got[j] != want[j] {
				t.Errorf("case %d elem %d: got %q want %q", i, j, got[j], want[j])
			}
		}
	}
}

func TestGuacParamStoreOneTimeTakeAndExpiry(t *testing.T) {
	store := NewGuacParamStore()
	store.Put(&GuacConnectParams{
		SessionID: "sess-1",
		Protocol:  "rdp",
		Username:  "admin",
		Password:  "secret",
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	})
	store.Put(&GuacConnectParams{
		SessionID: "sess-expired",
		Protocol:  "rdp",
		ExpiresAt: time.Now().UTC().Add(-time.Second),
	})

	// Concurrent Take race: exactly ONE goroutine must win
	var winners int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p, ok := store.Take("sess-1"); ok && p != nil {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("expected exactly 1 winner for one-time credentials, got %d", winners)
	}

	if _, ok := store.Take("sess-expired"); ok {
		t.Fatalf("expected expired credentials to be rejected")
	}
}

func TestBuildRDPFileContentAndIPLock(t *testing.T) {
	rdp := BuildRDPFileContent("10.34.33.40\r\nevil:s:1", 20001, "Admin\nInject")
	if strings.Contains(rdp, "\nevil:s:1") || strings.Contains(rdp, "\nInject") {
		t.Fatalf("expected CRLF injection to be stripped, got:\n%s", rdp)
	}
	if !strings.Contains(rdp, "full address:s:10.34.33.40evil:s:1:20001\r\n") {
		t.Errorf("unexpected full address line in:\n%s", rdp)
	}
	if !strings.Contains(rdp, "prompt for credentials:i:1\r\n") {
		t.Errorf("missing credential prompt flag")
	}

	if !isClientIPAllowed("10.34.33.5", "10.34.33.5:54321") {
		t.Errorf("expected exact IP match to be allowed")
	}
	if isClientIPAllowed("10.34.33.5", "10.34.33.99:54321") {
		t.Errorf("expected mismatched remote IP to be rejected")
	}
	if !isClientIPAllowed("127.0.0.1", "172.18.0.1:44444") {
		t.Errorf("expected loopback operator with Docker NAT peer to be allowed")
	}
}
