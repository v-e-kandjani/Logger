package cache

import (
	"fmt"
	"runtime/debug"
	"sync"
	"testing"
	"time"
)

func TestResultCache_ConcurrentGetSetEvictRaceFree(t *testing.T) {
	rc := NewResultCache(0.25)
	// Shrink maxBytes slightly for this test to force LRU eviction under concurrency
	rc.mu.Lock()
	rc.maxBytes = 16 * 1024
	rc.mu.Unlock()

	var wg sync.WaitGroup
	payload := make([]byte, 512)
	for i := range payload {
		payload[i] = 'x'
	}

	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 150; i++ {
				key := fmt.Sprintf("k-%d", (id*7+i)%40)
				if i%3 == 0 {
					rc.Set(key, payload, 2*time.Second)
				} else {
					_, _ = rc.Get(key)
				}
				if i%25 == 0 {
					_ = rc.Stats()
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestResultCache_DecoupledFromGOMEMLIMIT(t *testing.T) {
	rc := NewResultCache(0.25)
	memLimit := debug.SetMemoryLimit(-1)
	if memLimit <= rc.maxBytes {
		t.Fatalf("expected process GOMEMLIMIT (%d) to exceed cache maxBytes (%d)", memLimit, rc.maxBytes)
	}
}
