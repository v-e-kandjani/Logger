package api

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/syslog-platform/logger/internal/models"
)

func TestTaskStreamHubPublishSubscribeReplayAndBounds(t *testing.T) {
	hub := &TaskStreamHub{entries: make(map[string]*taskStreamEntry)}
	taskID := "task-patchmon-1"

	// Publish before subscriber joins to verify replay buffer
	hub.Publish(models.AgentTaskStreamChunk{TaskID: taskID, Stream: "stdout", Chunk: "Reading package lists...\n"})
	hub.Publish(models.AgentTaskStreamChunk{TaskID: taskID, Stream: "stdout", Chunk: "Building dependency tree...\n"})

	history, ch, unsub := hub.Subscribe(taskID)
	defer unsub()

	if len(history) != 2 {
		t.Fatalf("expected 2 replayed chunks, got %d", len(history))
	}

	// Live fan-out
	hub.Publish(models.AgentTaskStreamChunk{TaskID: taskID, Stream: "stdout", Chunk: "Upgrading openssl...\n"})
	hub.Publish(models.AgentTaskStreamChunk{TaskID: taskID, Stream: "system", Chunk: "Done\n", Done: true})

	got1 := <-ch
	got2 := <-ch
	if got1.Chunk != "Upgrading openssl...\n" {
		t.Errorf("unexpected live chunk 1: %+v", got1)
	}
	if !got2.Done {
		t.Errorf("expected Done=true on final chunk, got %+v", got2)
	}

	// Late subscriber after Done should immediately receive Done signal
	lateHist, lateCh, lateUnsub := hub.Subscribe(taskID)
	defer lateUnsub()
	if len(lateHist) < 3 {
		t.Errorf("expected >=3 chunks in late history, got %d", len(lateHist))
	}
	select {
	case doneMsg := <-lateCh:
		if !doneMsg.Done {
			t.Errorf("expected done marker for late subscriber, got %+v", doneMsg)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for immediate done marker on late subscriber")
	}
}

func TestTaskStreamHubRingBufferCapAndConcurrency(t *testing.T) {
	hub := &TaskStreamHub{entries: make(map[string]*taskStreamEntry)}
	taskID := "task-cap-race"

	bigChunk := strings.Repeat("A", 64*1024)
	for i := 0; i < 8; i++ {
		hub.Publish(models.AgentTaskStreamChunk{TaskID: taskID, Stream: "stdout", Chunk: bigChunk})
	}

	entry := hub.getOrCreate(taskID)
	entry.mu.Lock()
	bufBytes := entry.bufferBytes
	entry.mu.Unlock()
	if bufBytes > maxTaskStreamBufferBytes {
		t.Fatalf("expected bufferBytes <= %d, got %d", maxTaskStreamBufferBytes, bufBytes)
	}

	// Concurrent publishers + subscribers under -race
	var wg sync.WaitGroup
	for s := 0; s < 4; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ch, unsub := hub.Subscribe(taskID)
			defer unsub()
			for i := 0; i < 10; i++ {
				select {
				case <-ch:
				case <-time.After(50 * time.Millisecond):
					return
				}
			}
		}()
	}
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				hub.Publish(models.AgentTaskStreamChunk{TaskID: taskID, Stream: "stdout", Chunk: "line\n"})
			}
		}()
	}
	wg.Wait()

	// Prune stale entry
	hub.prune(time.Now().UTC().Add(taskStreamRetention + time.Minute))
	hub.mu.RLock()
	_, exists := hub.entries[taskID]
	hub.mu.RUnlock()
	if exists {
		t.Errorf("expected stale task stream entry to be pruned")
	}
}
