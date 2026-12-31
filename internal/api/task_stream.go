package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/syslog-platform/logger/internal/models"
)

const (
	maxTaskStreamBufferBytes = 256 * 1024
	taskStreamRetention      = 30 * time.Minute
)

type taskStreamEntry struct {
	mu          sync.Mutex
	buffer      []models.AgentTaskStreamChunk
	bufferBytes int
	updatedAt   time.Time
	done        bool
	subs        map[chan models.AgentTaskStreamChunk]struct{}
}

// TaskStreamHub holds bounded live output buffers and WebSocket subscribers for running endpoint tasks.
type TaskStreamHub struct {
	mu      sync.RWMutex
	entries map[string]*taskStreamEntry
}

func NewTaskStreamHub() *TaskStreamHub {
	hub := &TaskStreamHub{
		entries: make(map[string]*taskStreamEntry),
	}
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			hub.prune(time.Now().UTC())
		}
	}()
	return hub
}

func (h *TaskStreamHub) getOrCreate(taskID string) *taskStreamEntry {
	h.mu.RLock()
	e, ok := h.entries[taskID]
	h.mu.RUnlock()
	if ok {
		return e
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e, ok = h.entries[taskID]; ok {
		return e
	}
	e = &taskStreamEntry{
		updatedAt: time.Now().UTC(),
		subs:      make(map[chan models.AgentTaskStreamChunk]struct{}),
	}
	h.entries[taskID] = e
	return e
}

// Publish appends a live chunk to the bounded task buffer and fans out to WebSocket viewers.
func (h *TaskStreamHub) Publish(chunk models.AgentTaskStreamChunk) {
	if h == nil || chunk.TaskID == "" {
		return
	}
	e := h.getOrCreate(chunk.TaskID)
	e.mu.Lock()
	e.updatedAt = time.Now().UTC()
	if chunk.Done {
		e.done = true
	}
	if chunk.Chunk != "" {
		e.buffer = append(e.buffer, chunk)
		e.bufferBytes += len(chunk.Chunk)
		for e.bufferBytes > maxTaskStreamBufferBytes && len(e.buffer) > 1 {
			e.bufferBytes -= len(e.buffer[0].Chunk)
			e.buffer = e.buffer[1:]
		}
	}
	for ch := range e.subs {
		select {
		case ch <- chunk:
		default:
		}
	}
	e.mu.Unlock()
}

// Subscribe returns a replay snapshot of buffered chunks, a live channel, and an unsubscribe function.
func (h *TaskStreamHub) Subscribe(taskID string) ([]models.AgentTaskStreamChunk, chan models.AgentTaskStreamChunk, func()) {
	e := h.getOrCreate(taskID)
	ch := make(chan models.AgentTaskStreamChunk, 128)
	e.mu.Lock()
	history := append([]models.AgentTaskStreamChunk(nil), e.buffer...)
	done := e.done
	e.subs[ch] = struct{}{}
	e.mu.Unlock()

	if done {
		select {
		case ch <- models.AgentTaskStreamChunk{TaskID: taskID, Stream: "system", Done: true}:
		default:
		}
	}

	unsub := func() {
		e.mu.Lock()
		delete(e.subs, ch)
		e.mu.Unlock()
		close(ch)
	}
	return history, ch, unsub
}

func (h *TaskStreamHub) prune(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, e := range h.entries {
		e.mu.Lock()
		stale := len(e.subs) == 0 && now.Sub(e.updatedAt) > taskStreamRetention
		e.mu.Unlock()
		if stale {
			delete(h.entries, id)
		}
	}
}

// handleAgentTaskStream receives live stdout/stderr chunks from an authenticated agent.
func (h *Handler) handleAgentTaskStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var chunk models.AgentTaskStreamChunk
	if err := json.NewDecoder(r.Body).Decode(&chunk); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	var ok bool
	chunk.AgentUUID, ok = h.enforceAgentUUIDMatch(w, r, chunk.AgentUUID)
	if !ok {
		return
	}
	if strings.TrimSpace(chunk.TaskID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "task_id is required"})
		return
	}
	if h.taskStreamHub != nil {
		h.taskStreamHub.Publish(chunk)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ack": true})
}

// handleEndpointTaskStreamWS streams live task stdout/stderr to the analyst's browser over WebSocket.
func (h *Handler) handleEndpointTaskStreamWS(w http.ResponseWriter, r *http.Request) {
	taskIDStr := strings.TrimSpace(r.URL.Query().Get("task_id"))
	taskID, err := uuid.Parse(taskIDStr)
	if err != nil {
		http.Error(w, "invalid task_id", http.StatusBadRequest)
		return
	}

	tenant := h.tenantScope(r)
	task, err := h.pgDB.GetEndpointTask(r.Context(), tenant, taskID)
	if err != nil || task == nil {
		http.Error(w, "task not found", http.StatusNotFound)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	// If task already finished before WebSocket connected, send saved output immediately
	if task.Status == "completed" || task.Status == "failed" {
		if task.Result != nil {
			if task.Result.Stdout != "" {
				_ = conn.WriteJSON(models.AgentTaskStreamChunk{TaskID: taskIDStr, Stream: "stdout", Chunk: task.Result.Stdout})
			}
			if task.Result.Stderr != "" {
				_ = conn.WriteJSON(models.AgentTaskStreamChunk{TaskID: taskIDStr, Stream: "stderr", Chunk: task.Result.Stderr})
			}
		}
		_ = conn.WriteJSON(models.AgentTaskStreamChunk{TaskID: taskIDStr, Stream: "system", Chunk: "", Done: true})
		return
	}

	if h.taskStreamHub == nil {
		return
	}

	history, ch, unsub := h.taskStreamHub.Subscribe(taskIDStr)
	defer unsub()

	for _, item := range history {
		if err := conn.WriteJSON(item); err != nil {
			return
		}
	}

	// Watch for client close
	clientClosed := make(chan struct{})
	go func() {
		defer close(clientClosed)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	pingTicker := time.NewTicker(20 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-clientClosed:
			return
		case <-r.Context().Done():
			return
		case chunk, open := <-ch:
			if !open {
				return
			}
			if err := conn.WriteJSON(chunk); err != nil {
				return
			}
			if chunk.Done {
				return
			}
		case <-pingTicker.C:
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// handleEndpointTaskCancel dispatches an abort signal (task_cancel) to stop a running remote patch/task.
func (h *Handler) handleEndpointTaskCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TaskID string `json:"task_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	targetID, err := uuid.Parse(strings.TrimSpace(req.TaskID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid task_id"})
		return
	}

	tenant := h.tenantScope(r)
	task, err := h.pgDB.GetEndpointTask(r.Context(), tenant, targetID)
	if err != nil || task == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
		return
	}

	username := h.currentUsername(r)
	cancelTask, err := h.pgDB.DispatchActiveResponseTask(
		r.Context(), tenant, task.AgentID, "task_cancel",
		map[string]interface{}{"target_task_id": targetID.String()},
		username,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if h.taskStreamHub != nil {
		h.taskStreamHub.Publish(models.AgentTaskStreamChunk{
			TaskID: targetID.String(),
			Stream: "system",
			Chunk:  "\n[PatchMon] Abort requested by " + username + "...\n",
		})
	}

	h.recordAudit(r, "ENDPOINT_TASK_ABORT_REQUESTED", "endpoint/tasks/"+targetID.String(), "SUCCESS", map[string]interface{}{
		"target_task_id": targetID.String(),
		"cancel_task_id": cancelTask.ID.String(),
		"requested_by":   username,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":         "abort_queued",
		"target_task_id": targetID.String(),
		"cancel_task_id": cancelTask.ID.String(),
	})
}
