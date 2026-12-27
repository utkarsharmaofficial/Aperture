package transport

import (
	"io"
	"net/http"
	"sync"
	"time"
)

// sse writes server-sent events. Write errors are ignored: a modern call is
// cancelled through the request context, and a legacy one continues on purpose.
type sse struct {
	mu sync.Mutex
	w  http.ResponseWriter
	rc *http.ResponseController
}

func openSSE(w http.ResponseWriter) *sse {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	s := &sse{w: w, rc: http.NewResponseController(w)}
	_ = s.rc.Flush()
	return s
}

func (s *sse) send(id string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	event := "data: " + string(data) + "\n\n" // JSON from encoding/json has no newlines
	if id != "" {
		event = "id: " + id + "\n" + event
	}
	_, _ = io.WriteString(s.w, event)
	_ = s.rc.Flush()
}
