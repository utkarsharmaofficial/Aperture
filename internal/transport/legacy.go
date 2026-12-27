package transport

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/utkarsharmaofficial/aperture/internal/auth"
	"github.com/utkarsharmaofficial/aperture/internal/mcp"
	"github.com/utkarsharmaofficial/aperture/internal/store"
	"github.com/utkarsharmaofficial/aperture/internal/upstream"
)

const (
	pollInterval = 200 * time.Millisecond
	// resumeLimit is a little longer than the longest allowed upstream timeout.
	resumeLimit = 6 * time.Minute
)

// legacy serves clients that use the initialize handshake.
func (h *Handler) legacy(w http.ResponseWriter, r *http.Request, msg *mcp.Message, params map[string]any) {
	if msg.Method == "initialize" && msg.IsRequest() {
		h.initialize(w, r, msg, params)
		return
	}
	session, ok := h.session(w, r, msg.ID)
	if !ok {
		return
	}
	if !msg.IsRequest() {
		if msg.Method == "notifications/cancelled" {
			id, _ := json.Marshal(params["requestId"])
			h.cancel(session.ID, id)
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch msg.Method {
	case "ping":
		writeResult(w, msg.ID, map[string]any{})
	case "tools/list":
		writeResult(w, msg.ID, map[string]any{"tools": h.listTools(r.Context(), auth.Caller(r.Context()))})
	case "tools/call":
		h.legacyCall(w, r, msg, params, session)
	default:
		writeError(w, http.StatusOK, msg.ID, mcp.Errorf(mcp.CodeMethodNotFound, "method not found: %s", msg.Method))
	}
}

func (h *Handler) initialize(w http.ResponseWriter, r *http.Request, msg *mcp.Message, params map[string]any) {
	requested, _ := params["protocolVersion"].(string)
	if requested == "" {
		writeError(w, http.StatusBadRequest, msg.ID, mcp.Errorf(mcp.CodeInvalidParams, "protocolVersion is required"))
		return
	}
	// For an unknown version the server offers its own, and the client decides.
	version := mcp.LatestLegacy
	if slices.Contains(mcp.LegacyVersions, requested) {
		version = requested
	}
	id := rand.Text()
	s := store.Session{ID: hashSession(id), Subject: auth.Caller(r.Context()).ID, Version: version}
	if err := h.Store.CreateSession(r.Context(), s); err != nil {
		h.Log.Error("create session failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, msg.ID, mcp.Errorf(mcp.CodeInternal, "could not create a session"))
		return
	}
	w.Header().Set(mcp.HeaderSession, id)
	writeResult(w, msg.ID, map[string]any{
		"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}},
		"serverInfo": upstream.Info, "instructions": instructions,
	})
}

// hashSession keeps usable session IDs out of the database.
func hashSession(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// session loads the caller's session, or writes an error and returns false.
func (h *Handler) session(w http.ResponseWriter, r *http.Request, id json.RawMessage) (store.Session, bool) {
	raw := r.Header.Get(mcp.HeaderSession)
	if raw == "" {
		writeError(w, http.StatusBadRequest, id, mcp.Errorf(mcp.CodeInvalidRequest,
			"missing %s; supported protocol versions: %s", mcp.HeaderSession, strings.Join(mcp.SupportedVersions(), ", ")))
		return store.Session{}, false
	}
	s, err := h.Store.Session(r.Context(), hashSession(raw))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		h.Log.Error("load session failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, id, mcp.Errorf(mcp.CodeInternal, "could not load the session"))
		return store.Session{}, false
	}
	// A session ID is not a credential. A stolen one is useless without a token of
	// the same user, and the answer does not reveal that it exists.
	if err != nil || s.Subject != auth.Caller(r.Context()).ID {
		writeError(w, http.StatusNotFound, id, mcp.Errorf(mcp.CodeInvalidRequest, "unknown session"))
		return store.Session{}, false
	}
	if v := r.Header.Get(mcp.HeaderVersion); v != "" && v != s.Version {
		writeError(w, http.StatusBadRequest, id, mcp.Errorf(mcp.CodeInvalidRequest, "this session uses protocol version %s", s.Version))
		return store.Session{}, false
	}
	return s, true
}

func (h *Handler) legacyCall(w http.ResponseWriter, r *http.Request, msg *mcp.Message, params map[string]any, session store.Session) {
	call, e := parseCall(params)
	if e != nil {
		writeError(w, http.StatusOK, msg.ID, e)
		return
	}
	call.Caller = auth.Caller(r.Context())

	// A lost connection does not cancel a legacy call. The handler keeps running,
	// and the client collects the result by resuming the stream.
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	defer cancel()
	key := session.ID + " " + string(msg.ID)
	h.mu.Lock()
	if h.inFlight == nil {
		h.inFlight = map[string]context.CancelFunc{}
	}
	if _, busy := h.inFlight[key]; busy {
		h.mu.Unlock()
		writeError(w, http.StatusBadRequest, msg.ID, mcp.Errorf(mcp.CodeInvalidRequest, "request id is already in use"))
		return
	}
	h.inFlight[key] = cancel
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.inFlight, key)
		h.mu.Unlock()
	}()

	if !accepts(r, "text/event-stream") {
		result, e := h.Service.CallTool(ctx, call)
		writeMessage(w, http.StatusOK, response(msg.ID, result, e))
		return
	}

	// Every event is stored before it is sent, so whatever the client has seen can
	// be continued from, on any replica.
	stream, seq := rand.Text(), int64(0)
	if err := h.Store.AppendEvent(ctx, session.ID, stream, store.Event{}); err != nil {
		h.Log.Error("open stream failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, msg.ID, mcp.Errorf(mcp.CodeInternal, "could not open a stream"))
		return
	}
	out := openSSE(w)
	if session.Version >= mcp.Version20251125 {
		out.send(stream+".0", nil) // gives the client an ID to resume from right away
	}
	emit := func(m *mcp.Message, final bool) {
		seq++
		data := mustJSON(m)
		if err := h.Store.AppendEvent(context.WithoutCancel(ctx), session.ID, stream, store.Event{Seq: seq, Data: data, Final: final}); err != nil {
			h.Log.Error("store event failed", "err", err)
		}
		out.send(stream+"."+strconv.FormatInt(seq, 10), data)
	}
	call.Notify = func(m *mcp.Message) { emit(m, false) }
	result, e := h.Service.CallTool(ctx, call)
	emit(response(msg.ID, result, e), true)
}

func (h *Handler) cancel(session string, id json.RawMessage) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cancel, ok := h.inFlight[session+" "+string(id)]; ok {
		cancel()
	}
}

// resume continues a stream after Last-Event-ID, following it if the call is
// still running, possibly on another replica.
func (h *Handler) resume(w http.ResponseWriter, r *http.Request) {
	last := r.Header.Get("Last-Event-ID")
	if last == "" {
		// The gateway has no messages outside of calls, so it offers no such stream.
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	session, ok := h.session(w, r, nil)
	if !ok {
		return
	}
	stream, seqText, _ := strings.Cut(last, ".")
	seq, err := strconv.ParseInt(seqText, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, nil, mcp.Errorf(mcp.CodeInvalidRequest, "invalid Last-Event-ID"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), resumeLimit)
	defer cancel()
	events, err := h.Store.EventsAfter(ctx, session.ID, stream, seq)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, nil, mcp.Errorf(mcp.CodeInvalidRequest, "unknown or expired stream"))
		return
	}
	if err != nil {
		h.Log.Error("load events failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, nil, mcp.Errorf(mcp.CodeInternal, "could not load the stream"))
		return
	}
	out := openSSE(w)
	for tick := time.NewTicker(pollInterval); ; {
		for _, e := range events {
			seq = e.Seq
			out.send(stream+"."+strconv.FormatInt(seq, 10), e.Data)
			if e.Final {
				tick.Stop()
				return
			}
		}
		select {
		case <-ctx.Done():
			tick.Stop()
			return
		case <-tick.C:
		}
		if events, err = h.Store.EventsAfter(ctx, session.ID, stream, seq); err != nil {
			tick.Stop()
			return
		}
	}
}

func (h *Handler) endSession(w http.ResponseWriter, r *http.Request) {
	session, ok := h.session(w, r, nil)
	if !ok {
		return
	}
	if err := h.Store.DeleteSession(r.Context(), session.ID); err != nil {
		h.Log.Error("delete session failed", "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
