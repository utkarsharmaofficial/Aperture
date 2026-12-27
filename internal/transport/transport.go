// Package transport serves MCP over Streamable HTTP for both protocol eras.
//
// Modern clients (2026-07-28) are served statelessly: every request carries its
// version, and a lost stream means a new request. Legacy clients (2025-11-25 and
// 2025-06-18) get a session, and can resume a broken stream with Last-Event-ID.
package transport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/utkarsharmaofficial/aperture/internal/auth"
	"github.com/utkarsharmaofficial/aperture/internal/gateway"
	"github.com/utkarsharmaofficial/aperture/internal/mcp"
	"github.com/utkarsharmaofficial/aperture/internal/policy"
	"github.com/utkarsharmaofficial/aperture/internal/store"
	"github.com/utkarsharmaofficial/aperture/internal/upstream"
)

const maxBody = 4 << 20

const instructions = "Tools are named server__tool. Results may contain [REDACTED:kind] where sensitive or unsafe text was removed."

// Handler is the MCP endpoint. It must run behind auth.Require.
type Handler struct {
	Service        *gateway.Service
	Store          store.Store
	AllowedOrigins []string
	Log            *slog.Logger

	mu       sync.Mutex
	inFlight map[string]context.CancelFunc // legacy calls by session and request ID
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Protects against DNS rebinding. Clients that are not browsers send no Origin.
	if origin := r.Header.Get("Origin"); origin != "" && !slices.Contains(h.AllowedOrigins, origin) {
		writeError(w, http.StatusForbidden, nil, mcp.Errorf(mcp.CodeInvalidRequest, "origin not allowed"))
		return
	}
	switch r.Method {
	case http.MethodPost:
		h.post(w, r)
	case http.MethodGet:
		h.resume(w, r)
	case http.MethodDelete:
		h.endSession(w, r)
	default:
		w.Header().Set("Allow", "POST, GET, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) post(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		status := http.StatusBadRequest
		if tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeError(w, status, nil, mcp.Errorf(mcp.CodeInvalidRequest, "could not read the request body"))
		return
	}
	msg, rpcErr := mcp.ParseMessage(body)
	if rpcErr != nil {
		writeError(w, http.StatusBadRequest, nil, rpcErr)
		return
	}
	params, err := mcp.DecodeObject(msg.Params)
	if err != nil {
		writeError(w, http.StatusBadRequest, msg.ID, mcp.Errorf(mcp.CodeInvalidParams, "params must be an object"))
		return
	}
	// A request selects its era: modern ones carry a version in _meta or name one
	// that is not legacy. An initialize handshake is always legacy.
	meta, _ := params["_meta"].(map[string]any)
	_, versioned := meta[mcp.MetaVersion]
	header := r.Header.Get(mcp.HeaderVersion)
	if versioned || (msg.Method != "initialize" && header != "" && !slices.Contains(mcp.LegacyVersions, header)) {
		h.modern(w, r, msg, params, meta)
		return
	}
	h.legacy(w, r, msg, params)
}

// modern serves one stateless request.
func (h *Handler) modern(w http.ResponseWriter, r *http.Request, msg *mcp.Message, params, meta map[string]any) {
	if !msg.IsRequest() {
		w.WriteHeader(http.StatusAccepted) // this version defines no client notifications over HTTP
		return
	}
	if e := checkModern(r.Header, msg, params, meta); e != nil {
		writeError(w, http.StatusBadRequest, msg.ID, e)
		return
	}
	caller := auth.Caller(r.Context())
	switch msg.Method {
	case "server/discover":
		writeResult(w, msg.ID, modernResult(map[string]any{
			"supportedVersions": mcp.SupportedVersions(), "capabilities": map[string]any{"tools": map[string]any{}},
			"instructions": instructions, "ttlMs": 3600_000, "cacheScope": "public",
		}))
	case "tools/list":
		// The list depends on the caller's roles, so shared caches must not keep it.
		writeResult(w, msg.ID, modernResult(map[string]any{
			"tools": h.listTools(r.Context(), caller), "ttlMs": 30_000, "cacheScope": "private",
		}))
	case "tools/call":
		call, e := parseCall(params)
		if e != nil {
			writeError(w, http.StatusBadRequest, msg.ID, e)
			return
		}
		call.Caller, call.Headers = caller, r.Header
		var stream *sse
		if call.ProgressToken != nil && accepts(r, "text/event-stream") {
			stream = openSSE(w)
			call.Notify = func(m *mcp.Message) { stream.send("", mustJSON(m)) }
		}
		// r.Context ends when the client disconnects, which cancels the call.
		result, e := h.Service.CallTool(r.Context(), call)
		if e == nil {
			result = modernResult(result)
		}
		if stream != nil {
			stream.send("", mustJSON(response(msg.ID, result, e)))
			return
		}
		if e != nil {
			status := http.StatusOK
			if e.Code == mcp.CodeHeaderMismatch || e.Code == mcp.CodeInvalidParams {
				status = http.StatusBadRequest
			}
			writeError(w, status, msg.ID, e)
			return
		}
		writeResult(w, msg.ID, result)
	default:
		writeError(w, http.StatusNotFound, msg.ID, mcp.Errorf(mcp.CodeMethodNotFound, "method not found: %s", msg.Method))
	}
}

func checkModern(h http.Header, msg *mcp.Message, params, meta map[string]any) *mcp.Error {
	header := h.Get(mcp.HeaderVersion)
	version, ok := meta[mcp.MetaVersion].(string)
	if !ok {
		return mcp.Errorf(mcp.CodeInvalidParams, "_meta must contain %s", mcp.MetaVersion)
	}
	if header != version {
		return mcp.Errorf(mcp.CodeHeaderMismatch, "%s does not match the request body", mcp.HeaderVersion)
	}
	if !slices.Contains(mcp.ModernVersions, version) {
		e := mcp.Errorf(mcp.CodeUnsupportedVersion, "Unsupported protocol version")
		e.Data = mustJSON(map[string]any{"supported": mcp.SupportedVersions(), "requested": version})
		return e
	}
	if _, ok := meta[mcp.MetaCapabilities].(map[string]any); !ok {
		return mcp.Errorf(mcp.CodeInvalidParams, "_meta must contain %s", mcp.MetaCapabilities)
	}
	if h.Get(mcp.HeaderMethod) != msg.Method {
		return mcp.Errorf(mcp.CodeHeaderMismatch, "%s does not match the request body", mcp.HeaderMethod)
	}
	if msg.Method == "tools/call" {
		name, err := mcp.DecodeHeader(h.Get(mcp.HeaderName))
		if err != nil || name == "" || name != params["name"] {
			return mcp.Errorf(mcp.CodeHeaderMismatch, "%s does not match the request body", mcp.HeaderName)
		}
	}
	return nil
}

func modernResult(result map[string]any) map[string]any {
	result["resultType"] = "complete"
	meta, _ := result["_meta"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
		result["_meta"] = meta
	}
	meta[mcp.MetaServerInfo] = upstream.Info
	return result
}

func (h *Handler) listTools(ctx context.Context, caller policy.Subject) []map[string]any {
	tools := h.Service.ListTools(ctx, caller)
	if tools == nil {
		tools = []map[string]any{} // must encode as an array
	}
	return tools
}

func parseCall(params map[string]any) (gateway.Call, *mcp.Error) {
	name, _ := params["name"].(string)
	args, ok := params["arguments"].(map[string]any)
	if name == "" || (!ok && params["arguments"] != nil) {
		return gateway.Call{}, mcp.Errorf(mcp.CodeInvalidParams, "tools/call needs a name and an arguments object")
	}
	if args == nil {
		args = map[string]any{}
	}
	meta, _ := params["_meta"].(map[string]any)
	return gateway.Call{Name: name, Arguments: args, ProgressToken: meta["progressToken"]}, nil
}

func accepts(r *http.Request, kind string) bool {
	for _, v := range r.Header.Values("Accept") {
		if strings.Contains(v, kind) || strings.Contains(v, "*/*") {
			return true
		}
	}
	return false
}

func response(id json.RawMessage, result map[string]any, e *mcp.Error) *mcp.Message {
	m := &mcp.Message{JSONRPC: "2.0", ID: id, Error: e}
	if e == nil {
		m.Result = mustJSON(result)
	}
	return m
}

func writeResult(w http.ResponseWriter, id json.RawMessage, result map[string]any) {
	writeMessage(w, http.StatusOK, response(id, result, nil))
}

func writeError(w http.ResponseWriter, status int, id json.RawMessage, e *mcp.Error) {
	writeMessage(w, status, response(id, nil, e))
}

func writeMessage(w http.ResponseWriter, status int, m *mcp.Message) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(mustJSON(m))
}

func mustJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err) // only values decoded from JSON or built here
	}
	return raw
}
