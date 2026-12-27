// Package admin is the operator-facing API: review tool definitions, manage
// credentials, read the audit log. Callers need the aperture:admin scope.
package admin

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"

	"github.com/utkarsharmaofficial/aperture/internal/auth"
	"github.com/utkarsharmaofficial/aperture/internal/credentials"
	"github.com/utkarsharmaofficial/aperture/internal/gateway"
	"github.com/utkarsharmaofficial/aperture/internal/registry"
	"github.com/utkarsharmaofficial/aperture/internal/store"
)

// API serves /admin/.
type API struct {
	Service *gateway.Service
	Store   store.Store
	Broker  *credentials.Broker
	Log     *slog.Logger
}

// Handler returns the routes. It must run behind auth.Require.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/servers", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, a.Service.Servers()) })
	mux.HandleFunc("GET /admin/pins", a.pins)
	mux.HandleFunc("POST /admin/pins/{server}/{tool}/approve", a.approve)
	mux.HandleFunc("PUT /admin/credentials/{server}", a.putCredential)
	mux.HandleFunc("DELETE /admin/credentials/{server}", a.deleteCredential)
	mux.HandleFunc("GET /admin/audit", a.audit)
	return mux
}

func (a *API) pins(w http.ResponseWriter, r *http.Request) {
	pins, err := a.Store.Pins(r.Context(), r.URL.Query().Get("server"))
	if err != nil {
		a.fail(w, err)
		return
	}
	if status := r.URL.Query().Get("status"); status != "" {
		pins = slices.DeleteFunc(pins, func(p store.Pin) bool { return string(p.Status) != status })
	}
	writeJSON(w, http.StatusOK, pins)
}

// approve takes the digest the reviewer has seen. If the definition changed again
// in the meantime, the approval fails.
func (a *API) approve(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Digest string `json:"digest"`
	}
	if !read(w, r, &body) {
		return
	}
	server, tool := r.PathValue("server"), r.PathValue("tool")
	if !a.record(w, r, "pin/approve", server, tool, body.Digest) {
		return
	}
	err := a.Store.ApprovePin(r.Context(), server, tool, body.Digest, auth.Caller(r.Context()).ID)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "no such tool, or the digest is not the current one", http.StatusConflict)
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) putCredential(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Header string `json:"header"` // default "Authorization"
		Value  string `json:"value"`  // for Authorization including the scheme
	}
	if !read(w, r, &body) {
		return
	}
	if body.Header == "" {
		body.Header = "Authorization"
	}
	server := r.PathValue("server")
	if !slices.ContainsFunc(a.Service.Servers(), func(s registry.Server) bool { return s.Name == server }) {
		http.Error(w, "unknown server", http.StatusNotFound)
		return
	}
	if !a.record(w, r, "credential/put", server, "", "") {
		return
	}
	if err := a.Broker.Put(r.Context(), server, credentials.Secret{Header: body.Header, Value: body.Value}); err != nil {
		a.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deleteCredential(w http.ResponseWriter, r *http.Request) {
	server := r.PathValue("server")
	if !a.record(w, r, "credential/delete", server, "", "") {
		return
	}
	if err := a.Broker.Delete(r.Context(), server); err != nil {
		a.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) audit(w http.ResponseWriter, r *http.Request) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 || limit > 1000 {
		limit = 100
	}
	entries, err := a.Store.Audits(r.Context(), limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

// record audits an admin action before it happens. Without a record the action
// does not run.
func (a *API) record(w http.ResponseWriter, r *http.Request, action, server, tool, reason string) bool {
	c := auth.Caller(r.Context())
	_, err := a.Store.AppendAudit(r.Context(), store.Audit{
		Subject: c.ID, ClientID: c.ClientID, Action: action, Server: server, Tool: tool, Decision: "allow", Reason: reason,
	})
	if err != nil {
		a.fail(w, err)
	}
	return err == nil
}

func (a *API) fail(w http.ResponseWriter, err error) {
	a.Log.Error("admin request failed", "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
