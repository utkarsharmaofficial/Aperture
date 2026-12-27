// Package server assembles the gateway's HTTP routes.
package server

import (
	"log/slog"
	"net/http"

	"github.com/utkarsharmaofficial/aperture/internal/admin"
	"github.com/utkarsharmaofficial/aperture/internal/auth"
	"github.com/utkarsharmaofficial/aperture/internal/gateway"
	"github.com/utkarsharmaofficial/aperture/internal/transport"
)

// Handler returns all routes: the MCP endpoint, OAuth metadata, the admin API and
// health checks.
func Handler(svc *gateway.Service, authn *auth.Authenticator, origins []string, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	authn.RegisterMetadata(mux)
	mux.Handle("/mcp", authn.Require(auth.ScopeTools, &transport.Handler{Service: svc, Store: svc.Store, AllowedOrigins: origins, Log: log}))
	mux.Handle("/admin/", authn.Require(auth.ScopeAdmin, (&admin.API{Service: svc, Store: svc.Store, Broker: svc.Broker, Log: log}).Handler()))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := svc.Store.Ping(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}
