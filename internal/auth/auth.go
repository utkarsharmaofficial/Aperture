// Package auth makes the gateway an OAuth 2.1 resource server.
//
// It accepts only tokens issued for this gateway (RFC 8707 audience). Together
// with the credential broker that rules out token passthrough in both directions:
// a token for another service does not work here, and the caller's token is never
// sent upstream.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/utkarsharmaofficial/aperture/internal/policy"
)

// Scopes the gateway knows.
const (
	ScopeTools = "mcp:tools"
	ScopeAdmin = "aperture:admin"
)

const metadataPath = "/.well-known/oauth-protected-resource"

// Config describes the authorization server and this resource.
type Config struct {
	Issuer     string
	JWKSURL    string // optional; skips discovery
	Resource   string // canonical URL of the MCP endpoint, and required audience
	RolesClaim string // dotted path, such as "realm_access.roles"
}

// Authenticator verifies access tokens.
type Authenticator struct {
	cfg         Config
	verifier    *oidc.IDTokenVerifier
	metadataURL string
	path        string // path of the resource, such as "/mcp"
	log         *slog.Logger
}

// New returns an Authenticator. It fetches the issuer's metadata unless JWKSURL
// is set.
func New(ctx context.Context, cfg Config, log *slog.Logger) (*Authenticator, error) {
	u, err := url.Parse(cfg.Resource)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid resource url %q", cfg.Resource)
	}
	a := &Authenticator{cfg: cfg, path: u.Path, log: log, metadataURL: u.Scheme + "://" + u.Host + metadataPath + u.Path}
	oc := &oidc.Config{ClientID: cfg.Resource, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256, oidc.PS256, oidc.EdDSA}}
	if cfg.JWKSURL != "" {
		a.verifier = oidc.NewVerifier(cfg.Issuer, oidc.NewRemoteKeySet(context.WithoutCancel(ctx), cfg.JWKSURL), oc)
		return a, nil
	}
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discover issuer: %w", err)
	}
	a.verifier = provider.Verifier(oc)
	return a, nil
}

type ctxKey struct{}

// Caller returns the authenticated caller of a request behind Require.
func Caller(ctx context.Context) policy.Subject {
	s, _ := ctx.Value(ctxKey{}).(policy.Subject)
	return s
}

// Require lets requests through that carry a valid token with scope.
func (a *Authenticator) Require(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || token == "" {
			a.challenge(w, http.StatusUnauthorized, "", scope)
			return
		}
		subject, err := a.verify(r.Context(), token)
		if err != nil {
			a.log.Info("rejected access token", "err", err)
			a.challenge(w, http.StatusUnauthorized, "invalid_token", scope)
			return
		}
		if !slices.Contains(subject.Scopes, scope) {
			a.challenge(w, http.StatusForbidden, "insufficient_scope", scope)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, subject)))
	})
}

func (a *Authenticator) verify(ctx context.Context, raw string) (policy.Subject, error) {
	token, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		return policy.Subject{}, err
	}
	var claims map[string]any
	if err := token.Claims(&claims); err != nil {
		return policy.Subject{}, err
	}
	if token.Subject == "" {
		return policy.Subject{}, errors.New("token has no subject")
	}
	s := policy.Subject{ID: token.Subject, Roles: stringList(lookup(claims, a.cfg.RolesClaim)), Scopes: stringList(claims["scope"])}
	if len(s.Scopes) == 0 {
		s.Scopes = stringList(claims["scp"])
	}
	for _, claim := range []string{"client_id", "azp"} {
		if id, ok := claims[claim].(string); ok {
			s.ClientID = id
			break
		}
	}
	return s, nil
}

func lookup(claims map[string]any, path string) any {
	var v any = claims
	for _, key := range strings.Split(path, ".") {
		m, _ := v.(map[string]any)
		v = m[key]
	}
	return v
}

// stringList accepts a JSON array or a space-separated string.
func stringList(v any) []string {
	out := []string{}
	switch v := v.(type) {
	case string:
		out = append(out, strings.Fields(v)...)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func (a *Authenticator) challenge(w http.ResponseWriter, status int, code, scope string) {
	h := fmt.Sprintf("Bearer resource_metadata=%q, scope=%q", a.metadataURL, scope)
	if code != "" {
		h += fmt.Sprintf(", error=%q", code)
	}
	w.Header().Set("WWW-Authenticate", h)
	http.Error(w, http.StatusText(status), status)
}

// RegisterMetadata serves the protected resource metadata (RFC 9728), which tells
// clients where to get a token.
func (a *Authenticator) RegisterMetadata(mux *http.ServeMux) {
	serve := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource": a.cfg.Resource, "authorization_servers": []string{a.cfg.Issuer},
			"scopes_supported": []string{ScopeTools}, "bearer_methods_supported": []string{"header"},
		})
	}
	mux.HandleFunc("GET "+metadataPath, serve)
	if a.path != "" && a.path != "/" {
		mux.HandleFunc("GET "+metadataPath+a.path, serve)
	}
}
