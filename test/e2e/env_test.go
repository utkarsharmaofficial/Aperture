// Package e2e tests the assembled gateway over HTTP, with a real OAuth issuer and
// upstream servers of both protocol eras.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/utkarsharmaofficial/aperture/internal/auth"
	"github.com/utkarsharmaofficial/aperture/internal/credentials"
	"github.com/utkarsharmaofficial/aperture/internal/demo"
	"github.com/utkarsharmaofficial/aperture/internal/gateway"
	"github.com/utkarsharmaofficial/aperture/internal/mcp"
	"github.com/utkarsharmaofficial/aperture/internal/pins"
	"github.com/utkarsharmaofficial/aperture/internal/policy"
	"github.com/utkarsharmaofficial/aperture/internal/registry"
	"github.com/utkarsharmaofficial/aperture/internal/server"
	"github.com/utkarsharmaofficial/aperture/internal/store"
)

const (
	resource    = "https://aperture.test/mcp"
	crmToken    = "upstream-secret-token"
	issuerKeyID = "k1"
)

type env struct {
	t         *testing.T
	url       string
	db        store.Store
	svc       *gateway.Service
	crm, docs *demo.Server
	issuer    string
	key       *rsa.PrivateKey
}

type option func(*options)

type options struct {
	db   store.Store
	crm  func(*registry.Server)
	docs string // era of the docs server
}

func newEnv(t *testing.T, opts ...option) *env {
	t.Helper()
	o := options{db: store.NewMemory(), docs: "legacy"}
	for _, f := range opts {
		f(&o)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: o.db, key: key}

	mux := http.NewServeMux()
	issuer := httptest.NewServer(mux)
	t.Cleanup(issuer.Close)
	e.issuer = issuer.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer.URL, "jwks_uri": issuer.URL + "/jwks", "authorization_endpoint": issuer.URL + "/a", "token_endpoint": issuer.URL + "/t",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: issuerKeyID, Algorithm: "RS256", Use: "sig"}}})
	})

	e.crm = &demo.Server{Era: "modern", Token: crmToken, Tools: demo.CRM()}
	e.docs = &demo.Server{Era: o.docs, Tools: demo.Docs()}
	crm, docs := httptest.NewServer(e.crm), httptest.NewServer(e.docs)
	t.Cleanup(crm.Close)
	t.Cleanup(docs.Close)

	e.svc = e.service(crm.URL, docs.URL, o)
	e.url = e.serve(e.svc)
	if err := e.svc.Broker.Put(t.Context(), "crm", credentials.Secret{Header: "Authorization", Value: "Bearer " + crmToken}); err != nil {
		t.Fatal(err)
	}
	return e
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func (e *env) service(crmURL, docsURL string, o options) *gateway.Service {
	e.t.Helper()
	engine, err := policy.New(e.t.Context(), "../../policies")
	if err != nil {
		e.t.Fatal(err)
	}
	keys, _ := credentials.NewLocal(make([]byte, 32))
	svc := &gateway.Service{
		Store: e.db, Policy: engine, Broker: credentials.NewBroker(keys, e.db),
		Pins: &pins.Checker{Store: e.db, Log: discard()}, Log: discard(),
		CatalogTTL: time.Nanosecond, // see upstream changes at once
	}
	crm := registry.Server{Name: "crm", URL: crmURL, Pinning: pins.TrustOnFirstUse, RequiresCredential: true, TimeoutSeconds: 10}
	if o.crm != nil {
		o.crm(&crm)
	}
	svc.SetServers([]registry.Server{crm, {Name: "docs", URL: docsURL, Pinning: pins.TrustOnFirstUse, TimeoutSeconds: 10}})
	return svc
}

// serve starts one gateway replica.
func (e *env) serve(svc *gateway.Service) string {
	e.t.Helper()
	authn, err := auth.New(e.t.Context(), auth.Config{Issuer: e.issuer, Resource: resource, RolesClaim: "realm_access.roles"}, discard())
	if err != nil {
		e.t.Fatal(err)
	}
	srv := httptest.NewServer(server.Handler(svc, authn, []string{"https://app.test"}, discard()))
	e.t.Cleanup(srv.Close)
	return srv.URL
}

// token issues an access token. override replaces individual claims.
func (e *env) token(subject, roles, scope string, override map[string]any) string {
	e.t.Helper()
	claims := map[string]any{
		"iss": e.issuer, "aud": resource, "sub": subject, "azp": "test-client", "scope": scope,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"realm_access": map[string]any{"roles": strings.Fields(roles)},
	}
	maps.Copy(claims, override)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: e.key, KeyID: issuerKeyID}}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		e.t.Fatal(err)
	}
	return raw
}

func (e *env) user(roles string) string { return e.token("user-1", roles, auth.ScopeTools, nil) }

func (e *env) do(ctx context.Context, method, url, token string, headers map[string]string, body any) *http.Response {
	e.t.Helper()
	var raw []byte
	switch b := body.(type) {
	case nil:
	case string:
		raw = []byte(b)
	default:
		raw, _ = json.Marshal(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(raw))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { res.Body.Close() })
	return res
}

type reply struct {
	Status int
	ID     any
	Result map[string]any
	Error  *mcp.Error
}

func decode(t *testing.T, res *http.Response) reply {
	t.Helper()
	raw, _ := io.ReadAll(res.Body)
	r := reply{Status: res.StatusCode}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("status %d, body %q: %v", res.StatusCode, raw, err)
	}
	return r
}

func modernBody(method string, params map[string]any) map[string]any {
	p := map[string]any{"_meta": map[string]any{mcp.MetaVersion: mcp.Version20260728, mcp.MetaCapabilities: map[string]any{}}}
	for k, v := range params {
		if k == "_meta" {
			maps.Copy(p["_meta"].(map[string]any), v.(map[string]any))
			continue
		}
		p[k] = v
	}
	return map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": p}
}

func modernHeaders(method, name string) map[string]string {
	h := map[string]string{mcp.HeaderVersion: mcp.Version20260728, mcp.HeaderMethod: method}
	if name != "" {
		h[mcp.HeaderName] = name
	}
	return h
}

// modern sends a well-formed modern request.
func (e *env) modern(token, method string, params map[string]any) reply {
	e.t.Helper()
	name, _ := params["name"].(string)
	return decode(e.t, e.do(e.t.Context(), http.MethodPost, e.url+"/mcp", token, modernHeaders(method, name), modernBody(method, params)))
}

func (e *env) call(token, tool string, args map[string]any) reply {
	e.t.Helper()
	return e.modern(token, "tools/call", map[string]any{"name": tool, "arguments": args})
}

func (e *env) toolNames(token string) []string {
	e.t.Helper()
	r := e.modern(token, "tools/list", nil)
	var names []string
	for _, tool := range r.Result["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	return names
}

func text(r reply) string {
	if r.Error != nil {
		return "error: " + r.Error.Message
	}
	return r.Result["content"].([]any)[0].(map[string]any)["text"].(string)
}

type sseEvent struct {
	ID, Data string
}

func readEvents(r io.Reader) <-chan sseEvent {
	out := make(chan sseEvent, 100)
	go func() {
		defer close(out)
		sc := bufio.NewScanner(r)
		var ev sseEvent
		seen := false
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "id: "):
				ev.ID, seen = line[4:], true
			case strings.HasPrefix(line, "data: "):
				ev.Data, seen = line[6:], true
			case line == "" && seen:
				out <- ev
				ev, seen = sseEvent{}, false
			}
		}
	}()
	return out
}
