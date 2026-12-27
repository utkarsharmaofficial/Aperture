// Package gateway applies every control to a tool call: pinning, policy, audit,
// credentials and scanning. It knows nothing about HTTP or protocol versions.
package gateway

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/utkarsharmaofficial/aperture/internal/credentials"
	"github.com/utkarsharmaofficial/aperture/internal/mcp"
	"github.com/utkarsharmaofficial/aperture/internal/pins"
	"github.com/utkarsharmaofficial/aperture/internal/policy"
	"github.com/utkarsharmaofficial/aperture/internal/registry"
	"github.com/utkarsharmaofficial/aperture/internal/scan"
	"github.com/utkarsharmaofficial/aperture/internal/store"
	"github.com/utkarsharmaofficial/aperture/internal/upstream"
)

const (
	separator         = "__"
	defaultCatalogTTL = 30 * time.Second
	// MetaRedactions reports to the client what was removed from a result.
	MetaRedactions = "in.utkarsharmaofficial.aperture/redactions"
)

// Service is the governed view of all upstream servers.
type Service struct {
	Store  store.Store
	Policy *policy.Engine
	Broker *credentials.Broker
	Pins   *pins.Checker
	Log    *slog.Logger
	// CatalogTTL bounds how long a changed tool definition can go unnoticed. Zero
	// means 30 seconds.
	CatalogTTL time.Duration

	mu      sync.RWMutex
	servers map[string]*server
}

type server struct {
	cfg    registry.Server
	ttl    time.Duration
	client *upstream.Client

	mu      sync.Mutex
	tools   map[string]map[string]any
	fetched time.Time
}

// SetServers replaces the upstream servers. Unchanged ones keep their connection.
func (s *Service) SetServers(list []registry.Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]*server, len(list))
	for _, cfg := range list {
		if old, ok := s.servers[cfg.Name]; ok && old.cfg == cfg {
			next[cfg.Name] = old
			continue
		}
		next[cfg.Name] = &server{cfg: cfg, ttl: cmp.Or(s.CatalogTTL, defaultCatalogTTL), client: upstream.New(cfg.URL, s.secretFor(cfg), s.Log)}
	}
	s.servers = next
}

// Servers returns the configured servers by name.
func (s *Service) Servers() []registry.Server {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []registry.Server{}
	for _, srv := range s.servers {
		out = append(out, srv.cfg)
	}
	slices.SortFunc(out, func(a, b registry.Server) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func (s *Service) secretFor(cfg registry.Server) func(context.Context) (credentials.Secret, error) {
	return func(ctx context.Context) (credentials.Secret, error) {
		secret, err := s.Broker.Get(ctx, cfg.Name)
		if errors.Is(err, store.ErrNotFound) && !cfg.RequiresCredential {
			return credentials.Secret{}, nil
		}
		return secret, err
	}
}

// catalog returns the server's tools, at most srv.ttl old. It never falls back
// to an older list, because then a changed definition could go unnoticed.
func (srv *server) catalog(ctx context.Context) (map[string]map[string]any, error) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.tools != nil && time.Since(srv.fetched) < srv.ttl {
		return srv.tools, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tools, err := srv.client.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	srv.tools, srv.fetched = tools, time.Now()
	return tools, nil
}

func annotations(tool map[string]any) map[string]any {
	a, _ := tool["annotations"].(map[string]any)
	if a == nil {
		a = map[string]any{}
	}
	return a
}

// ListTools returns the approved tools that caller may use, sorted by name. A
// server that is down is left out instead of failing the whole list.
func (s *Service) ListTools(ctx context.Context, caller policy.Subject) []map[string]any {
	s.mu.RLock()
	servers := slices.Collect(maps.Values(s.servers))
	s.mu.RUnlock()

	results := make([][]map[string]any, len(servers))
	var wg sync.WaitGroup
	for i, srv := range servers {
		wg.Go(func() {
			tools, err := s.listServer(ctx, caller, srv)
			if err != nil {
				s.Log.Warn("leaving out upstream server", "server", srv.cfg.Name, "err", err)
				return
			}
			results[i] = tools
		})
	}
	wg.Wait()
	out := slices.Concat(results...)
	slices.SortFunc(out, func(a, b map[string]any) int { return cmp.Compare(a["name"].(string), b["name"].(string)) })
	return out
}

func (s *Service) listServer(ctx context.Context, caller policy.Subject, srv *server) ([]map[string]any, error) {
	tools, err := srv.catalog(ctx)
	if err != nil {
		return nil, err
	}
	approved, err := s.Pins.Approved(ctx, srv.cfg.Name, srv.cfg.Pinning, tools)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for name, tool := range tools {
		if !approved[name] {
			continue
		}
		d, err := s.Policy.Decide(ctx, policy.Input{
			Subject: caller, Phase: "list", Resource: srv.cfg.Name + "/" + name,
			Server: srv.cfg.Name, Tool: name, Annotations: annotations(tool),
		})
		if err != nil {
			return nil, err
		}
		if !d.Allow {
			continue
		}
		exposed := maps.Clone(tool)
		exposed["name"] = srv.cfg.Name + separator + name
		delete(exposed, "_meta") // not covered by the pin
		out = append(out, exposed)
	}
	return out, nil
}

// Call is a tools/call request.
type Call struct {
	Caller        policy.Subject
	Name          string
	Arguments     map[string]any
	ProgressToken any
	// Headers, if set, must carry the Mcp-Param-* headers the tool requires.
	Headers http.Header
	// Notify receives scanned progress notifications.
	Notify func(*mcp.Message)
}

// CallTool runs a tool after every check has passed.
func (s *Service) CallTool(ctx context.Context, c Call) (map[string]any, *mcp.Error) {
	serverName, toolName, _ := strings.Cut(c.Name, separator)
	s.mu.RLock()
	srv := s.servers[serverName]
	s.mu.RUnlock()
	if srv == nil {
		return nil, mcp.Errorf(mcp.CodeInvalidParams, "unknown tool %q", c.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(srv.cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	tools, err := srv.catalog(ctx)
	if err != nil {
		s.Log.Error("upstream unavailable", "server", serverName, "err", err)
		return nil, mcp.Errorf(mcp.CodeUpstream, "server %q is unavailable", serverName)
	}
	tool := tools[toolName]
	if tool == nil {
		return nil, mcp.Errorf(mcp.CodeInvalidParams, "unknown tool %q", c.Name)
	}

	record := store.Audit{
		Subject: c.Caller.ID, ClientID: c.Caller.ClientID, Action: "tools/call",
		Server: serverName, Tool: toolName, ArgsSHA256: hash(c.Arguments),
	}
	deny := func(code int, reason string) (map[string]any, *mcp.Error) {
		record.Decision, record.Reason = "deny", reason
		if _, err := s.Store.AppendAudit(ctx, record); err != nil {
			s.Log.Error("audit write failed", "err", err)
		}
		return nil, mcp.Errorf(code, "%s: %s", c.Name, reason)
	}

	// Pins are read from the store on every call, so an approval or a quarantine
	// on one replica applies to all of them at once.
	approved, err := s.Pins.Approved(ctx, serverName, srv.cfg.Pinning, tools)
	if err != nil {
		return nil, s.internal("check pins", err)
	}
	if !approved[toolName] {
		return deny(mcp.CodeQuarantined, "the tool definition is awaiting review")
	}
	if c.Headers != nil {
		if err := checkParamHeaders(tool, c.Arguments, c.Headers); err != nil {
			return nil, mcp.Errorf(mcp.CodeHeaderMismatch, "%v", err)
		}
	}
	decision, err := s.Policy.Decide(ctx, policy.Input{
		Subject: c.Caller, Phase: "call", Resource: serverName + "/" + toolName,
		Server: serverName, Tool: toolName, Annotations: annotations(tool), Arguments: c.Arguments,
	})
	if err != nil {
		s.Log.Error("policy evaluation failed, denying", "err", err)
		return deny(mcp.CodeDenied, "policy evaluation failed")
	}
	if !decision.Allow {
		return deny(mcp.CodeDenied, decision.Reason)
	}

	// The record is written before the call. If that fails there is no call, so
	// nothing runs unaudited.
	record.Decision, record.Reason = "allow", decision.Reason
	auditID, err := s.Store.AppendAudit(ctx, record)
	if err != nil {
		return nil, s.internal("write audit record", err)
	}
	start := time.Now()
	report := scan.Report{}
	outcome := "error"
	defer func() {
		// The client may be gone by now; the outcome still has to be recorded.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.Store.FinishAudit(ctx, auditID, outcome, report, time.Since(start)); err != nil {
			s.Log.Error("audit update failed", "id", auditID, "err", err)
		}
	}()

	secret, err := s.secretFor(srv.cfg)(ctx)
	if err != nil {
		s.Log.Error("credential unavailable", "server", serverName, "err", err)
		return nil, mcp.Errorf(mcp.CodeUpstream, "no usable credential for server %q", serverName)
	}
	cleaned, sent := scan.Arguments(c.Arguments, srv.cfg.RedactArguments)
	merge(report, "argument:", sent)

	notify := func(m *mcp.Message) {
		if c.Notify == nil || m.Method != "notifications/progress" {
			return
		}
		params, err := mcp.DecodeObject(m.Params)
		if err != nil {
			return
		}
		clean, found := scan.Output(params, secret.Token())
		merge(report, "", found)
		// The token must match the request, so scanning must not alter it.
		clean.(map[string]any)["progressToken"] = c.ProgressToken
		raw, err := json.Marshal(clean)
		if err != nil {
			return
		}
		c.Notify(&mcp.Message{JSONRPC: "2.0", Method: m.Method, Params: raw})
	}
	result, err := srv.client.CallTool(ctx, tool, cleaned.(map[string]any), c.ProgressToken, notify)
	var rpc *mcp.Error
	switch {
	case errors.As(err, &rpc):
		// Error text reaches the model just like a result does.
		msg, found := scan.Output(rpc.Message, secret.Token())
		merge(report, "", found)
		return nil, mcp.Errorf(mcp.CodeUpstream, "%s failed: %v", c.Name, msg)
	case err != nil:
		s.Log.Error("upstream call failed", "server", serverName, "tool", toolName, "err", err)
		return nil, mcp.Errorf(mcp.CodeUpstream, "%s: the upstream server failed", c.Name)
	}

	delete(result, "_meta")
	clean, found := scan.Output(result, secret.Token())
	merge(report, "", found)
	out := clean.(map[string]any)
	if len(report) > 0 {
		out["_meta"] = map[string]any{MetaRedactions: maps.Clone(report)}
	}
	outcome = "ok"
	if out["isError"] == true {
		outcome = "tool_error"
	}
	return out, nil
}

func (s *Service) internal(what string, err error) *mcp.Error {
	s.Log.Error(what+" failed", "err", err)
	return mcp.Errorf(mcp.CodeInternal, "internal error")
}

func merge(into scan.Report, prefix string, from scan.Report) {
	for k, n := range from {
		into[prefix+k] += n
	}
}

// hash identifies arguments in the audit log without storing them.
func hash(args map[string]any) string {
	raw, err := json.Marshal(args)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func checkParamHeaders(tool, args map[string]any, h http.Header) error {
	schema, _ := tool["inputSchema"].(map[string]any)
	want, err := mcp.ParamHeaders(schema, args)
	if err != nil {
		return err
	}
	for name, value := range want {
		got, err := mcp.DecodeHeader(h.Get(name))
		if err != nil || got != value {
			return fmt.Errorf("header %s does not match the request body", name)
		}
	}
	for name := range h {
		if strings.HasPrefix(name, mcp.HeaderParamPrefix) && !slices.ContainsFunc(slices.Collect(maps.Keys(want)), func(k string) bool {
			return strings.EqualFold(k, name)
		}) {
			return fmt.Errorf("header %s has no matching argument", name)
		}
	}
	return nil
}
