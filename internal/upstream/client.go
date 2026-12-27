// Package upstream is an MCP client for Streamable HTTP servers of both protocol
// eras. It detects the era once and remembers it.
package upstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/utkarsharmaofficial/aperture/internal/credentials"
	"github.com/utkarsharmaofficial/aperture/internal/mcp"
)

const (
	maxResponse = 16 << 20
	maxPages    = 50
)

// Info identifies the gateway to upstream servers and clients.
var Info = map[string]any{"name": "aperture", "version": "0.1.0"}

// errSessionLost means a legacy server no longer knows our session.
var errSessionLost = errors.New("upstream session expired")

// Client talks to one upstream server.
type Client struct {
	url    string
	http   *http.Client
	secret func(context.Context) (credentials.Secret, error)
	log    *slog.Logger
	nextID atomic.Int64

	mu      sync.Mutex
	version string // negotiated version; empty until connected
	session string // legacy session ID, may be empty
}

// New returns a client. secret supplies the credential for each request.
func New(url string, secret func(context.Context) (credentials.Secret, error), log *slog.Logger) *Client {
	return &Client{
		url: url, secret: secret, log: log,
		http: &http.Client{
			// Following a redirect could hand the credential to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// ListTools returns all tools by name.
func (c *Client) ListTools(ctx context.Context) (map[string]map[string]any, error) {
	tools := map[string]map[string]any{}
	cursor := ""
	for range maxPages {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, "tools/list", params, nil, nil)
		if err != nil {
			return nil, err
		}
		v, err := mcp.DecodeObject(raw)
		if err != nil {
			return nil, fmt.Errorf("tools/list result: %w", err)
		}
		list, _ := v["tools"].([]any)
		for _, item := range list {
			tool, _ := item.(map[string]any)
			name, _ := tool["name"].(string)
			schema, _ := tool["inputSchema"].(map[string]any)
			if name == "" || schema == nil {
				c.log.Warn("ignoring malformed upstream tool", "url", c.url, "tool", name)
				continue
			}
			if _, err := mcp.ParamHeaders(schema, nil); err != nil {
				c.log.Warn("ignoring upstream tool", "url", c.url, "tool", name, "err", err)
				continue
			}
			if _, dup := tools[name]; dup {
				return nil, fmt.Errorf("upstream lists tool %q twice", name)
			}
			tools[name] = tool
		}
		next, _ := v["nextCursor"].(string)
		if next == "" {
			return tools, nil
		}
		cursor = next
	}
	return nil, errors.New("upstream returned too many pages of tools")
}

// CallTool calls a tool. notify receives notifications that arrive before the
// result. A *mcp.Error is an error the server itself returned.
func (c *Client) CallTool(ctx context.Context, tool map[string]any, args map[string]any, progressToken any, notify func(*mcp.Message)) (map[string]any, error) {
	name, _ := tool["name"].(string)
	schema, _ := tool["inputSchema"].(map[string]any)
	headers, err := mcp.ParamHeaders(schema, args)
	if err != nil {
		return nil, err
	}
	params := map[string]any{"name": name, "arguments": args}
	if progressToken != nil {
		params["_meta"] = map[string]any{"progressToken": progressToken}
	}
	raw, err := c.call(ctx, "tools/call", params, headers, notify)
	if err != nil {
		return nil, err
	}
	result, err := mcp.DecodeObject(raw)
	if err != nil {
		return nil, fmt.Errorf("tools/call result: %w", err)
	}
	// We declare no client capabilities, so a server may not ask for input. That
	// also stops it from prompting users through the gateway.
	if t, ok := result["resultType"]; ok && t != "complete" {
		return nil, fmt.Errorf("upstream returned unsupported result type %v", t)
	}
	return result, nil
}

func (c *Client) call(ctx context.Context, method string, params map[string]any, headers map[string]string, notify func(*mcp.Message)) (json.RawMessage, error) {
	version, session, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := c.send(ctx, version, session, method, params, headers, notify)
	if errors.Is(err, errSessionLost) {
		// The server rejected the request without running it, so one retry in a
		// new session is safe even for tools with side effects.
		c.disconnect(session)
		if version, session, err = c.connect(ctx); err != nil {
			return nil, err
		}
		raw, err = c.send(ctx, version, session, method, params, headers, notify)
	}
	return raw, err
}

func (c *Client) disconnect(session string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == session {
		c.version, c.session = "", ""
	}
}

// connect determines the server's era and, for legacy servers, opens a session.
func (c *Client) connect(ctx context.Context) (version, session string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.version != "" {
		return c.version, c.session, nil
	}
	raw, err := c.send(ctx, mcp.LatestModern, "", "server/discover", map[string]any{}, nil, nil)
	if err == nil {
		var d struct {
			SupportedVersions []string `json:"supportedVersions"`
		}
		if json.Unmarshal(raw, &d) == nil && slices.Contains(d.SupportedVersions, mcp.LatestModern) {
			c.version = mcp.LatestModern
			return c.version, "", nil
		}
		if len(d.SupportedVersions) > 0 && !anyLegacy(d.SupportedVersions) {
			return "", "", fmt.Errorf("no common protocol version, upstream supports %v", d.SupportedVersions)
		}
	} else if !fallBack(err) {
		return "", "", err
	}
	return c.initialize(ctx)
}

func anyLegacy(versions []string) bool {
	return slices.ContainsFunc(versions, func(v string) bool { return slices.Contains(mcp.LegacyVersions, v) })
}

// fallBack reports whether a failed probe means the server is legacy. Only a
// recognized modern error or an outage says otherwise.
func fallBack(err error) bool {
	var rpc *mcp.Error
	if errors.As(err, &rpc) {
		switch rpc.Code {
		case mcp.CodeUnsupportedVersion:
			var d struct {
				Supported []string `json:"supported"`
			}
			return json.Unmarshal(rpc.Data, &d) == nil && anyLegacy(d.Supported)
		case mcp.CodeHeaderMismatch, mcp.CodeMissingCapability:
			return false
		}
		return true
	}
	var status *StatusError
	return errors.As(err, &status) && status.Code >= 400 && status.Code < 500 &&
		status.Code != http.StatusUnauthorized && status.Code != http.StatusForbidden && status.Code != http.StatusTooManyRequests
}

func (c *Client) initialize(ctx context.Context) (string, string, error) {
	body := c.request("initialize", map[string]any{
		"protocolVersion": mcp.LatestLegacy, "capabilities": map[string]any{}, "clientInfo": Info,
	})
	res, err := c.post(ctx, body, nil)
	if err != nil {
		return "", "", fmt.Errorf("initialize: %w", err)
	}
	defer res.Body.Close()
	raw, err := readResponse(res, nil)
	if err != nil {
		return "", "", fmt.Errorf("initialize: %w", err)
	}
	var r struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", "", fmt.Errorf("initialize result: %w", err)
	}
	if !slices.Contains(mcp.LegacyVersions, r.ProtocolVersion) {
		return "", "", fmt.Errorf("upstream chose unsupported protocol version %q", r.ProtocolVersion)
	}
	session := res.Header.Get(mcp.HeaderSession)
	headers := http.Header{mcp.HeaderVersion: {r.ProtocolVersion}}
	if session != "" {
		headers.Set(mcp.HeaderSession, session)
	}
	note, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	ack, err := c.post(ctx, note, headers)
	if err != nil {
		return "", "", fmt.Errorf("initialized: %w", err)
	}
	ack.Body.Close()
	c.version, c.session = r.ProtocolVersion, session
	return c.version, c.session, nil
}

func (c *Client) request(method string, params map[string]any) []byte {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.nextID.Add(1), "method": method, "params": params})
	if err != nil {
		panic(err) // params are built from decoded JSON
	}
	return body
}

func (c *Client) send(ctx context.Context, version, session, method string, params map[string]any, extra map[string]string, notify func(*mcp.Message)) (json.RawMessage, error) {
	h := http.Header{}
	h.Set(mcp.HeaderVersion, version)
	if slices.Contains(mcp.ModernVersions, version) {
		meta, _ := params["_meta"].(map[string]any)
		if meta == nil {
			meta = map[string]any{}
			params["_meta"] = meta
		}
		meta[mcp.MetaVersion] = version
		meta[mcp.MetaClientInfo] = Info
		meta[mcp.MetaCapabilities] = map[string]any{}
		h.Set(mcp.HeaderMethod, method)
		if name, ok := params["name"].(string); ok {
			h.Set(mcp.HeaderName, mcp.EncodeHeader(name))
		}
		for k, v := range extra {
			h.Set(k, mcp.EncodeHeader(v))
		}
	} else if session != "" {
		h.Set(mcp.HeaderSession, session)
	}
	res, err := c.post(ctx, c.request(method, params), h)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound && session != "" {
		return nil, errSessionLost
	}
	return readResponse(res, notify)
}

func (c *Client) post(ctx context.Context, body []byte, headers http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	secret, err := c.secret(ctx)
	if err != nil {
		return nil, err
	}
	secret.Apply(req.Header)
	return c.http.Do(req)
}

// StatusError is an HTTP failure without a JSON-RPC error in the body. It leaves
// out the body, which is untrusted.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("upstream returned HTTP %d", e.Code) }

func readResponse(res *http.Response, notify func(*mcp.Message)) (json.RawMessage, error) {
	body := io.LimitReader(res.Body, maxResponse+1)
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	ok := res.StatusCode >= 200 && res.StatusCode < 300
	if ok && kind == "text/event-stream" {
		return readStream(body, notify)
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxResponse {
		return nil, errors.New("upstream response is too large")
	}
	var m mcp.Message
	if err := json.Unmarshal(raw, &m); err != nil || (m.Result == nil && m.Error == nil) {
		if !ok {
			return nil, &StatusError{res.StatusCode}
		}
		return nil, errors.New("upstream sent an invalid JSON-RPC response")
	}
	return finish(&m)
}

func finish(m *mcp.Message) (json.RawMessage, error) {
	if m.Error != nil {
		return nil, m.Error
	}
	return m.Result, nil
}

// readStream reads server-sent events until the response arrives.
func readStream(r io.Reader, notify func(*mcp.Message)) (json.RawMessage, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, maxResponse)
	var data strings.Builder
	for sc.Scan() {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(v, " "))
			continue
		}
		if line != "" || data.Len() == 0 {
			continue // another field, a comment, or an event without data
		}
		var m mcp.Message
		err := json.Unmarshal([]byte(data.String()), &m)
		data.Reset()
		switch {
		case err != nil:
			return nil, errors.New("upstream sent an invalid event")
		case m.Method == "":
			return finish(&m)
		case len(m.ID) == 0 && notify != nil:
			notify(&m)
		}
		// Requests from the server are ignored, as we declared no capabilities.
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("upstream closed the stream before responding")
}
