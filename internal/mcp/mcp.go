// Package mcp holds the parts of the Model Context Protocol wire format that the
// gateway's server side and its upstream client share.
package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Protocol versions. Modern versions are stateless and carry their version in
// every request. Legacy versions open a session with an initialize handshake.
const (
	Version20260728 = "2026-07-28"
	Version20251125 = "2025-11-25"
	Version20250618 = "2025-06-18"

	LatestModern = Version20260728
	LatestLegacy = Version20251125
)

// Supported protocol versions, newest first.
var (
	ModernVersions = []string{Version20260728}
	LegacyVersions = []string{Version20251125, Version20250618}
)

// SupportedVersions returns every version the gateway speaks.
func SupportedVersions() []string { return slices.Concat(ModernVersions, LegacyVersions) }

// HTTP headers.
const (
	HeaderVersion     = "MCP-Protocol-Version"
	HeaderSession     = "Mcp-Session-Id"
	HeaderMethod      = "Mcp-Method"
	HeaderName        = "Mcp-Name"
	HeaderParamPrefix = "Mcp-Param-"
)

// Reserved _meta keys.
const (
	MetaVersion      = "io.modelcontextprotocol/protocolVersion"
	MetaClientInfo   = "io.modelcontextprotocol/clientInfo"
	MetaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	MetaServerInfo   = "io.modelcontextprotocol/serverInfo"
)

// JSON-RPC and MCP error codes.
const (
	CodeParse              = -32700
	CodeInvalidRequest     = -32600
	CodeMethodNotFound     = -32601
	CodeInvalidParams      = -32602
	CodeInternal           = -32603
	CodeHeaderMismatch     = -32020
	CodeMissingCapability  = -32021
	CodeUnsupportedVersion = -32022
)

// Gateway error codes. The specification asks for application-defined codes to
// stay outside the range JSON-RPC reserves.
const (
	CodeDenied      = 1001 // policy does not allow the call
	CodeQuarantined = 1002 // the tool definition is not approved
	CodeUpstream    = 1003 // the upstream server failed
)

// Error is a JSON-RPC error.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *Error) Error() string { return fmt.Sprintf("%s (code %d)", e.Message, e.Code) }

// Errorf builds an Error.
func Errorf(code int, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Message is any JSON-RPC message.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// IsRequest reports whether m expects a response.
func (m *Message) IsRequest() bool { return m.Method != "" && len(m.ID) > 0 }

// ParseMessage decodes and validates one message. Batches are rejected; no
// supported protocol version has them.
func ParseMessage(raw []byte) (*Message, *Error) {
	if !json.Valid(raw) {
		return nil, Errorf(CodeParse, "invalid JSON")
	}
	var m Message
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, Errorf(CodeInvalidRequest, "expected a single JSON-RPC message")
	}
	if string(m.ID) == "null" {
		return nil, Errorf(CodeInvalidRequest, "id must not be null")
	}
	if len(m.ID) > 0 && m.ID[0] != '"' && m.ID[0] != '-' && (m.ID[0] < '0' || m.ID[0] > '9') {
		return nil, Errorf(CodeInvalidRequest, "id must be a string or a number")
	}
	if m.JSONRPC != "2.0" || (m.Method == "" && m.Result == nil && m.Error == nil) {
		return nil, Errorf(CodeInvalidRequest, "not a JSON-RPC 2.0 message")
	}
	return &m, nil
}

// Decode parses JSON while keeping numbers exactly as written.
func Decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after JSON value")
	}
	return v, nil
}

// DecodeObject parses a JSON object. Empty input yields an empty object.
func DecodeObject(raw []byte) (map[string]any, error) {
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	v, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	return obj, nil
}

const (
	sentinelPrefix = "=?base64?"
	sentinelSuffix = "?="
)

// EncodeHeader makes s safe as an HTTP header value.
func EncodeHeader(s string) string {
	safe := s == strings.TrimSpace(s) && !(strings.HasPrefix(s, sentinelPrefix) && strings.HasSuffix(s, sentinelSuffix))
	for i := 0; safe && i < len(s); i++ {
		safe = s[i] == '\t' || (s[i] >= 0x20 && s[i] <= 0x7e)
	}
	if safe {
		return s
	}
	return sentinelPrefix + base64.StdEncoding.EncodeToString([]byte(s)) + sentinelSuffix
}

// DecodeHeader reverses EncodeHeader.
func DecodeHeader(s string) (string, error) {
	inner, ok := strings.CutPrefix(s, sentinelPrefix)
	if !ok {
		return s, nil
	}
	if inner, ok = strings.CutSuffix(inner, sentinelSuffix); !ok {
		return s, nil
	}
	raw, err := base64.StdEncoding.DecodeString(inner)
	return string(raw), err
}

// ParamHeaders returns the Mcp-Param-* headers that a tool's x-mcp-header
// annotations require for args. An error means the annotations are invalid, in
// which case the whole tool definition has to be rejected.
func ParamHeaders(inputSchema map[string]any, args map[string]any) (map[string]string, error) {
	out := map[string]string{}
	valid := 0
	if err := paramHeaders(inputSchema, args, out, map[string]bool{}, &valid); err != nil {
		return nil, err
	}
	// Annotations are only legal on a chain of plain "properties". Any further
	// one sits somewhere it must not.
	if n := countAnnotations(inputSchema); n != valid {
		return nil, errors.New("x-mcp-header is used where it is not statically reachable")
	}
	return out, nil
}

func paramHeaders(schema, args map[string]any, out map[string]string, seen map[string]bool, valid *int) error {
	props, _ := schema["properties"].(map[string]any)
	for name, v := range props {
		prop, ok := v.(map[string]any)
		if !ok {
			continue
		}
		value, present := args[name]
		if raw, annotated := prop["x-mcp-header"]; annotated {
			*valid++
			header, _ := raw.(string)
			key := strings.ToLower(header)
			if !isToken(header) || seen[key] {
				return fmt.Errorf("invalid or repeated x-mcp-header %v", raw)
			}
			seen[key] = true
			switch prop["type"] {
			case "string", "integer", "boolean":
			default:
				return fmt.Errorf("x-mcp-header %q is on a parameter of type %v", header, prop["type"])
			}
			if present && value != nil {
				out[HeaderParamPrefix+header] = scalar(value)
			}
		}
		nested, _ := value.(map[string]any)
		if err := paramHeaders(prop, nested, out, seen, valid); err != nil {
			return err
		}
	}
	return nil
}

func countAnnotations(v any) (n int) {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			switch k {
			case "x-mcp-header":
				n++
			case "enum", "const", "default", "examples":
				// These hold data, not schemas.
			default:
				n += countAnnotations(child)
			}
		}
	case []any:
		for _, child := range v {
			n += countAnnotations(child)
		}
	}
	return n
}

func scalar(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	default:
		return fmt.Sprint(v)
	}
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && !strings.ContainsRune("!#$%&'*+-.^_`|~", c) {
			return false
		}
	}
	return true
}
