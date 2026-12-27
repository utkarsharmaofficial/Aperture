package mcp

import (
	"maps"
	"testing"
)

func TestHeaderEncodingRoundTrip(t *testing.T) {
	for _, s := range []string{"get_weather", "", " padded ", "日本", "a\r\nX-Evil: 1", "=?base64?abc?=", "tab\there"} {
		enc := EncodeHeader(s)
		for _, c := range []byte(enc) {
			if c != '\t' && (c < 0x20 || c > 0x7e) {
				t.Errorf("EncodeHeader(%q) = %q is not header-safe", s, enc)
			}
		}
		if got, err := DecodeHeader(enc); err != nil || got != s {
			t.Errorf("round trip of %q gave %q, %v", s, got, err)
		}
	}
}

func TestParseMessageRejects(t *testing.T) {
	for raw, code := range map[string]int{
		`{`: CodeParse,
		`[{"jsonrpc":"2.0","id":1,"method":"x"}]`:  CodeInvalidRequest,
		`{"jsonrpc":"1.0","id":1,"method":"x"}`:    CodeInvalidRequest,
		`{"jsonrpc":"2.0","id":null,"method":"x"}`: CodeInvalidRequest,
		`{"jsonrpc":"2.0","id":{},"method":"x"}`:   CodeInvalidRequest,
		`{"jsonrpc":"2.0","id":1}`:                 CodeInvalidRequest,
	} {
		if _, err := ParseMessage([]byte(raw)); err == nil || err.Code != code {
			t.Errorf("ParseMessage(%s) = %v, want code %d", raw, err, code)
		}
	}
}

func obj(t *testing.T, raw string) map[string]any {
	t.Helper()
	v, err := DecodeObject([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestParamHeaders(t *testing.T) {
	schema := obj(t, `{"properties":{
		"region":{"type":"string","x-mcp-header":"Region"},
		"opts":{"type":"object","properties":{"dry":{"type":"boolean","x-mcp-header":"Dry-Run"}}},
		"n":{"type":"integer","x-mcp-header":"N"}}}`)
	got, err := ParamHeaders(schema, obj(t, `{"region":"us","opts":{"dry":true},"other":1}`))
	want := map[string]string{"Mcp-Param-Region": "us", "Mcp-Param-Dry-Run": "true"}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("got %v, %v, want %v", got, err, want)
	}
}

func TestParamHeadersRejectsInvalidSchemas(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":        `{"properties":{"a":{"type":"string","x-mcp-header":""}}}`,
		"line break":   `{"properties":{"a":{"type":"string","x-mcp-header":"A\r\nB"}}}`,
		"number type":  `{"properties":{"a":{"type":"number","x-mcp-header":"A"}}}`,
		"repeated":     `{"properties":{"a":{"type":"string","x-mcp-header":"A"},"b":{"type":"string","x-mcp-header":"a"}}}`,
		"inside items": `{"properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"A"}}}}`,
		"inside anyOf": `{"anyOf":[{"properties":{"a":{"type":"string","x-mcp-header":"A"}}}]}`,
	} {
		if _, err := ParamHeaders(obj(t, raw), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
