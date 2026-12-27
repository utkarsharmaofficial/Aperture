package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/utkarsharmaofficial/aperture/internal/auth"
	"github.com/utkarsharmaofficial/aperture/internal/mcp"
)

func TestModernDiscoverAndList(t *testing.T) {
	e := newEnv(t)
	r := e.modern(e.user("support"), "server/discover", nil)
	if r.Result["resultType"] != "complete" || len(r.Result["supportedVersions"].([]any)) != 3 {
		t.Errorf("discover: %+v", r)
	}
	want := []string{"crm__lookup_customer", "crm__lookup_debug", "crm__refund", "docs__export", "docs__fetch"}
	if got := e.toolNames(e.user("support")); !slices.Equal(got, want) {
		t.Errorf("tools = %v", got)
	}
	list := e.modern(e.user("support"), "tools/list", nil)
	if list.Result["cacheScope"] != "private" || list.Result["ttlMs"] == nil {
		t.Errorf("list result lacks caching fields: %v", list.Result)
	}
}

func TestModernRequestValidation(t *testing.T) {
	e := newEnv(t)
	token := e.user("support")
	for _, tc := range []struct {
		name   string
		method string
		edit   func(h map[string]string, body map[string]any)
		status int
		code   int
	}{
		{"unsupported version", "tools/list", func(h map[string]string, b map[string]any) {
			h[mcp.HeaderVersion] = "2099-01-01"
			b["params"].(map[string]any)["_meta"].(map[string]any)[mcp.MetaVersion] = "2099-01-01"
		}, 400, mcp.CodeUnsupportedVersion},
		{"version mismatch", "tools/list", func(h map[string]string, _ map[string]any) { h[mcp.HeaderVersion] = mcp.Version20251125 }, 400, mcp.CodeHeaderMismatch},
		{"method mismatch", "tools/list", func(h map[string]string, _ map[string]any) { h[mcp.HeaderMethod] = "tools/call" }, 400, mcp.CodeHeaderMismatch},
		{"name mismatch", "tools/call", func(h map[string]string, b map[string]any) {
			h[mcp.HeaderName] = "docs__fetch"
			b["params"].(map[string]any)["name"] = "crm__refund"
		}, 400, mcp.CodeHeaderMismatch},
		{"no capabilities", "tools/list", func(_ map[string]string, b map[string]any) {
			delete(b["params"].(map[string]any)["_meta"].(map[string]any), mcp.MetaCapabilities)
		}, 400, mcp.CodeInvalidParams},
		{"unknown method", "resources/list", nil, 404, mcp.CodeMethodNotFound},
		{"unknown tool", "tools/call", func(h map[string]string, b map[string]any) {
			h[mcp.HeaderName] = "nope__x"
			b["params"].(map[string]any)["name"] = "nope__x"
		}, 400, mcp.CodeInvalidParams},
	} {
		h, b := modernHeaders(tc.method, ""), modernBody(tc.method, nil)
		if tc.edit != nil {
			tc.edit(h, b)
		}
		r := decode(t, e.do(t.Context(), http.MethodPost, e.url+"/mcp", token, h, b))
		if r.Status != tc.status || r.Error == nil || r.Error.Code != tc.code {
			t.Errorf("%s: got %d %+v, want %d with code %d", tc.name, r.Status, r.Error, tc.status, tc.code)
		}
		if tc.code == mcp.CodeUnsupportedVersion && !strings.Contains(string(r.Error.Data), mcp.Version20260728) {
			t.Errorf("supported versions are not listed: %s", r.Error.Data)
		}
	}
}

func TestParamHeadersAreCheckedAndForwarded(t *testing.T) {
	e := newEnv(t, func(o *options) { o.docs = "modern" })
	token := e.user("support")
	send := func(region string) reply {
		h := modernHeaders("tools/call", "docs__fetch")
		if region != "" {
			h["Mcp-Param-Region"] = region
		}
		return decode(t, e.do(t.Context(), http.MethodPost, e.url+"/mcp", token, h,
			modernBody("tools/call", map[string]any{"name": "docs__fetch", "arguments": map[string]any{"page": "x", "region": "eu"}})))
	}
	for _, region := range []string{"", "us"} {
		if r := send(region); r.Error == nil || r.Error.Code != mcp.CodeHeaderMismatch {
			t.Errorf("region header %q: %+v", region, r)
		}
	}
	if r := send("eu"); r.Error != nil {
		t.Fatal(r.Error)
	}
	if got := e.docs.Calls(); len(got) != 1 || got[0].Header.Get("Mcp-Param-Region") != "eu" {
		t.Errorf("upstream calls: %+v", got)
	}
}

// open starts a legacy session.
func (e *env) open(token, version string) (map[string]string, reply) {
	e.t.Helper()
	res := e.do(e.t.Context(), http.MethodPost, e.url+"/mcp", token, nil, map[string]any{
		"jsonrpc": "2.0", "id": 0, "method": "initialize",
		"params": map[string]any{"protocolVersion": version, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}},
	})
	r := decode(e.t, res)
	v, _ := r.Result["protocolVersion"].(string)
	return map[string]string{mcp.HeaderSession: res.Header.Get(mcp.HeaderSession), mcp.HeaderVersion: v}, r
}

func legacyCall(id int, tool string, args map[string]any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{
		"name": tool, "arguments": args, "_meta": map[string]any{"progressToken": "p1"},
	}}
}

func TestLegacyVersionNegotiation(t *testing.T) {
	e := newEnv(t)
	for asked, want := range map[string]string{"2025-11-25": "2025-11-25", "2025-06-18": "2025-06-18", "2024-11-05": "2025-11-25", "2099-01-01": "2025-11-25"} {
		if _, r := e.open(e.user("support"), asked); r.Result["protocolVersion"] != want {
			t.Errorf("asked for %s, got %v", asked, r.Result["protocolVersion"])
		}
	}
}

func TestLegacySession(t *testing.T) {
	e := newEnv(t)
	token := e.user("support")
	h, _ := e.open(token, mcp.Version20251125)
	note := map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}
	if res := e.do(t.Context(), http.MethodPost, e.url+"/mcp", token, h, note); res.StatusCode != http.StatusAccepted {
		t.Errorf("notification: %d", res.StatusCode)
	}
	list := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
	post := func(token string, h map[string]string) reply {
		return decode(t, e.do(t.Context(), http.MethodPost, e.url+"/mcp", token, h, list))
	}
	if r := post(token, h); r.Error != nil || len(r.Result["tools"].([]any)) != 5 {
		t.Errorf("list: %+v", r)
	}
	if r := post(token, nil); r.Status != http.StatusBadRequest {
		t.Errorf("without a session: %d", r.Status)
	}
	// Session hijacking: a valid user presents somebody else's session ID.
	if r := post(e.token("mallory", "admin", auth.ScopeTools, nil), h); r.Status != http.StatusNotFound {
		t.Errorf("another user in the session: %d", r.Status)
	}
	if res := e.do(t.Context(), http.MethodDelete, e.url+"/mcp", token, h, nil); res.StatusCode != http.StatusNoContent {
		t.Errorf("delete: %d", res.StatusCode)
	}
	if r := post(token, h); r.Status != http.StatusNotFound {
		t.Errorf("after delete: %d", r.Status)
	}
}

// The client loses its connection in the middle of a call and resumes on another
// replica. It must see every remaining event exactly once.
func TestLegacyStreamResumesOnAnotherReplica(t *testing.T) {
	e := newEnv(t)
	token := e.user("support")
	h, _ := e.open(token, mcp.Version20251125)
	ctx, disconnect := context.WithCancel(t.Context())
	res := e.do(ctx, http.MethodPost, e.url+"/mcp", token, h, legacyCall(7, "docs__export", map[string]any{"steps": 5}))
	events := readEvents(res.Body)
	prime, first := <-events, <-events
	if prime.Data != "" || prime.ID == "" || !strings.Contains(first.Data, "page 1 of 5") {
		t.Fatalf("unexpected start: %+v %+v", prime, first)
	}
	disconnect()

	other := e.serve(e.svc) // shares only the store and the upstream clients
	resume := func(id string) (data []string) {
		h["Last-Event-ID"] = id
		res := e.do(t.Context(), http.MethodGet, other+"/mcp", token, h, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("resume: %d", res.StatusCode)
		}
		for ev := range readEvents(res.Body) {
			data = append(data, ev.Data)
		}
		return data
	}
	got := resume(first.ID)
	if len(got) != 5 {
		t.Fatalf("got %d events: %v", len(got), got)
	}
	for i, page := range []string{"page 2", "page 3", "page 4", "page 5", "Export finished"} {
		if !strings.Contains(got[i], page) {
			t.Errorf("event %d = %s", i, got[i])
		}
	}
	if len(e.docs.Calls()) != 1 {
		t.Errorf("the tool ran %d times", len(e.docs.Calls()))
	}
	if again := resume(prime.ID); len(again) != 6 {
		t.Errorf("replay from the start gave %d events", len(again))
	}

	// The stream belongs to its session.
	theirs, _ := e.open(token, mcp.Version20251125)
	theirs["Last-Event-ID"] = first.ID
	if res := e.do(t.Context(), http.MethodGet, other+"/mcp", token, theirs, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("stream of another session: %d", res.StatusCode)
	}
}

func TestLegacyCancel(t *testing.T) {
	e := newEnv(t)
	token := e.user("support")
	h, _ := e.open(token, mcp.Version20250618)
	res := e.do(t.Context(), http.MethodPost, e.url+"/mcp", token, h, legacyCall(9, "docs__export", map[string]any{"steps": 50}))
	events := readEvents(res.Body)
	<-events
	start := time.Now()
	e.do(t.Context(), http.MethodPost, e.url+"/mcp", token, h, map[string]any{
		"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": 9},
	})
	for range events {
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the call went on for %v", d)
	}
}

// Closing the stream is how modern clients cancel.
func TestModernDisconnectCancelsTheCall(t *testing.T) {
	e := newEnv(t)
	ctx, disconnect := context.WithCancel(t.Context())
	res := e.do(ctx, http.MethodPost, e.url+"/mcp", e.user("support"), modernHeaders("tools/call", "docs__export"), modernBody("tools/call",
		map[string]any{"name": "docs__export", "arguments": map[string]any{"steps": 60}, "_meta": map[string]any{"progressToken": 5}}))
	first := <-readEvents(res.Body)
	var m struct {
		Params struct {
			ProgressToken int
		}
	}
	if _ = json.Unmarshal([]byte(first.Data), &m); m.Params.ProgressToken != 5 || first.ID != "" {
		t.Fatalf("first event %+v", first)
	}
	disconnect()
	deadline := time.Now().Add(3 * time.Second) // the tool itself would take 9 s
	for {
		log, _ := e.db.Audits(t.Context(), 1)
		if len(log) == 1 && log[0].Outcome == "error" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("call was not cancelled: %+v", log)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
