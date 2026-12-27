package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/utkarsharmaofficial/aperture/internal/auth"
)

func TestTokensAreChecked(t *testing.T) {
	e := newEnv(t)
	stranger := newEnv(t) // another issuer with another key
	for _, tc := range []struct {
		name, token string
		status      int
		challenge   string
	}{
		{"no token", "", 401, `scope="mcp:tools"`},
		{"garbage", "abc", 401, "invalid_token"},
		{"token for another service", e.token("u", "support", auth.ScopeTools, map[string]any{"aud": "https://other.test"}), 401, "invalid_token"},
		{"expired", e.token("u", "support", auth.ScopeTools, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}), 401, "invalid_token"},
		{"foreign signature", stranger.token("u", "support", auth.ScopeTools, map[string]any{"iss": e.issuer}), 401, "invalid_token"},
		{"missing scope", e.token("u", "support", "openid", nil), 403, "insufficient_scope"},
	} {
		res := e.do(t.Context(), http.MethodPost, e.url+"/mcp", tc.token, modernHeaders("tools/list", ""), modernBody("tools/list", nil))
		got := res.Header.Get("WWW-Authenticate")
		if res.StatusCode != tc.status || !strings.Contains(got, tc.challenge) ||
			!strings.Contains(got, `resource_metadata="https://aperture.test/.well-known/oauth-protected-resource/mcp"`) {
			t.Errorf("%s: status %d, challenge %s", tc.name, res.StatusCode, got)
		}
	}
	res := e.do(t.Context(), http.MethodGet, e.url+"/admin/pins", e.user("admin"), nil, nil)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("admin API without the admin scope: %d", res.StatusCode)
	}
}

func TestProtectedResourceMetadata(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		res := e.do(t.Context(), http.MethodGet, e.url+path, "", nil, nil)
		var body [1024]byte
		n, _ := res.Body.Read(body[:])
		if s := string(body[:n]); !strings.Contains(s, resource) || !strings.Contains(s, e.issuer) {
			t.Errorf("%s: %s", path, s)
		}
	}
}

func TestForeignOriginIsRejected(t *testing.T) {
	e := newEnv(t)
	for origin, want := range map[string]int{"https://evil.test": 403, "https://app.test": 200} {
		h := modernHeaders("tools/list", "")
		h["Origin"] = origin
		if res := e.do(t.Context(), http.MethodPost, e.url+"/mcp", e.user("support"), h, modernBody("tools/list", nil)); res.StatusCode != want {
			t.Errorf("%s: %d", origin, res.StatusCode)
		}
	}
}
