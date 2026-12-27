package registry

import "testing"

func TestParse(t *testing.T) {
	got, err := Parse([]byte(`{"servers":[{"name":"crm","url":"https://crm.example/mcp"}]}`), false)
	if err != nil || got[0].Pinning != "trust-on-first-use" || got[0].TimeoutSeconds != 60 {
		t.Errorf("got %+v, %v", got, err)
	}
	for name, raw := range map[string]string{
		"plain http":    `{"servers":[{"name":"a","url":"http://x/mcp"}]}`,
		"underscore":    `{"servers":[{"name":"a_b","url":"https://x"}]}`,
		"password":      `{"servers":[{"name":"a","url":"https://u:p@x"}]}`,
		"bad pinning":   `{"servers":[{"name":"a","url":"https://x","pinning":"off"}]}`,
		"duplicate":     `{"servers":[{"name":"a","url":"https://x"},{"name":"a","url":"https://y"}]}`,
		"unknown field": `{"servers":[{"name":"a","url":"https://x","requireCredential":true}]}`,
		"file url":      `{"servers":[{"name":"a","url":"file:///etc/passwd"}]}`,
	} {
		if _, err := Parse([]byte(raw), false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
