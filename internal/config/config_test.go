package config

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func load(env map[string]string) (Config, error) {
	return Load(func(k string) string { return env[k] })
}

func TestLoad(t *testing.T) {
	c, err := load(map[string]string{
		"APERTURE_PUBLIC_URL": "https://mcp.example/", "APERTURE_ISSUER": "https://id.example", "APERTURE_KMS_KEY_ID": "k",
	})
	if err != nil || c.Resource() != "https://mcp.example/mcp" || c.CatalogTTL != 30*time.Second || c.AllowInsecure {
		t.Errorf("got %+v, %v", c, err)
	}
}

func TestLoadRejects(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for want, env := range map[string]map[string]string{
		"APERTURE_PUBLIC_URL":  {"APERTURE_ISSUER": "i", "APERTURE_MASTER_KEY": key},
		"exactly one":          {"APERTURE_KMS_KEY_ID": "k", "APERTURE_MASTER_KEY": key},
		"32 bytes":             {"APERTURE_MASTER_KEY": "c2hvcnQ="},
		"APERTURE_CATALOG_TTL": {"APERTURE_CATALOG_TTL": "forever"},
	} {
		if _, err := load(env); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want an error about %s", err, want)
		}
	}
}
