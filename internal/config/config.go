// Package config reads the gateway configuration from the environment.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Config is the gateway configuration.
type Config struct {
	Listen         string
	PublicURL      string // external base URL, without a trailing slash
	Issuer         string
	JWKSURL        string
	RolesClaim     string
	AllowedOrigins []string

	RegistryFile  string
	PolicyDir     string
	AllowInsecure bool // permit http:// upstream servers
	CatalogTTL    time.Duration

	DatabaseURL string // empty keeps everything in memory
	DBIAMAuth   bool   // use an RDS IAM token as the password

	KMSKeyID  string
	MasterKey []byte // development alternative to KMS
}

// Resource is the canonical URL of the MCP endpoint and the token audience.
func (c Config) Resource() string { return c.PublicURL + "/mcp" }

// Load reads the configuration using getenv.
func Load(getenv func(string) string) (Config, error) {
	var errs []error
	get := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		if def == "" {
			errs = append(errs, fmt.Errorf("%s is required", key))
		}
		return def
	}
	c := Config{
		Listen:        get("APERTURE_LISTEN", ":8080"),
		PublicURL:     strings.TrimRight(get("APERTURE_PUBLIC_URL", ""), "/"),
		Issuer:        get("APERTURE_ISSUER", ""),
		JWKSURL:       getenv("APERTURE_JWKS_URL"),
		RolesClaim:    get("APERTURE_ROLES_CLAIM", "roles"),
		RegistryFile:  get("APERTURE_REGISTRY_FILE", "/etc/aperture/registry/registry.json"),
		PolicyDir:     get("APERTURE_POLICY_DIR", "/etc/aperture/policies"),
		AllowInsecure: getenv("APERTURE_ALLOW_INSECURE_UPSTREAMS") == "true",
		DatabaseURL:   getenv("APERTURE_DATABASE_URL"),
		DBIAMAuth:     getenv("APERTURE_DATABASE_IAM_AUTH") == "true",
		KMSKeyID:      getenv("APERTURE_KMS_KEY_ID"),
	}
	ttl, err := time.ParseDuration(get("APERTURE_CATALOG_TTL", "30s"))
	if err != nil || ttl <= 0 || ttl > 10*time.Minute {
		errs = append(errs, errors.New("APERTURE_CATALOG_TTL must be a duration up to 10m"))
	}
	c.CatalogTTL = ttl
	if v := getenv("APERTURE_ALLOWED_ORIGINS"); v != "" {
		c.AllowedOrigins = strings.Split(v, ",")
	}
	master := getenv("APERTURE_MASTER_KEY")
	if (c.KMSKeyID == "") == (master == "") {
		errs = append(errs, errors.New("set exactly one of APERTURE_KMS_KEY_ID and APERTURE_MASTER_KEY"))
	}
	if master != "" {
		key, err := base64.StdEncoding.DecodeString(master)
		if err != nil || len(key) != 32 {
			errs = append(errs, errors.New("APERTURE_MASTER_KEY must be 32 bytes in base64"))
		}
		c.MasterKey = key
	}
	return c, errors.Join(errs...)
}
