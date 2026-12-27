// Package registry reads the list of upstream MCP servers. In Kubernetes the
// operator generates the file from MCPServer resources.
package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"github.com/utkarsharmaofficial/aperture/internal/pins"
)

// Server is one upstream MCP server.
type Server struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Pinning is "trust-on-first-use" (default) or "manual".
	Pinning pins.Mode `json:"pinning,omitempty"`
	// RequiresCredential makes calls fail unless a credential is stored.
	RequiresCredential bool `json:"requiresCredential,omitempty"`
	// RedactArguments also removes PII, not only secrets, from arguments.
	RedactArguments bool `json:"redactArguments,omitempty"`
	TimeoutSeconds  int  `json:"timeoutSeconds,omitempty"` // default 60
}

// File is the document format.
type File struct {
	Servers []Server `json:"servers"`
}

// Tools are exposed as "server__tool", so a name must not contain underscores.
var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)

// Validate checks s. Plain HTTP upstreams need allowInsecure.
func (s Server) Validate(allowInsecure bool) error {
	if !nameRE.MatchString(s.Name) {
		return fmt.Errorf("server name %q must be 1-40 lowercase letters, digits or dashes", s.Name)
	}
	u, err := url.Parse(s.URL)
	switch {
	case err != nil || u.Host == "":
		return fmt.Errorf("server %s: invalid url", s.Name)
	case u.User != nil:
		return fmt.Errorf("server %s: credentials do not belong in the url", s.Name)
	case u.Scheme != "https" && (u.Scheme != "http" || !allowInsecure):
		return fmt.Errorf("server %s: url must use https", s.Name)
	}
	switch s.Pinning {
	case "", pins.TrustOnFirstUse, pins.Manual:
	default:
		return fmt.Errorf("server %s: unknown pinning mode %q", s.Name, s.Pinning)
	}
	if s.TimeoutSeconds < 0 || s.TimeoutSeconds > 300 {
		return fmt.Errorf("server %s: timeoutSeconds must be 0-300", s.Name)
	}
	return nil
}

// Parse decodes and validates a registry file.
func Parse(raw []byte, allowInsecure bool) ([]Server, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // a misspelled security setting must not be ignored
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse registry: %w", err)
	}
	seen := map[string]bool{}
	var errs []error
	for i := range f.Servers {
		s := &f.Servers[i]
		if err := s.Validate(allowInsecure); err != nil {
			errs = append(errs, err)
		}
		if seen[s.Name] {
			errs = append(errs, fmt.Errorf("server %s is listed twice", s.Name))
		}
		seen[s.Name] = true
		if s.Pinning == "" {
			s.Pinning = pins.TrustOnFirstUse
		}
		if s.TimeoutSeconds == 0 {
			s.TimeoutSeconds = 60
		}
	}
	return f.Servers, errors.Join(errs...)
}
