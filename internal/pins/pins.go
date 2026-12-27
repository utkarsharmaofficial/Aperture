// Package pins detects "rug pulls": tools whose definition changes after it was
// approved. Models follow tool descriptions like instructions, so a changed
// description is as sensitive as changed code.
package pins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"

	"github.com/utkarsharmaofficial/aperture/internal/scan"
	"github.com/utkarsharmaofficial/aperture/internal/store"
)

// Mode decides what happens to tools seen for the first time.
type Mode string

// Pinning modes.
const (
	TrustOnFirstUse Mode = "trust-on-first-use"
	Manual          Mode = "manual"
)

// Digest returns the SHA-256 of a tool definition in canonical form, and that
// form. Everything but _meta counts, including schemas and annotations.
func Digest(tool map[string]any) (string, json.RawMessage, error) {
	pinned := make(map[string]any, len(tool))
	for k, v := range tool {
		if k != "_meta" {
			pinned[k] = v
		}
	}
	canonical, err := json.Marshal(pinned) // sorts object keys at every level
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), canonical, nil
}

// Checker compares tools with their pins.
type Checker struct {
	Store store.Store
	Log   *slog.Logger
}

// Approved returns the names of the tools that may be used now. New tools are
// pinned and changed ones are quarantined as a side effect.
func (c *Checker) Approved(ctx context.Context, server string, mode Mode, tools map[string]map[string]any) (map[string]bool, error) {
	existing, err := c.Store.Pins(ctx, server)
	if err != nil {
		return nil, err
	}
	byTool := make(map[string]store.Pin, len(existing))
	for _, p := range existing {
		byTool[p.Tool] = p
	}
	approved := make(map[string]bool, len(tools))
	created := false
	for name, tool := range tools {
		digest, canonical, err := Digest(tool)
		if err != nil {
			return nil, err
		}
		pin, known := byTool[name]
		switch {
		case !known:
			pin = store.Pin{Server: server, Tool: name, Status: store.PinApproved, Digest: digest, Definition: canonical, UpdatedBy: "gateway"}
			if mode != TrustOnFirstUse {
				pin.Status, pin.Reason = store.PinPending, "new tool"
			}
			if scan.Suspicious(tool) {
				pin.Status, pin.Reason = store.PinPending, "definition looks like prompt injection"
				c.Log.Warn("suspicious tool definition held for review", "server", server, "tool", name)
			}
			if err := c.Store.CreatePin(ctx, pin); err != nil {
				return nil, err
			}
			created = true
		case digest != pin.Digest && digest != pin.ObservedDigest:
			c.Log.Warn("tool definition changed, quarantining", "server", server, "tool", name, "pinned", pin.Digest, "observed", digest)
			if err := c.Store.QuarantinePin(ctx, server, name, digest, canonical); err != nil {
				return nil, err
			}
			continue
		}
		// Going back to the approved definition does not lift a quarantine. A
		// server that switches definitions needs a human to look at it.
		approved[name] = pin.Status == store.PinApproved && pin.Digest == digest
	}
	if created {
		// Another replica may have pinned a different definition first, and its
		// pin wins. Checking again uses the stored pins.
		return c.recheck(ctx, server, tools, approved)
	}
	return approved, nil
}

func (c *Checker) recheck(ctx context.Context, server string, tools map[string]map[string]any, approved map[string]bool) (map[string]bool, error) {
	stored, err := c.Store.Pins(ctx, server)
	if err != nil {
		return nil, err
	}
	for _, p := range stored {
		if tool, ok := tools[p.Tool]; ok {
			digest, _, err := Digest(tool)
			if err != nil {
				return nil, err
			}
			approved[p.Tool] = p.Status == store.PinApproved && p.Digest == digest
		}
	}
	return approved, nil
}
