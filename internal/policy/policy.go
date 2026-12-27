// Package policy evaluates authorization decisions with an embedded OPA engine.
package policy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync/atomic"

	"github.com/open-policy-agent/opa/v1/rego"
)

const query = "data.aperture.authz.decision"

// Subject is the authenticated caller.
type Subject struct {
	ID       string   `json:"id"`
	ClientID string   `json:"client_id"`
	Roles    []string `json:"roles"`
	Scopes   []string `json:"scopes"`
}

// Input is what policies see as "input".
type Input struct {
	Subject  Subject `json:"subject"`
	Phase    string  `json:"phase"`    // "list" or "call"
	Resource string  `json:"resource"` // "server/tool"
	Server   string  `json:"server"`
	Tool     string  `json:"tool"`
	// Annotations come from the upstream server, but only from a definition that
	// was approved.
	Annotations map[string]any `json:"annotations"`
	Arguments   map[string]any `json:"arguments"` // only in phase "call"
}

// Decision is the result of an evaluation.
type Decision struct {
	Allow  bool
	Reason string
}

// Engine holds the compiled policy.
type Engine struct {
	dir   string
	query atomic.Pointer[rego.PreparedEvalQuery]
}

// New compiles the Rego and JSON files under dir.
func New(ctx context.Context, dir string) (*Engine, error) {
	e := &Engine{dir: dir}
	return e, e.Reload(ctx)
}

// Reload compiles the policy again. If it is broken, the previous one stays.
func (e *Engine) Reload(ctx context.Context) error {
	skip := func(_ string, info fs.FileInfo, _ int) bool {
		return !info.IsDir() && strings.HasSuffix(info.Name(), "_test.rego")
	}
	q, err := rego.New(rego.Query(query), rego.Load([]string{e.dir}, skip), rego.StrictBuiltinErrors(true)).PrepareForEval(ctx)
	if err != nil {
		return fmt.Errorf("compile policy: %w", err)
	}
	e.query.Store(&q)
	return nil
}

// Decide evaluates in. Any error means the request must be denied.
func (e *Engine) Decide(ctx context.Context, in Input) (Decision, error) {
	rs, err := e.query.Load().Eval(ctx, rego.EvalInput(in))
	if err != nil {
		return Decision{}, err
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return Decision{}, errors.New("policy did not define a decision")
	}
	obj, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return Decision{}, errors.New("policy decision is not an object")
	}
	allow, ok := obj["allow"].(bool)
	if !ok {
		return Decision{}, errors.New("policy decision has no boolean allow")
	}
	reason, _ := obj["reason"].(string)
	return Decision{Allow: allow, Reason: reason}, nil
}
