package mcpserver

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/talhaHavadar/interstellar/internal/audit"
	"github.com/talhaHavadar/interstellar/internal/policy"
	"github.com/talhaHavadar/interstellar/internal/registry"
	"github.com/talhaHavadar/interstellar/internal/session"
)

// statusPayload is the result of interstellar__status.
type statusPayload struct {
	Version   string           `json:"version"`
	Wormholes []wormholeStatus `json:"wormholes"`
	Targets   []targetStatus   `json:"targets"`
}

type wormholeStatus struct {
	Name        string       `json:"name"`
	Version     string       `json:"version"`
	Description string       `json:"description,omitempty"`
	Tools       []toolStatus `json:"tools"`
	Provides    []portStatus `json:"provides,omitempty"`
	Requires    []portStatus `json:"requires,omitempty"`
}

type toolStatus struct {
	Name string `json:"name"`
	// Exposed is false when the tool is hidden from agents.
	Exposed bool   `json:"exposed"`
	Reason  string `json:"reason,omitempty"`
	// SemanticChecks lists the deny rules evaluated against this tool's calls
	// at call time (global + per-wormhole). Omitted when none apply.
	SemanticChecks []string `json:"semantic_checks,omitempty"`
	// SemanticResultChecks lists the deny rules evaluated against this tool's
	// output before it is returned (global + per-wormhole). Omitted when none.
	SemanticResultChecks []string `json:"semantic_result_checks,omitempty"`
}

type portStatus struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Optional bool   `json:"optional,omitempty"`
}

type targetStatus struct {
	Name        string            `json:"name"`
	Wormhole    string            `json:"wormhole"`
	Port        string            `json:"port"`
	Type        string            `json:"type,omitempty"`
	Via         map[string]string `json:"via,omitempty"`
	Live        bool              `json:"live"`
	Connecting  bool              `json:"connecting,omitempty"`
	IdleTimeout string            `json:"idle_timeout"`
	// IdleExpiresAt is when an unused live link will be torn down; omitted
	// while a call holds it.
	IdleExpiresAt *time.Time `json:"idle_expires_at,omitempty"`
}

func buildStatus(version string, reg *registry.Registry, pol *policy.Engine, sess *session.Manager, byType map[string][]string) statusPayload {
	payload := statusPayload{Version: version, Wormholes: []wormholeStatus{}, Targets: []targetStatus{}}

	for _, w := range reg.All() {
		ws := wormholeStatus{
			Name:        w.Manifest.Name,
			Version:     w.Manifest.Version,
			Description: w.Manifest.Description,
			Tools:       []toolStatus{},
		}
		for _, t := range w.Manifest.Tools {
			ts := toolStatus{Name: toolName(w.Manifest.Name, t.Name), Exposed: true}
			if dec := pol.CheckTool(w.Manifest.Name, t); !dec.Allow {
				ts.Exposed, ts.Reason = false, dec.Reason
			} else if _, reason := portArgsFor(w, t, byType); reason != "" {
				ts.Exposed, ts.Reason = false, reason
			}
			ts.SemanticChecks = pol.SemanticChecksFor(w.Manifest.Name, t.Name)
			ts.SemanticResultChecks = pol.SemanticResultChecksFor(w.Manifest.Name, t.Name)
			ws.Tools = append(ws.Tools, ts)
		}
		for _, p := range w.Manifest.Provides {
			ws.Provides = append(ws.Provides, portStatus{Name: p.Name, Type: p.Type, Optional: p.Optional})
		}
		for _, p := range w.Manifest.Requires {
			ws.Requires = append(ws.Requires, portStatus{Name: p.Name, Type: p.Type, Optional: p.Optional})
		}
		payload.Wormholes = append(payload.Wormholes, ws)
	}

	if sess != nil {
		for name, t := range sess.Targets() {
			if t.Hidden {
				continue
			}
			ts := targetStatus{Name: name, Wormhole: t.Wormhole, Port: t.Port, Via: t.Via}
			info := sess.Info(name)
			ts.Live, ts.Connecting, ts.IdleTimeout = info.Live, info.Connecting, info.IdleTimeout.String()
			if !info.IdleExpires.IsZero() {
				ts.IdleExpiresAt = &info.IdleExpires
			}
			if wh, ok := reg.Get(t.Wormhole); ok {
				if p := findPort(wh.Manifest.Provides, t.Port); p != nil {
					ts.Type = p.Type
				}
			}
			payload.Targets = append(payload.Targets, ts)
		}
	}
	return payload
}

type connectPayload struct {
	Target      string     `json:"target"`
	Live        bool       `json:"live"`
	IdleTimeout string     `json:"idle_timeout"`
	IdleExpires *time.Time `json:"idle_expires_at,omitempty"`
}

func connectTool(ctx context.Context, req *mcp.CallToolRequest, name string, flow *authFlow, aud *audit.Log) (*mcp.CallToolResult, any, error) {
	callID := newCallID()
	start := time.Now()
	record := audit.Record{
		Time: start, CallID: callID, Wormhole: "interstellar", Tool: "connect",
		Decision: "allow", Args: req.Params.Arguments, Targets: map[string]string{"target": name},
	}
	fail := func(msg string) (*mcp.CallToolResult, any, error) {
		record.IsError, record.Error = true, msg
		record.Duration = time.Since(start)
		aud.Write(record)
		return toolError(msg), nil, nil
	}

	if flow.sess == nil {
		return fail("no targets are configured")
	}
	t, ok := flow.sess.Targets()[name]
	if !ok || t.Hidden {
		var names []string
		for n, tt := range flow.sess.Targets() {
			if !tt.Hidden {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		return fail(fmt.Sprintf("unknown target %q; choose one of %v", name, names))
	}

	lease, err := flow.acquire(ctx, req.Session, callID, name, func(string) {})
	if err != nil {
		return fail(connectError(name, err))
	}
	lease.Release()

	info := flow.sess.Info(name)
	out := connectPayload{Target: name, Live: info.Live, IdleTimeout: info.IdleTimeout.String()}
	if !info.IdleExpires.IsZero() {
		out.IdleExpires = &info.IdleExpires
	}
	record.Duration = time.Since(start)
	aud.Write(record)
	return nil, out, nil
}
