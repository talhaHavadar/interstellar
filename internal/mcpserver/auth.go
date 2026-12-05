package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/talhaHavadar/interstellar/internal/audit"
	"github.com/talhaHavadar/interstellar/internal/auth"
	"github.com/talhaHavadar/interstellar/internal/session"
)

type authFlow struct {
	broker *auth.Broker
	sess   *session.Manager
	aud    *audit.Log
}

type authState struct {
	mu  sync.Mutex
	url string
}

func (s *authState) set(url string) {
	s.mu.Lock()
	s.url = url
	s.mu.Unlock()
}

func (s *authState) get() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.url
}

type AuthRequiredError struct {
	Target string
	state  *authState
}

func (e *AuthRequiredError) Stale() bool { return e.state.get() == "" }

func (e *AuthRequiredError) Error() string {
	return fmt.Sprintf("authentication required for target %q: open %s and enter the code, then retry "+
		"(the code goes to that page, never into this chat)", e.Target, e.state.get())
}

func (a *authFlow) acquire(ctx context.Context, ss *mcp.ServerSession, callID, target string, notify func(string)) (*session.Lease, error) {
	detach := make(chan error, 1)
	st := &authState{}
	return a.sess.Acquire(ctx, target,
		session.WithProgress(func(_ float64, message string) { notify(message) }),
		session.WithPrompter(a.prompter(ctx, ss, callID, st, detach)),
		session.WithDetach(detach),
	)
}

func (a *authFlow) prompter(callCtx context.Context, ss *mcp.ServerSession, callID string, st *authState, detach chan<- error) session.PromptFunc {
	return func(ctx context.Context, req session.PromptRequest) (string, error) {
		mode, answer, err := a.ask(ctx, callCtx, ss, req, st, func(target string) {
			select {
			case detach <- &AuthRequiredError{Target: target, state: st}:
			default:
			}
		})
		a.record(callID, req.Target, mode, err)
		return answer, err
	}
}

func (a *authFlow) ask(ctx, callCtx context.Context, ss *mcp.ServerSession, req session.PromptRequest, st *authState, detach func(target string)) (mode, answer string, err error) {
	if !a.broker.HasPages() {
		if !supportsElicitation(ss, "form") {
			return "none", "", errors.New("interactive authentication needs the gateway's HTTP listener " +
				"(not available over stdio) or an MCP client that supports form elicitation")
		}
		answer, err = a.askForm(callCtx, ss, req)
		return "form-elicitation", answer, err
	}

	ch := a.broker.New(req.Target, req.Message, req.Echo)
	defer ch.Cancel()
	st.set(ch.URL())

	defer st.set("")

	if !supportsElicitation(ss, "url") {
		detach(req.Target)
		answer, err = ch.Wait(ctx)
		return "page", answer, err
	}

	go func() {
		res, err := ss.Elicit(callCtx, &mcp.ElicitParams{
			Mode:          "url",
			Message:       fmt.Sprintf("%s needs authentication: %s", req.Target, req.Message),
			URL:           ch.URL(),
			ElicitationID: ch.ID,
		})
		switch {
		case err != nil:
			detach(req.Target)
		case res.Action != "accept":
			ch.Cancel()
		}
	}()
	answer, err = ch.Wait(ctx)
	if err == nil {
		_ = ss.NotifyElicitationComplete(callCtx, &mcp.ElicitationCompleteParams{ElicitationID: ch.ID})
	}
	return "url-elicitation", answer, err
}

func (a *authFlow) askForm(ctx context.Context, ss *mcp.ServerSession, req session.PromptRequest) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, a.broker.Timeout())
	defer cancel()
	res, err := ss.Elicit(ctx, &mcp.ElicitParams{
		Mode:    "form",
		Message: fmt.Sprintf("%s needs authentication: %s", req.Target, req.Message),
		RequestedSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"answer": map[string]any{"type": "string", "title": req.Message},
			},
			"required": []string{"answer"},
		},
	})
	if err != nil {
		return "", fmt.Errorf("asking the user: %w", err)
	}
	if res.Action != "accept" {
		return "", auth.ErrCancelled
	}
	answer, _ := res.Content["answer"].(string)
	if answer == "" {
		return "", errors.New("empty answer")
	}
	return answer, nil
}

func (a *authFlow) record(callID, target, mode string, err error) {
	rec := audit.Record{
		Time:     time.Now(),
		CallID:   callID,
		Wormhole: a.sess.Targets()[target].Wormhole,
		Tool:     "interactive_auth",
		Decision: "allow",
		Reason:   mode,
		Targets:  map[string]string{"target": target},
	}
	if err != nil {
		rec.IsError = true
		rec.Error = err.Error()
	}
	a.aud.Write(rec)
}

func supportsElicitation(ss *mcp.ServerSession, mode string) bool {
	if ss == nil {
		return false
	}
	ip := ss.InitializeParams()
	if ip == nil || ip.Capabilities == nil || ip.Capabilities.Elicitation == nil {
		return false
	}
	e := ip.Capabilities.Elicitation
	if mode == "url" {
		return e.URL != nil
	}
	return e.Form != nil || e.URL == nil
}
