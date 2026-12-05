package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const innerPassword = "inner-secret-pw"

type jumpOpts struct {
	innerKnownHosts bool
	wrongInnerKey   bool
	idleTimeout     string
}

type jumpHarness struct {
	*harness
	inner *fakeSSHD
}

func newJumpHarness(t *testing.T, o jumpOpts) *jumpHarness {
	t.Helper()
	if testing.Short() {
		t.Skip("builds binaries")
	}
	daemon, wormholeDir := sharedBinaries(t)
	tmp := t.TempDir()

	jump := startFakeSSHD(t, modePasswordCodeTwoRounds, nil)
	inner := startFakeSSHD(t, modePasswordMethod, nil)
	inner.password = innerPassword
	jump.Resolve("inner", inner.Addr)

	innerKey := inner.HostKeyLine()
	if o.wrongInnerKey {
		other, _ := genKey(t)
		innerKey = string(marshalAuthorized(other))
	}
	var innerHostCfg string
	if o.innerKnownHosts {
		kh := filepath.Join(tmp, "known_hosts")
		line := fmt.Sprintf("[inner]:%s %s", inner.Port, innerKey)
		if err := os.WriteFile(kh, []byte(line), 0o644); err != nil {
			t.Fatal(err)
		}
		innerHostCfg = "known_hosts_file: " + kh
	} else {
		innerHostCfg = "host_key: " + strconv.Quote(innerKey)
	}

	h := &harness{t: t, sshd: jump, auditPath: filepath.Join(tmp, "audit.jsonl"), stderr: &lockedBuffer{}}
	idle := ""
	if o.idleTimeout != "" {
		idle = "idle_timeout: " + o.idleTimeout
	}
	cfg := fmt.Sprintf(`audit_log: %[1]s
challenge_timeout: 10s
targets:
  orthus:
    wormhole: ssh
    port: target
    %[7]s
    config: &orthus
      host: %[2]s
      port: %[3]s
      user: tester
      host_key: %[4]s
      password_env: E2E_JUMP_PASSWORD
      challenges:
        - prompt: "(?i)password"
          answer: password
        - prompt: "(?i)verification code"
          answer: interactive
  orthus-jump:
    wormhole: ssh
    port: jump
    %[7]s
    config: *orthus
  inner:
    wormhole: ssh
    port: target
    %[7]s
    via:
      net: orthus-jump
    config:
      host: inner
      port: %[5]s
      user: tester
      password_env: E2E_INNER_PASSWORD
      %[6]s
`, h.auditPath, jump.Host, jump.Port, strconv.Quote(jump.HostKeyLine()), inner.Port, innerHostCfg, idle)
	configPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(configPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	h.startDaemon(daemon, configPath, wormholeDir,
		[]string{"E2E_JUMP_PASSWORD=" + sshdPassword, "E2E_INNER_PASSWORD=" + innerPassword})
	return &jumpHarness{harness: h, inner: inner}
}

func (h *jumpHarness) unameOn(a *agent, target string) *mcp.CallToolResult {
	return h.call(a, "uname__uname", map[string]any{"shell_target": target})
}

func (h *jumpHarness) mustUnameOn(a *agent, target string) {
	h.t.Helper()
	res := h.unameOn(a, target)
	if res.IsError || !strings.Contains(text(res), "FakeOS") {
		h.t.Fatalf("uname on %s failed: %s", target, text(res))
	}
}

func (h *jumpHarness) live(a *agent, name string) bool {
	h.t.Helper()
	res := h.call(a, "interstellar__status", nil)
	var st struct {
		Targets []targetState `json:"targets"`
	}
	if err := json.Unmarshal([]byte(text(res)), &st); err != nil {
		h.t.Fatalf("status: %v (%s)", err, text(res))
	}
	for _, ts := range st.Targets {
		if ts.Name == name {
			return ts.Live
		}
	}
	h.t.Fatalf("target %s missing from status: %s", name, text(res))
	return false
}

func (h *jumpHarness) waitDead(a *agent, names ...string) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for _, n := range names {
		for h.live(a, n) {
			if time.Now().After(deadline) {
				h.t.Fatalf("target %s still live after its connection dropped", n)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func (h *jumpHarness) assertHandshakes(jump, inner int32) {
	h.t.Helper()
	if got := h.sshd.handshakes.Load(); got != jump {
		h.t.Errorf("jump server handshakes = %d, want %d", got, jump)
	}
	if got := h.inner.handshakes.Load(); got != inner {
		h.t.Errorf("inner server handshakes = %d, want %d", got, inner)
	}
}

func TestSSHJumpURLElicitation(t *testing.T) {
	for name, known := range map[string]bool{"pinned host key": false, "known_hosts_file": true} {
		t.Run(name, func(t *testing.T) {
			h := newJumpHarness(t, jumpOpts{innerKnownHosts: known})
			a := h.connect(true, nil)

			h.mustUnameOn(a, "inner")
			if got := a.elicitations.Load(); got != 1 {
				t.Errorf("elicitations = %d, want 1", got)
			}
			if got := h.sshd.codeAttempts.Load(); got != 1 {
				t.Errorf("jump code attempts = %d, want 1", got)
			}
			if got := h.inner.pwAttempts.Load(); got != 1 {
				t.Errorf("inner password attempts = %d, want 1", got)
			}
			if fwd := h.sshd.Forwarded(); len(fwd) != 1 || fwd[0] != net.JoinHostPort("inner", h.inner.Port) {
				t.Errorf("jump server forwarded %v, want the unresolved name inner:%s", fwd, h.inner.Port)
			}

			h.mustUnameOn(a, "inner")
			h.assertHandshakes(1, 1)
			if got := a.elicitations.Load(); got != 1 {
				t.Errorf("elicitations after reuse = %d, want 1", got)
			}
			h.assertCodeNotLeaked(sshdTOTP, innerPassword, sshdPassword)
			if !strings.Contains(h.auditText(), `"tool":"interactive_auth"`) {
				t.Errorf("audit log has no interactive challenge record:\n%s", h.auditText())
			}
		})
	}
}

func TestSSHJumpWithoutElicitationRetries(t *testing.T) {
	h := newJumpHarness(t, jumpOpts{})
	a := h.connect(false, nil)

	res := h.unameOn(a, "inner")
	pageURL := authURLRE.FindString(text(res))
	if !res.IsError || pageURL == "" || !strings.Contains(text(res), "orthus-jump") {
		t.Fatalf("expected an authentication-required error for the jump target, got: %s", text(res))
	}
	if again := text(h.unameOn(a, "inner")); authURLRE.FindString(again) != pageURL {
		t.Errorf("retry before answering should repeat the URL, got: %s", again)
	}

	if err := submitCode(context.Background(), pageURL, h.sshd.Code()); err != nil {
		t.Fatal(err)
	}
	h.mustUnameOn(a, "inner")
	h.assertHandshakes(1, 1)
	h.assertCodeNotLeaked(sshdTOTP, innerPassword, sshdPassword)
}

func TestSSHJumpAndExecShareOneLogin(t *testing.T) {
	h := newJumpHarness(t, jumpOpts{})
	a := h.connect(true, nil)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, target := range []string{"orthus", "orthus-jump"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			res, err := a.CallTool(ctx, &mcp.CallToolParams{
				Name: "interstellar__connect", Arguments: map[string]any{"target": target},
			})
			switch {
			case err != nil:
				errs[i] = err
			case res.IsError:
				errs[i] = fmt.Errorf("%s", text(res))
			}
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("connect %d failed: %v", i, err)
		}
	}

	h.mustUnameOn(a, "orthus")
	h.mustUnameOn(a, "inner")
	if got := h.sshd.handshakes.Load(); got != 1 {
		t.Errorf("jump server handshakes = %d, want 1", got)
	}
	if got := h.sshd.codeAttempts.Load(); got != 1 {
		t.Errorf("code attempts = %d, want 1", got)
	}
	if got := a.elicitations.Load(); got != 1 {
		t.Errorf("elicitations = %d, want 1", got)
	}
}

func TestSSHJumpRefusedForwarding(t *testing.T) {
	h := newJumpHarness(t, jumpOpts{})
	h.sshd.refuseForwarding.Store(true)
	a := h.connect(true, nil)

	res := h.unameOn(a, "inner")
	if !res.IsError || !strings.Contains(text(res), "jump host refused TCP forwarding") {
		t.Fatalf("expected an error naming the refused forwarding, got: %s", text(res))
	}
	if got := h.inner.handshakes.Load(); got != 0 {
		t.Errorf("inner handshakes = %d, want 0", got)
	}
	if got := h.inner.pwAttempts.Load(); got != 0 {
		t.Errorf("inner password attempts = %d, want 0", got)
	}
}

func TestSSHJumpConnectionDropReestablishesBothHops(t *testing.T) {
	h := newJumpHarness(t, jumpOpts{idleTimeout: "1m"})
	a := h.connect(true, nil)

	h.mustUnameOn(a, "inner")
	h.sshd.DropAll()
	h.waitDead(a, "orthus-jump", "inner")

	h.sshd.RotateCode()
	h.mustUnameOn(a, "inner")
	h.assertHandshakes(2, 2)
	if got := a.elicitations.Load(); got != 2 {
		t.Errorf("elicitations = %d, want 2 (a new login needs a new code)", got)
	}
}

func TestSSHJumpInnerHostKeyMismatch(t *testing.T) {
	for name, known := range map[string]bool{"pinned host key": false, "known_hosts_file": true} {
		t.Run(name, func(t *testing.T) {
			h := newJumpHarness(t, jumpOpts{wrongInnerKey: true, innerKnownHosts: known})
			a := h.connect(true, nil)

			res := h.unameOn(a, "inner")
			if !res.IsError || !strings.Contains(text(res), "mismatch") {
				t.Fatalf("expected a host key mismatch error, got: %s", text(res))
			}
			if got := h.inner.pwAttempts.Load(); got != 0 {
				t.Errorf("inner password attempts = %d, want 0", got)
			}
			if got := h.inner.handshakes.Load(); got != 0 {
				t.Errorf("inner handshakes = %d, want 0", got)
			}
		})
	}
}
