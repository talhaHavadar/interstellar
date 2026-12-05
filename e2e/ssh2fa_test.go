package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	binsOnce sync.Once
	binsDir  string
	binsErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if binsDir != "" {
		os.RemoveAll(binsDir)
	}
	os.Exit(code)
}

func sharedBinaries(t *testing.T) (daemon, wormholeDir string) {
	t.Helper()
	binsOnce.Do(func() {
		binsDir, binsErr = os.MkdirTemp("", "interstellar-e2e-")
		if binsErr != nil {
			return
		}
		wd := filepath.Join(binsDir, "wormholes")
		if binsErr = os.Mkdir(wd, 0o755); binsErr != nil {
			return
		}
		for _, b := range [][3]string{
			{binsDir, "interstellard", "./cmd/interstellard"},
			{wd, "ssh", "./wormholes/ssh"},
			{wd, "uname", "./wormholes/uname"},
		} {
			cmd := exec.Command("go", "build", "-o", filepath.Join(b[0], b[1]), b[2])
			cmd.Dir = ".."
			if out, err := cmd.CombinedOutput(); err != nil {
				binsErr = fmt.Errorf("building %s: %v\n%s", b[2], err, out)
				return
			}
		}
	})
	if binsErr != nil {
		t.Fatal(binsErr)
	}
	return filepath.Join(binsDir, "interstellard"), filepath.Join(binsDir, "wormholes")
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type harnessOpts struct {
	mode             sshdMode
	challenges       string
	password         bool
	idleTimeout      string
	challengeTimeout string
	keepaliveMs      int
	stdio            bool
	openTimeout      string
	knownHosts       bool
	wrongPassword    bool
}

type harness struct {
	t         *testing.T
	sshd      *fakeSSHD
	mcpURL    string
	stdioCmd  func() *exec.Cmd
	auditPath string
	stderr    *lockedBuffer
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func newHarness(t *testing.T, o harnessOpts) *harness {
	t.Helper()
	if testing.Short() {
		t.Skip("builds binaries")
	}
	daemon, wormholeDir := sharedBinaries(t)

	tmp := t.TempDir()
	clientSigner, clientPEM := genKey(t)
	keyFile := filepath.Join(tmp, "id_ed25519")
	if err := os.WriteFile(keyFile, clientPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	sshd := startFakeSSHD(t, o.mode, clientSigner.PublicKey())

	if o.challengeTimeout == "" {
		o.challengeTimeout = "10s"
	}
	pw := sshdPassword
	if o.wrongPassword {
		pw = "not-the-password"
	}
	var cfg strings.Builder
	h := &harness{t: t, sshd: sshd, auditPath: filepath.Join(tmp, "audit.jsonl"), stderr: &lockedBuffer{}}
	fmt.Fprintf(&cfg, "audit_log: %s\nchallenge_timeout: %s\ntargets:\n  box:\n    wormhole: ssh\n    port: target\n", h.auditPath, o.challengeTimeout)
	if o.idleTimeout != "" {
		fmt.Fprintf(&cfg, "    idle_timeout: %s\n", o.idleTimeout)
	}
	if o.openTimeout != "" {
		fmt.Fprintf(&cfg, "    open_timeout: %s\n", o.openTimeout)
	}
	fmt.Fprintf(&cfg, "    config:\n      host: %s\n      port: %s\n      user: tester\n", sshd.Host, sshd.Port)
	if o.knownHosts {
		khPath := filepath.Join(tmp, "known_hosts")
		line := fmt.Sprintf("[%s]:%s %s", sshd.Host, sshd.Port, sshd.HostKeyLine())
		if err := os.WriteFile(khPath, []byte(line), 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&cfg, "      known_hosts_file: %s\n", khPath)
	} else {
		fmt.Fprintf(&cfg, "      host_key: %s\n", strconv.Quote(sshd.HostKeyLine()))
	}
	if o.mode == modeKeyCode || o.mode == modeKeyPasswordCodeOneRound {
		fmt.Fprintf(&cfg, "      key_file: %s\n", keyFile)
	}
	if o.password || strings.Contains(o.challenges, "answer: password") {
		cfg.WriteString("      password_env: E2E_SSH_PASSWORD\n")
	}
	if o.keepaliveMs != 0 {
		fmt.Fprintf(&cfg, "      keepalive_interval_ms: %d\n", o.keepaliveMs)
	}
	if o.challenges != "" {
		cfg.WriteString("      challenges:\n" + o.challenges)
	}
	configPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(configPath, []byte(cfg.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	if o.stdio {
		h.stdioCmd = func() *exec.Cmd {
			cmd := exec.Command(daemon, "--stdio", "--config", configPath, "--wormhole-dir", wormholeDir)
			cmd.Env = append(os.Environ(), "E2E_SSH_PASSWORD="+pw)
			cmd.Stderr = h.stderr
			return cmd
		}
		return h
	}

	h.startDaemon(daemon, configPath, wormholeDir, []string{"E2E_SSH_PASSWORD=" + pw})
	return h
}

func (h *harness) startDaemon(daemon, configPath, wormholeDir string, env []string) {
	t := h.t
	addr := freeAddr(t)
	cmd := exec.Command(daemon, "--listen", addr, "--config", configPath, "--wormhole-dir", wormholeDir)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stderr = h.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("interstellard stderr:\n%s", h.stderr.String())
		}
	})
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("interstellard did not start listening: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	h.mcpURL = "http://" + addr
}

type agent struct {
	*mcp.ClientSession
	elicitations atomic.Int32
}

func (h *harness) connect(urlElicit bool, answer func() string) *agent {
	h.t.Helper()
	a := &agent{}
	opts := &mcp.ClientOptions{}
	var sopts *mcp.ClientSessionOptions
	if urlElicit {
		opts.Capabilities = &mcp.ClientCapabilities{
			Elicitation: &mcp.ElicitationCapabilities{URL: &mcp.URLElicitationCapabilities{}},
		}
		opts.ElicitationHandler = func(ctx context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			a.elicitations.Add(1)
			if req.Params.Mode != "url" {
				return &mcp.ElicitResult{Action: "decline"}, nil
			}
			code := h.sshd.Code()
			if answer != nil {
				code = answer()
			}
			if err := submitCode(ctx, req.Params.URL, code); err != nil {
				return nil, err
			}
			return &mcp.ElicitResult{Action: "accept"}, nil
		}
		// Server-initiated requests were folded into tool results by the
		// newest protocol revision; the elicitation flow targets the earlier
		// one that real clients speak today.
		sopts = &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "0.0.0"}, opts)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var transport mcp.Transport = &mcp.StreamableClientTransport{Endpoint: h.mcpURL}
	if h.stdioCmd != nil {
		transport = &mcp.CommandTransport{Command: h.stdioCmd()}
	}
	s, err := client.Connect(ctx, transport, sopts)
	if err != nil {
		h.t.Fatalf("connecting MCP client: %v", err)
	}
	h.t.Cleanup(func() { s.Close() })
	a.ClientSession = s
	return a
}

func (h *harness) connectFormClient() *agent {
	h.t.Helper()
	a := &agent{}
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "0.0.0"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{
			Elicitation: &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}},
		},
		ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			a.elicitations.Add(1)
			if req.Params.Mode != "form" {
				return &mcp.ElicitResult{Action: "decline"}, nil
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"answer": h.sshd.Code()}}, nil
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := client.Connect(ctx, &mcp.CommandTransport{Command: h.stdioCmd()},
		&mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		h.t.Fatalf("connecting MCP client: %v", err)
	}
	h.t.Cleanup(func() { s.Close() })
	a.ClientSession = s
	return a
}

func submitCode(ctx context.Context, pageURL, code string) error {
	get, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(get)
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Verification code") ||
		!strings.Contains(string(page), `type="password"`) {
		return fmt.Errorf("unexpected challenge page (%d): %s", resp.StatusCode, page)
	}
	resp, err = http.PostForm(pageURL, url.Values{"answer": {code}})
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("submitting the code: status %d", resp.StatusCode)
	}
	return nil
}

func (h *harness) call(a *agent, tool string, args map[string]any) *mcp.CallToolResult {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := a.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		h.t.Fatalf("calling %s: %v", tool, err)
	}
	return res
}

func (h *harness) uname(a *agent) *mcp.CallToolResult {
	return h.call(a, "uname__uname", map[string]any{"shell_target": "box"})
}

func (h *harness) mustUname(a *agent) {
	h.t.Helper()
	res := h.uname(a)
	if res.IsError || !strings.Contains(text(res), "FakeOS") {
		h.t.Fatalf("uname failed: %s", text(res))
	}
}

type targetState struct {
	Name          string `json:"name"`
	Live          bool   `json:"live"`
	IdleTimeout   string `json:"idle_timeout"`
	IdleExpiresAt string `json:"idle_expires_at"`
}

func (h *harness) status(a *agent) targetState {
	h.t.Helper()
	res := h.call(a, "interstellar__status", nil)
	var st struct {
		Targets []targetState `json:"targets"`
	}
	if err := json.Unmarshal([]byte(text(res)), &st); err != nil {
		h.t.Fatalf("status: %v (%s)", err, text(res))
	}
	for _, ts := range st.Targets {
		if ts.Name == "box" {
			return ts
		}
	}
	h.t.Fatalf("target box missing from status: %s", text(res))
	return targetState{}
}

func (h *harness) waitDown(a *agent, within time.Duration) time.Duration {
	h.t.Helper()
	start := time.Now()
	for time.Since(start) < within {
		if !h.status(a).Live {
			return time.Since(start)
		}
		time.Sleep(50 * time.Millisecond)
	}
	h.t.Fatalf("link still live after %s", within)
	return 0
}

var authURLRE = regexp.MustCompile(`http://[^\s"]+/auth/[0-9a-f]+`)

func (h *harness) auditText() string {
	b, _ := os.ReadFile(h.auditPath)
	return string(b)
}

func (h *harness) assertCodeNotLeaked(codes ...string) {
	h.t.Helper()
	logs := map[string]string{"audit log": h.auditText(), "daemon stderr": h.stderr.String()}
	for name, content := range logs {
		for _, code := range codes {
			if strings.Contains(content, code) {
				h.t.Errorf("%s contains the secret %q", name, code)
			}
		}
	}
}

const codeChallenges = `        - prompt: "(?i)password"
          answer: password
        - prompt: "(?i)verification code"
          answer: interactive
`

func TestSSH2FAURLElicitation(t *testing.T) {
	cases := map[string]harnessOpts{
		"publickey then code":            {mode: modeKeyCode, challenges: codeChallenges},
		"publickey then password+code":   {mode: modeKeyPasswordCodeOneRound, challenges: codeChallenges, password: true},
		"password then code, two rounds": {mode: modePasswordCodeTwoRounds, challenges: codeChallenges, password: true},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, o)
			a := h.connect(true, nil)

			h.mustUname(a)
			if got := a.elicitations.Load(); got != 1 {
				t.Errorf("elicitations = %d, want 1", got)
			}
			if got := h.sshd.codeAttempts.Load(); got != 1 {
				t.Errorf("code attempts = %d, want 1", got)
			}

			h.mustUname(a)
			if got := h.sshd.handshakes.Load(); got != 1 {
				t.Errorf("handshakes = %d, want 1", got)
			}
			if got := a.elicitations.Load(); got != 1 {
				t.Errorf("elicitations after reuse = %d, want 1", got)
			}

			audit := h.auditText()
			if !strings.Contains(audit, `"tool":"interactive_auth"`) {
				t.Errorf("audit log has no interactive challenge record:\n%s", audit)
			}
			h.assertCodeNotLeaked(sshdTOTP)
		})
	}
}

func TestSSH2FAWithoutElicitationRetries(t *testing.T) {
	h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges})
	a := h.connect(false, nil)

	res := h.uname(a)
	if !res.IsError {
		t.Fatalf("expected an authentication-required error, got: %s", text(res))
	}
	msg := text(res)
	pageURL := authURLRE.FindString(msg)
	if pageURL == "" || !strings.Contains(msg, "authentication required for target") ||
		!strings.Contains(msg, "retry") {
		t.Fatalf("error does not tell the agent where to authenticate: %s", msg)
	}

	if again := text(h.uname(a)); authURLRE.FindString(again) != pageURL {
		t.Errorf("retry before answering should repeat the URL, got: %s", again)
	}

	if err := submitCode(context.Background(), pageURL, h.sshd.Code()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.PostForm(pageURL, url.Values{"answer": {"again"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Errorf("second submission status = %d, want %d", resp.StatusCode, http.StatusGone)
	}

	h.mustUname(a)
	if got := h.sshd.handshakes.Load(); got != 1 {
		t.Errorf("handshakes = %d, want 1 (the retry must reuse the link)", got)
	}
	h.assertCodeNotLeaked(sshdTOTP)
}

func TestSSH2FAWrongCodeIsNotRetried(t *testing.T) {
	h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges})
	a := h.connect(true, func() string { return "000000" })

	res := h.uname(a)
	if !res.IsError {
		t.Fatalf("wrong code must fail the call, got: %s", text(res))
	}
	if !strings.Contains(text(res), "not retrying") {
		t.Errorf("error should explain the single attempt: %s", text(res))
	}
	time.Sleep(300 * time.Millisecond)
	if got := h.sshd.codeAttempts.Load(); got != 1 {
		t.Errorf("server saw %d code attempts, want exactly 1", got)
	}
	if got := h.sshd.handshakes.Load(); got != 0 {
		t.Errorf("handshakes = %d, want 0", got)
	}
}

func TestSSH2FAChallengeTimeout(t *testing.T) {
	h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges, challengeTimeout: "700ms"})
	a := h.connect(false, nil)

	res := h.uname(a)
	pageURL := authURLRE.FindString(text(res))
	if !res.IsError || pageURL == "" {
		t.Fatalf("expected an authentication-required error, got: %s", text(res))
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(pageURL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("challenge page still served after the timeout (status %d)", resp.StatusCode)
		}
		time.Sleep(50 * time.Millisecond)
	}

	if st := h.status(a); st.Live {
		t.Error("target must not be live after a timed-out challenge")
	}
	if got := h.sshd.codeAttempts.Load(); got != 0 {
		t.Errorf("code attempts = %d, want 0", got)
	}

	res = h.uname(a)
	if next := authURLRE.FindString(text(res)); !res.IsError || next == "" || next == pageURL {
		t.Errorf("retry after timeout should issue a new challenge, got: %s", text(res))
	}
}

func TestSSH2FAUnmatchedPrompt(t *testing.T) {
	h := newHarness(t, harnessOpts{
		mode:       modeKeyCode,
		challenges: "        - prompt: \"(?i)password\"\n          answer: password\n",
		password:   true,
	})
	a := h.connect(true, nil)

	res := h.uname(a)
	if !res.IsError || !strings.Contains(text(res), "no challenge configured") ||
		!strings.Contains(text(res), "Verification code") {
		t.Fatalf("expected a clear unmatched-prompt error, got: %s", text(res))
	}
	if got := h.sshd.codeAttempts.Load(); got != 0 {
		t.Errorf("code attempts = %d, want 0", got)
	}
}

func TestSSHLegacyPasswordConfig(t *testing.T) {
	h := newHarness(t, harnessOpts{mode: modePasswordOnly, password: true})
	a := h.connect(false, nil)
	h.mustUname(a)
}

func TestSSH2FAConnectToolAndIdleTimeout(t *testing.T) {
	h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges, idleTimeout: "1500ms"})
	a := h.connect(true, nil)

	res := h.call(a, "interstellar__connect", map[string]any{"target": "box"})
	if res.IsError {
		t.Fatalf("connect failed: %s", text(res))
	}
	var conn struct {
		Live        bool   `json:"live"`
		IdleTimeout string `json:"idle_timeout"`
	}
	if err := json.Unmarshal([]byte(text(res)), &conn); err != nil || !conn.Live || conn.IdleTimeout != "1.5s" {
		t.Fatalf("connect result = %s (%v)", text(res), err)
	}
	if st := h.status(a); !st.Live || st.IdleExpiresAt == "" || st.IdleTimeout != "1.5s" {
		t.Errorf("status after connect = %+v", st)
	}

	h.mustUname(a)
	if got := h.sshd.handshakes.Load(); got != 1 {
		t.Errorf("handshakes = %d, want 1", got)
	}
	if got := a.elicitations.Load(); got != 1 {
		t.Errorf("elicitations = %d, want 1 (the call after connect must not prompt)", got)
	}

	if took := h.waitDown(a, 10*time.Second); took > 8*time.Second {
		t.Errorf("link lingered %s despite idle_timeout 1.5s", took)
	}

	if res := h.call(a, "interstellar__connect", map[string]any{"target": "nope"}); !res.IsError {
		t.Error("connecting an unknown target should fail")
	}
}

func TestSSH2FADroppedConnectionReconnects(t *testing.T) {
	h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges, idleTimeout: "1m"})
	a := h.connect(true, nil)

	h.mustUname(a)
	h.sshd.DropAll()
	h.waitDown(a, 5*time.Second)

	h.sshd.RotateCode()
	h.mustUname(a)
	if got := h.sshd.handshakes.Load(); got != 2 {
		t.Errorf("handshakes = %d, want 2", got)
	}
	if got := a.elicitations.Load(); got != 2 {
		t.Errorf("elicitations = %d, want 2 (a new login needs a new code)", got)
	}
}

func TestSSH2FAKeepaliveDetectsHungConnection(t *testing.T) {
	h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges, idleTimeout: "1m", keepaliveMs: 300})
	a := h.connect(true, nil)

	h.mustUname(a)
	h.sshd.blackhole.Store(true)
	h.waitDown(a, 10*time.Second)
}

func TestSSH2FAInvalidChallengeRegex(t *testing.T) {
	h := newHarness(t, harnessOpts{
		mode:       modeKeyCode,
		challenges: "        - prompt: \"(unclosed\"\n          answer: interactive\n",
	})
	a := h.connect(false, nil)

	res := h.uname(a)
	if !res.IsError || !strings.Contains(text(res), "challenges[0].prompt") {
		t.Fatalf("expected a regex error naming the rule, got: %s", text(res))
	}
	if got := h.sshd.handshakes.Load(); got != 0 {
		t.Errorf("handshakes = %d, want 0", got)
	}
}

func TestSSH2FAStdio(t *testing.T) {
	t.Run("form elicitation", func(t *testing.T) {
		h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges, stdio: true})
		a := h.connectFormClient()
		h.mustUname(a)
		if got := a.elicitations.Load(); got != 1 {
			t.Errorf("elicitations = %d, want 1", got)
		}
	})
	t.Run("no elicitation", func(t *testing.T) {
		h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges, stdio: true})
		a := h.connect(false, nil)
		res := h.uname(a)
		if !res.IsError || !strings.Contains(text(res), "HTTP listener") {
			t.Fatalf("expected a clear stdio error, got: %s", text(res))
		}
		if got := h.sshd.codeAttempts.Load(); got != 0 {
			t.Errorf("code attempts = %d, want 0", got)
		}
	})
}

func TestSSH2FAHostKeyTypeSelection(t *testing.T) {
	for name, known := range map[string]bool{"pinned host_key": false, "known_hosts_file": true} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges, knownHosts: known})
			a := h.connect(true, nil)
			h.mustUname(a)
		})
	}
}

func TestSSH2FAWrongPasswordIsNotRetried(t *testing.T) {
	for name, mode := range map[string]sshdMode{
		"two rounds": modePasswordCodeTwoRounds,
		"one round":  modeKeyPasswordCodeOneRound,
		"legacy":     modePasswordOnly,
	} {
		t.Run(name, func(t *testing.T) {
			o := harnessOpts{mode: mode, password: true, wrongPassword: true}
			if mode != modePasswordOnly {
				o.challenges = codeChallenges
			}
			h := newHarness(t, o)
			a := h.connect(true, nil)

			res := h.uname(a)
			if !res.IsError || !strings.Contains(text(res), "not retrying") {
				t.Fatalf("expected a single-attempt failure, got: %s", text(res))
			}
			time.Sleep(300 * time.Millisecond)
			if got := h.sshd.pwAttempts.Load(); got != 1 {
				t.Errorf("server saw %d password attempts, want exactly 1", got)
			}
			if got := h.sshd.codeAttempts.Load(); got != 0 {
				t.Errorf("code attempts = %d, want 0", got)
			}
			if got := a.elicitations.Load(); got != 0 && mode != modeKeyPasswordCodeOneRound {
				t.Errorf("the human was prompted %d times after a bad password", got)
			}
		})
	}
}

func TestSSH2FAOpenTimeoutPausedWhileWaitingForHuman(t *testing.T) {
	h := newHarness(t, harnessOpts{mode: modeKeyCode, challenges: codeChallenges, openTimeout: "1s"})
	a := h.connect(true, func() string {
		time.Sleep(2500 * time.Millisecond)
		return h.sshd.Code()
	})
	h.mustUname(a)
}
