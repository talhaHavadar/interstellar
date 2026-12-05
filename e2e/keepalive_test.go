package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	modernVersion = "2026-07-28"
	legacyVersion = "2025-06-18"

	keepAliveInterval = 200 * time.Millisecond
	slowCall          = 1500 * time.Millisecond
)

type keepAliveEnv struct {
	daemon      string
	wormholeDir string
	config      string
}

func newKeepAliveEnv(t *testing.T) keepAliveEnv {
	t.Helper()
	if testing.Short() {
		t.Skip("builds binaries")
	}
	tmp := t.TempDir()
	wormholeDir := filepath.Join(tmp, "wormholes")
	if err := os.Mkdir(wormholeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	env := keepAliveEnv{
		daemon:      build(t, tmp, "interstellard", "./cmd/interstellard"),
		wormholeDir: wormholeDir,
		config:      filepath.Join(tmp, "config.yaml"),
	}
	build(t, wormholeDir, "slow", "./e2e/fixtures/slow")
	cfg := fmt.Sprintf("audit_log: %s\nmcp_keepalive: %s\n", filepath.Join(tmp, "audit.jsonl"), keepAliveInterval)
	if err := os.WriteFile(env.config, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	return env
}

func (e keepAliveEnv) args(extra ...string) []string {
	return append([]string{"--config", e.config, "--wormhole-dir", e.wormholeDir}, extra...)
}

// pingCounter returns a client whose pings from the server are counted.
func pingCounter() (*mcp.Client, *atomic.Int32) {
	var pings atomic.Int32
	c := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "0.0.0"}, nil)
	c.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "ping" {
				pings.Add(1)
			}
			return next(ctx, method, req)
		}
	})
	return c, &pings
}

func callSlow(ctx context.Context, t *testing.T, s *mcp.ClientSession) {
	t.Helper()
	res, err := s.CallTool(ctx, &mcp.CallToolParams{
		Name:      "slow__wait",
		Arguments: map[string]any{"millis": slowCall.Milliseconds()},
	})
	if err != nil || res.IsError {
		t.Fatalf("slow__wait: %v %+v", err, res)
	}
}

func TestStdioPings(t *testing.T) {
	env := newKeepAliveEnv(t)
	cases := []struct {
		name      string
		version   string
		flags     []string
		wantPings bool
	}{
		{"default modern", modernVersion, nil, false},
		{"default legacy", legacyVersion, nil, false},
		{"explicit modern", modernVersion, []string{"--mcp-keepalive=" + keepAliveInterval.String()}, false},
		{"explicit legacy", legacyVersion, []string{"--mcp-keepalive=" + keepAliveInterval.String()}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			client, pings := pingCounter()
			cmd := exec.Command(env.daemon, append([]string{"--stdio"}, env.args(tc.flags...)...)...)
			cmd.Stderr = os.Stderr
			s, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, &mcp.ClientSessionOptions{ProtocolVersion: tc.version})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if got := s.InitializeResult().ProtocolVersion; got != tc.version {
				t.Fatalf("negotiated %q, want %q", got, tc.version)
			}
			callSlow(ctx, t, s)
			if got := pings.Load(); (got > 0) != tc.wantPings {
				t.Fatalf("received %d pings, want pings=%v", got, tc.wantPings)
			}
		})
	}
}

// sseSpy counts SSE comment lines in response bodies.
type sseSpy struct {
	base     http.RoundTripper
	comments atomic.Int32
}

func (s *sseSpy) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := s.base.RoundTrip(r)
	if err == nil {
		resp.Body = &spyBody{ReadCloser: resp.Body, spy: s}
	}
	return resp, err
}

type spyBody struct {
	io.ReadCloser
	spy  *sseSpy
	tail []byte
}

func (b *spyBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	data := append(b.tail, p[:n]...)
	b.spy.comments.Add(int32(bytes.Count(data, []byte("\n:\n\n")) + bytes.Count(data, []byte("\n: "))))
	if len(data) > 3 {
		data = data[len(data)-3:]
	}
	b.tail = append([]byte(nil), data...)
	return n, err
}

func TestHTTPKeepAlive(t *testing.T) {
	env := newKeepAliveEnv(t)
	for _, version := range []string{modernVersion, legacyVersion} {
		t.Run("client asks for "+version, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			addr := freeAddr(t)
			cmd := exec.CommandContext(ctx, env.daemon, env.args("--listen", addr)...)
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); _ = cmd.Wait() }()
			for i := 0; ; i++ {
				c, err := net.Dial("tcp", addr)
				if err == nil {
					c.Close()
					break
				}
				if i > 100 {
					t.Fatal("daemon did not start listening")
				}
				time.Sleep(50 * time.Millisecond)
			}

			spy := &sseSpy{base: http.DefaultTransport}
			client, pings := pingCounter()
			s, err := client.Connect(ctx, &mcp.StreamableClientTransport{
				Endpoint:   "http://" + addr,
				HTTPClient: &http.Client{Transport: spy},
			}, &mcp.ClientSessionOptions{ProtocolVersion: version})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			t.Logf("negotiated %s (the go-sdk serves 2026-07-28 over HTTP only in stateless mode)", s.InitializeResult().ProtocolVersion)

			callSlow(ctx, t, s)
			if got := pings.Load(); got != 0 {
				t.Errorf("received %d pings over HTTP, want none", got)
			}
			if got := spy.comments.Load(); got < 2 {
				t.Errorf("saw %d SSE comment lines during a %s call at a %s interval, want at least 2", got, slowCall, keepAliveInterval)
			}
		})
	}
}
