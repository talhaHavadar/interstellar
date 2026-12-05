package mcpserver

import (
	"context"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// HTTPHandler serves server over streamable HTTP. A positive keepAlive writes
// an SSE comment line to any response stream idle that long; comment lines are
// valid in every protocol version, so clients with idle read timeouts survive
// slow tool calls. Zero or negative disables them.
func HTTPHandler(server *mcp.Server, keepAlive time.Duration) *mcp.StreamableHTTPHandler {
	if keepAlive <= 0 {
		keepAlive = -1
	}
	return mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{StreamKeepAlive: keepAlive},
	)
}

// PingLegacySession sends a ping to the client every interval until the
// session ends, and closes the session if one fails. Protocol 2026-07-28
// removed ping, and its clients drop the connection on one, so sessions that
// declare that version or later, or declare none yet, are skipped.
func PingLegacySession(ss *mcp.ServerSession, interval time.Duration) {
	go func() {
		done := make(chan struct{})
		go func() { _ = ss.Wait(); close(done) }()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
			}
			if !pingable(ss) {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), interval/2)
			err := ss.Ping(ctx, nil)
			cancel()
			if err != nil {
				_ = ss.Close()
				return
			}
		}
	}()
}

func pingable(ss *mcp.ServerSession) bool {
	p := ss.InitializeParams()
	return p != nil && p.ProtocolVersion != "" && p.ProtocolVersion < "2026-07-28"
}
