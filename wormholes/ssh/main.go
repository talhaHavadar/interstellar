// Command ssh is a wormhole that provides an exec-endpoint port reaching a
// remote host over SSH. It optionally consumes a network-context port, so
// the SSH connection can be routed through a VPN or other tunnel without the
// SSH wormhole knowing what kind of tunnel it is.
//
// It also provides a network-context port named "jump", which forwards TCP
// connections through the remote host, like ssh -J. Another ssh target routes
// through it with via. Links whose connection config is identical share one
// login, so a target on port "target" and one on port "jump" with the same
// config ask for one code.
//
// Like local-exec, it exposes no agent-facing tools, only the ports. A
// purpose-built consumer wormhole holds the link and decides what runs.
//
// Target configuration (admin-supplied, never from the agent):
//
//	targets:
//	  build-box:
//	    wormhole: ssh
//	    port: target
//	    config:
//	      host: build.internal
//	      user: builder
//	      key_file: /etc/interstellar/keys/builder
//	      known_hosts_file: /etc/interstellar/known_hosts
//	    via:
//	      net: corp-vpn        # optional: route through a network-context target
//
// For hosts that ask for a login code over keyboard-interactive, such as a
// TOTP code, set `challenges`. The wormhole matches each question against the
// rules' regexes in order. `answer` is one of:
//
//   - "password": the configured password.
//   - "interactive": the core asks a person on a page the gateway serves, and
//     the code never reaches the agent.
//   - {static: ...} or {static_env: ...}: a fixed value.
//
// A question that matches no rule fails the login. If the server asks a
// question again, the wormhole treats the earlier answer as rejected and
// aborts instead of retrying. With `challenges` unset and a password
// configured, the wormhole answers only password questions.
//
//	password_env: BOX_PW
//	challenges:
//	  - prompt: "(?i)password"
//	    answer: password
//	  - prompt: "(?i)verification code"
//	    answer: interactive
//
// Jump host example. The inner host resolves on the jump host, and its host
// key is checked under the name as dialled:
//
//	orthus:
//	  wormhole: ssh
//	  port: target
//	  config: &orthus
//	    host: jump.example.com
//	    user: ops
//	    known_hosts_file: /etc/interstellar/known_hosts
//	    password_env: ORTHUS_PW
//	    challenges: [...]
//	orthus-jump:
//	  wormhole: ssh
//	  port: jump
//	  config: *orthus
//	pinwheel:
//	  wormhole: ssh
//	  port: target
//	  via:
//	    net: orthus-jump
//	  config:
//	    host: inner
//	    user: ops
//	    known_hosts_file: /etc/interstellar/known_hosts
//	    password_env: PINWHEEL_PW
//
// The wormhole sends keepalive@openssh.com every keepalive_interval_ms,
// 30000 by default. A negative value disables it. When the connection dies,
// the core drops the link and the next call reconnects. See
// docs/design/ssh-interactive-auth.md and docs/design/ssh-jump-host.md.
package main

import (
	"context"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/talhaHavadar/interstellar/pkg/wormhole"
)

func main() {
	w := wormhole.New("ssh", "0.1.0",
		"Provides an exec-endpoint reaching a host over SSH, optionally through a tunnel.")

	w.Require(wormhole.Port{
		Name:        "net",
		Type:        wormhole.PortTypeNetworkContext,
		Optional:    true,
		Description: "network path to reach the SSH host (e.g. a VPN); direct if absent",
	})

	w.Provide(
		wormhole.Port{
			Name:        "target",
			Type:        wormhole.PortTypeExecEndpoint,
			Description: "command execution on the remote host over SSH",
		},
		openSSHLink,
	)
	w.Provide(
		wormhole.Port{
			Name:        "jump",
			Type:        wormhole.PortTypeNetworkContext,
			Description: "TCP forwarding through the remote host, for use as another target's via",
		},
		openJumpLink,
	)

	w.Serve()
}

func acquireConn(ctx context.Context, req *wormhole.LinkRequest) (*sharedConn, error) {
	cfg, err := parseConfig(req.Config)
	if err != nil {
		return nil, err
	}

	dial := directDialer
	upstream := ""
	if link, ok := findLink(req.Links, wormhole.PortTypeNetworkContext); ok {
		var nc wormhole.NetworkContextDescriptor
		if err := link.DecodeDescriptor(&nc); err != nil {
			return nil, fmt.Errorf("decoding network-context: %w", err)
		}
		dial, err = socksDialer(nc.DialerSocket)
		if err != nil {
			return nil, err
		}
		upstream = nc.DialerSocket
	}

	cfg.prompt = req.Prompt
	return sharedConns.Acquire(ctx, connKey(cfg, upstream), cfg.keepalive(), func(ctx context.Context) (*ssh.Client, error) {
		return connect(ctx, cfg, dial)
	})
}

func openSSHLink(ctx context.Context, req *wormhole.LinkRequest) (*wormhole.ActiveLink, error) {
	conn, err := acquireConn(ctx, req)
	if err != nil {
		return nil, err
	}
	run := func(ctx context.Context, cmd wormhole.Command, sink wormhole.ExecSink) error {
		return runOverSSH(ctx, conn.client, cmd, sink)
	}
	desc, stop, err := wormhole.ServeExecEndpoint(wormhole.LinkSocketDir(req.LinkID), run)
	if err != nil {
		conn.Release()
		return nil, err
	}
	return &wormhole.ActiveLink{
		Descriptor: desc,
		Died:       conn.Died(),
		Close: func() error {
			err := stop()
			conn.Release()
			return err
		},
	}, nil
}

func openJumpLink(ctx context.Context, req *wormhole.LinkRequest) (*wormhole.ActiveLink, error) {
	conn, err := acquireConn(ctx, req)
	if err != nil {
		return nil, err
	}
	desc, stop, err := wormhole.ServeNetworkContext(wormhole.LinkSocketDir(req.LinkID), forwardDialer(conn.client))
	if err != nil {
		conn.Release()
		return nil, err
	}
	return &wormhole.ActiveLink{
		Descriptor: desc,
		Died:       conn.Died(),
		Close: func() error {
			err := stop()
			conn.Release()
			return err
		},
	}, nil
}

func findLink(links []wormhole.Link, portType string) (wormhole.Link, bool) {
	for _, l := range links {
		if l.Type == portType {
			return l, true
		}
	}
	return wormhole.Link{}, false
}
