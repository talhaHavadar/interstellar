# SSH jump hosts

## Problem

Some hosts are reachable only from another host. For example, `pinwheel`
resolves and accepts connections only from `orthus`, and
`orthus` asks for a password and then a TOTP code. `ssh -J orthus pinwheel`
does this with one command. The gateway needs the same thing as configuration.

Before this change the `ssh` wormhole provided only an `exec-endpoint`, so one
ssh target could not be another ssh target's `via`.

## Design

**The `ssh` wormhole provides a second port, `jump`, of type
`network-context`.** A target on this port logs in like any other ssh target.
Its link serves a SOCKS5 server on a unix socket in the link directory, and
every CONNECT opens a `direct-tcpip` channel on the SSH connection. This is
the same descriptor the `wireguard` and `tailscale` wormholes return, so the
existing `net` port of the `ssh` wormhole consumes it without change.

The SOCKS5 server is the one in `pkg/wormhole` that serves every
network-context provider. It supports CONNECT with IPv4, IPv6 and domain
names, and replies `command not supported` (0x07) or `address type not
supported` (0x08) to anything else. The jump link passes a domain name to the
SSH server unresolved, so the jump host resolves it. This is why a short name
such as `pinwheel` works.

**A dial error maps to a SOCKS reply code.** A `DialFunc` that returns an
error wrapping `wormhole.ErrNotAllowed` produces reply 0x02, `connection not
allowed by ruleset`, and a refused TCP connection produces 0x05. Any other
error produces 0x01. The jump link returns `ErrNotAllowed` when the SSH server
rejects the channel with `administratively prohibited`, which is what sshd
does when `AllowTcpForwarding no` is set. The downstream ssh link sees reply
0x02 and fails with `jump host refused TCP forwarding to <host:port>`.

**One login serves every link with the same connection config.** A user who
defines `orthus` on port `target` and `orthus-jump` on port `jump` with equal
config would otherwise log in twice, and the second login would need a second
TOTP code and could trip the PAM rate limit. Inside the wormhole process, a
pool keeps one `*ssh.Client` per key. The key is a hash of the host, port,
user, key file or data, passphrase, password, agent settings, host key
settings, challenges, connect timeout, keepalive interval and the socket of
the upstream `net` link.

- The pool counts references. The client closes when the last link that uses it
  closes.
- Only one handshake runs per key. A link that arrives during the handshake
  waits for it and shares the result.
- A failed handshake is not kept. The next link starts a new one. If the
  handshake failed because the first link's own context ended, the waiting
  links start a new one instead of inheriting that error.
- When the connection dies, every link that uses it gets the same closed `Died`
  channel, and the core tears each of them down.

The human is asked through the link that starts the handshake. A link that
waits for it shows no prompt of its own. With a client that cannot do URL
elicitation, a call to the second target made while the first target's code is
outstanding waits for the handshake and does not receive the page URL.

**Chaining reuses the existing prompt path.** `pinwheel` routes through
`orthus-jump` with `via: {net: orthus-jump}`. The session manager acquires
`orthus-jump` when it brings up `pinwheel`, and forwards the call's prompter
and detach channel to that acquisition. The orthus code request reaches the
person through URL elicitation, or through the page URL in the error with a
detached bring-up, the same as for a single target. Time spent waiting for
the code does not count against the `open_timeout` of either target.

**Host keys use the name as dialled.** The `pinwheel` link verifies the host
key against `pinwheel:22`, not against an address the jump host resolved.
`known_hosts_file` needs an entry for `pinwheel`, or `[pinwheel]:port` for
another port, and `host_key` pins one key.

**A dead jump connection takes the inner link down.** The inner SSH session
runs inside a channel of the jump connection. When the jump connection drops,
the inner connection closes, and its link dies through the same `Died`
mechanism. The next call re-establishes both hops and asks for a new code.

## Configuration

```yaml
targets:
  orthus:
    wormhole: ssh
    port: target
    idle_timeout: 30m
    config: &orthus
      host: jump.example.com
      user: ops
      known_hosts_file: /etc/interstellar/known_hosts
      password_env: ORTHUS_PW
      challenges:
        - prompt: "(?i)password"
          answer: password
        - prompt: "(?i)verification code"
          answer: interactive

  orthus-jump:
    wormhole: ssh
    port: jump
    idle_timeout: 30m
    config: *orthus

  pinwheel:
    wormhole: ssh
    port: target
    idle_timeout: 30m
    via:
      net: orthus-jump
    config:
      host: inner
      user: ops
      known_hosts_file: /etc/interstellar/known_hosts
      password_env: PINWHEEL_PW
```

The config loader keeps YAML anchors and merge keys, so `config: *orthus` and
`<<: *orthus` work. Plain duplication also works, because the pool compares the
resolved values. Two targets share a login only when every compared value is
equal, so a different `idle_timeout` does not split them and a different
`user` does.

Every config key applies to both ports. A `jump` target has no key of its own,
and it has no tools to configure. Set `visible: false` on `orthus-jump` to hide
it from agents when only other targets use it.

## Known limits

- Only `CONNECT` works. The jump link does not offer `BIND` or `UDP ASSOCIATE`.
- The pool lives inside one wormhole process. Two gateways, or two `ssh`
  wormhole processes, log in separately.
- Each hop needs its own host key entry. The `pinwheel` key is checked
  by the gateway, not by `orthus`.
