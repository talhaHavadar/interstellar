# SSH login with a human-supplied code

## Problem

Some hosts require a TOTP verification code at login. The server accepts
`publickey` as a partial success and then asks `Verification code:` over
keyboard-interactive, which is how Google Authenticator PAM works. Other hosts
ask for a password and then the code. Each code is valid for one 30s window,
and PAM allows about three attempts per 30s.

Before this change, the `ssh` wormhole answered every keyboard-interactive
question with the password, and no part of interstellar could ask a person for
a value.

Constraints:

- Interstellar never stores the TOTP seed. A person supplies each code.
- The code never passes through the agent or the audit log.
- sshd drops a login after `LoginGraceTime`, 120s by default, so the gateway
  cannot wait indefinitely.

## Flow

```
agent ── tool call (uname, target box) ──▶ interstellard
                                              │ Acquire(box) → OpenLink ──▶ ssh wormhole
                                              │                               │ dial, publickey ok (partial)
                                              │                               │ server asks "Verification code:"
                                              │                               │ rule "interactive" matches
                                              │◀── PromptEvent (OpenLink stream) ─┘ blocks in Prompt()
                       broker.New() → /auth/<random id>
          ┌───────────────────────────┴──────────────────────────┐
  client declared URL elicitation                      no URL elicitation
  elicitation/create {mode:url, url}                   tool call fails: "authentication
  user opens page, types code ─┐                       required for target box: open <url>
                               │                       and enter the code, then retry"
                               │                       (bring-up keeps waiting in background)
                               ▼                                   │ user opens page, types code
              POST /auth/<id>  ── answer ──▶ broker ◀──────────────┘
                                              │ AnswerPrompt(prompt_id, answer) ──▶ wormhole
                                              │                               │ sends the code, login completes
agent ◀── result (or retry reuses the link) ──┘◀── LinkUp ────────────────────┘
```

## Decisions

**The wormhole asks over its existing stream.** The core already reads a
server-streaming `OpenLink` call from the wormhole. A prompt is one more event
on that stream, `PromptEvent`. The core sends the answer back with a unary
`WormholeService.AnswerPrompt` call. This needs no second connection and no
bidirectional rewrite of `OpenLink`. Wormhole authors call
`LinkRequest.Prompt(ctx, PromptRequest{Message, Echo})` while the link comes
up.

**Each question is matched against configured rules.** `challenges` is an
ordered list of `{prompt: <regex>, answer: ...}`. The `answer` is `password`,
`interactive`, `{static: ...}` or `{static_env: ...}`. A question that matches
no rule fails the handshake with the question text in the error, because a
guessed answer to a 2FA prompt uses up a rate-limited attempt. The wormhole
compiles the regexes when it parses the target config. If `challenges` is unset
and a password is configured, the wormhole answers only questions that match
`pass(word|phrase)`, and fails on any other question.

**A rejected answer is never retried.** The wormhole remembers each question it
answered during a handshake. If the server asks one of them again, the wormhole
treats the earlier answer as rejected and aborts. This applies to every answer
source, so a wrong password costs one attempt, the same as a wrong code. A
password followed by a code asks two different questions and still works. The
wormhole also gives up after three keyboard-interactive rounds.

**The code travels from the browser to the gateway to the wormhole.** The core
serves `GET` and `POST /auth/<id>` on the HTTP listener that serves MCP. The id
is 192 random bits. A challenge accepts one answer and is removed on answer,
timeout or cancellation. `challenge_timeout` defaults to 60s. The input is a
password field. The page sends `Cache-Control: no-store`, `Referrer-Policy:
no-referrer` and a restrictive Content-Security-Policy. The audit log records
an `interactive_auth` entry with the delivery mode and the outcome, and never
the value.

**Secrets use URL-mode elicitation.** In form mode the user types the value
into the MCP client, which can log it, show it in the transcript or pass it to
the model. The MCP specification forbids form mode for sensitive values. URL
mode sends the user to the gateway's page, so the client never sees the code.
The gateway uses form mode only over stdio, where it has no HTTP listener, and
only if the client supports form elicitation. Without either, the call fails
and the error says why.

**The TOTP seed is never stored.** A stored seed makes the second factor
readable by anyone who can read the gateway's config or memory, including a
compromised agent host, and that person could generate codes indefinitely.
Asking a person at each login keeps the factor separate. Long-lived links keep
the number of logins low.

**Without URL elicitation, the handshake outlives the failed call.** A tool
call cannot pause and resume, and failing the login along with the call would
leave the page nothing to answer. The tool call returns an error containing the
URL, and the agent passes it to the user. The bring-up keeps running and waits
for the challenge. When the user submits the code, the login completes and the
link stays up for its idle timeout, so the agent's retry reuses it with one
handshake. A retry before the user answers returns the same URL. If nobody
answers within `challenge_timeout`, the challenge is removed, the bring-up
fails, and the next call starts a new challenge. The session manager
implements this with `WithDetach`: `Acquire` returns while the setup goroutine,
which no longer depends on the call's context, keeps running.

**Waiting for a person does not count against `open_timeout`.** The open
timeout stops while a prompt is outstanding and restarts with the time that
was left, with at least 1s, when the answer arrives. A slow answer cannot
expire a link while the user is still typing.

**Host key algorithms follow the configured keys.** The wormhole offers the
server only the host key algorithms of the keys it can verify, taken from
`host_key` or from the matching `known_hosts_file` entries. Without this
restriction, a server with ECDSA and ed25519 keys presents ECDSA, and an
ed25519 pin fails with "host key mismatch". This was a bug in `main` that every
default OpenSSH install with several host keys hit.

**Elicitation falls back on the newest MCP revision.** go-sdk does not allow
server-initiated requests on protocol revision 2026-07-28, so
`elicitation/create` fails there. The gateway then returns the page URL in the
error.

## Long-lived links

- `idle_timeout` per target is a Go duration that overrides the 60s default.
  The gateway rejects negative values at startup.
- The `ssh` wormhole sends `keepalive@openssh.com` every
  `keepalive_interval_ms`, 30s by default. A negative value disables it. When a
  probe gets no reply within one interval, or the connection closes, the
  wormhole closes the link's `Died` channel. The core then tears down the link,
  and the next call reconnects and prompts again.
- `interstellar__connect {target}` brings a link up ahead of use, so the user
  enters a code once at the start of a session. The link stays up for the
  target's idle timeout, and each use restarts that timer.
- `interstellar__status` reports `live`, `connecting`, `idle_timeout` and
  `idle_expires_at` for each target. It omits `idle_expires_at` while a call
  holds the link.

## Configuration

```yaml
public_url: http://127.0.0.1:8420   # where the user's browser reaches the gateway
challenge_timeout: 60s
targets:
  box:
    wormhole: ssh
    port: target
    idle_timeout: 30m
    config:
      host: box.example.com
      user: ops
      key_file: /etc/interstellar/keys/ops
      known_hosts_file: /etc/interstellar/known_hosts
      password_env: BOX_PW
      keepalive_interval_ms: 30000
      challenges:
        - prompt: "(?i)password"
          answer: password
        - prompt: "(?i)verification code"
          answer: interactive
```

`public_url`, or the `--public-url` flag, defaults to `http://<listen>`. A
wildcard listen host becomes `127.0.0.1`. Set it when the gateway runs in a
container: the gateway listens on `0.0.0.0:8420`, and the user reaches it at a
different address.

## Known limits

- Anyone who can reach the listener and knows a challenge id can open its
  page. Ids are random and work once, but keep the listener on loopback or
  behind authentication, as for the MCP endpoint.
- A login with two interactive questions in separate rounds, and a client
  without URL elicitation, has a gap between the rounds. A call that arrives in
  that gap waits for the second challenge and does not receive its URL.
