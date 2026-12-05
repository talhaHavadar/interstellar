package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

func connKey(cfg *sshConfig, upstream string) string {
	type rule struct{ Prompt, Kind, Static string }
	rules := make([]rule, len(cfg.Challenges))
	for i, r := range cfg.Challenges {
		rules[i] = rule{r.Prompt, r.Answer.kind, r.Answer.static}
	}
	agentSock := ""
	if cfg.UseAgent {
		agentSock = cfg.AgentSocket
		if agentSock == "" {
			agentSock = os.Getenv("SSH_AUTH_SOCK")
		}
	}
	canon := struct {
		Host, User, KeyFile, KeyData, Passphrase, Password string
		Port                                               int
		UseAgent                                           bool
		AgentSocket, KnownHostsFile, HostKey               string
		Insecure                                           bool
		Challenges                                         []rule
		ConnectTimeoutMs                                   int64
		Keepalive                                          int64
		Upstream                                           string
	}{
		strings.ToLower(cfg.Host), cfg.User, cfg.KeyFile, cfg.KeyData, cfg.Passphrase, resolvePassword(cfg),
		cfg.Port, cfg.UseAgent, agentSock, cfg.KnownHostsFile, strings.TrimSpace(cfg.HostKey),
		cfg.InsecureSkipHostKeyCheck, rules, cfg.ConnectTimeoutMs, int64(cfg.keepalive()), upstream,
	}
	b, _ := json.Marshal(canon)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type sharedConn struct {
	pool      *connPool
	key       string
	keepalive time.Duration
	client    *ssh.Client
	refs      int
	died      chan struct{}

	ready    chan struct{}
	err      error
	canceled bool
}

func (c *sharedConn) Died() <-chan struct{} { return c.died }

func (c *sharedConn) Release() {
	p := c.pool
	p.mu.Lock()
	c.refs--
	last := c.refs == 0
	if last && p.conns[c.key] == c {
		delete(p.conns, c.key)
	}
	p.mu.Unlock()
	if last {
		c.client.Close()
	}
}

type connPool struct {
	mu    sync.Mutex
	conns map[string]*sharedConn
}

var sharedConns = &connPool{conns: map[string]*sharedConn{}}

func (p *connPool) Acquire(ctx context.Context, key string, keepalive time.Duration, connect func(context.Context) (*ssh.Client, error)) (*sharedConn, error) {
	for {
		p.mu.Lock()
		c, ok := p.conns[key]
		if !ok {
			c = &sharedConn{pool: p, key: key, keepalive: keepalive, refs: 1, ready: make(chan struct{}), died: make(chan struct{})}
			p.conns[key] = c
			p.mu.Unlock()
			p.handshake(ctx, c, connect)
			if c.err != nil {
				return nil, c.err
			}
			return c, nil
		}
		select {
		case <-c.died:
			delete(p.conns, key)
			p.mu.Unlock()
			continue
		default:
		}
		c.refs++
		p.mu.Unlock()

		select {
		case <-c.ready:
		case <-ctx.Done():
			c.Release()
			return nil, ctx.Err()
		}
		if c.err != nil {
			if c.canceled && ctx.Err() == nil {
				continue
			}
			return nil, c.err
		}
		return c, nil
	}
}

func (p *connPool) handshake(ctx context.Context, c *sharedConn, connect func(context.Context) (*ssh.Client, error)) {
	client, err := connect(ctx)
	p.mu.Lock()
	if err != nil {
		c.err = err
		c.canceled = errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil
		if p.conns[c.key] == c {
			delete(p.conns, c.key)
		}
	} else {
		c.client = client
	}
	close(c.ready)
	p.mu.Unlock()
	if err == nil {
		go c.watch()
	}
}

func (c *sharedConn) watch() {
	supervise(c.client, c.keepalive, c.died)
}
