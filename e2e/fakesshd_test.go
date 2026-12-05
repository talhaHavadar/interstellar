package e2e

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
)

type sshdMode int

const (
	modeKeyCode sshdMode = iota
	modeKeyPasswordCodeOneRound
	modePasswordCodeTwoRounds
	modePasswordOnly
	modePasswordMethod
)

const (
	sshdPassword = "hunter2-pw"
	sshdTOTP     = "739204"
)

// fakeSSHD is an in-process SSH server that requires a TOTP-like code. Like
// PAM it re-asks after a wrong code (up to three times), so a client that
// retries blindly shows up in codeAttempts.
type fakeSSHD struct {
	Addr        string
	Host, Port  string
	hostSigner  ssh.Signer // the ed25519 key clients pin
	ecdsaSigner ssh.Signer // also served, like a stock OpenSSH host
	clientPub   ssh.PublicKey
	mode        sshdMode

	mu        sync.Mutex
	code      string
	usedCode  map[string]bool
	rotations int
	conns     []net.Conn

	handshakes   atomic.Int32 // connections that completed authentication
	codeAttempts atomic.Int32
	pwAttempts   atomic.Int32
	blackhole    atomic.Bool
	release      chan struct{}

	password         string
	hosts            map[string]string // fake hostname -> real address, for direct-tcpip
	refuseForwarding atomic.Bool
	forwardedMu      sync.Mutex
	forwarded        []string
}

func (d *fakeSSHD) Resolve(name, addr string) {
	d.forwardedMu.Lock()
	d.hosts[name] = addr
	d.forwardedMu.Unlock()
}

func (d *fakeSSHD) Forwarded() []string {
	d.forwardedMu.Lock()
	defer d.forwardedMu.Unlock()
	return append([]string(nil), d.forwarded...)
}

func genKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, pem.EncodeToMemory(block)
}

func startFakeSSHD(t *testing.T, mode sshdMode, clientPub ssh.PublicKey) *fakeSSHD {
	t.Helper()
	hostSigner, _ := genKey(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	d := &fakeSSHD{
		Addr: ln.Addr().String(), Host: host, Port: port,
		hostSigner: hostSigner, ecdsaSigner: ecSigner, clientPub: clientPub, mode: mode,
		password: sshdPassword, hosts: map[string]string{}, code: sshdTOTP, usedCode: map[string]bool{}, release: make(chan struct{}),
	}
	t.Cleanup(func() {
		close(d.release)
		ln.Close()
		d.DropAll()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			d.conns = append(d.conns, c)
			d.mu.Unlock()
			go d.serve(c)
		}
	}()
	return d
}

func (d *fakeSSHD) HostKeyLine() string {
	return string(ssh.MarshalAuthorizedKey(d.hostSigner.PublicKey()))
}

func (d *fakeSSHD) Code() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.code
}

func (d *fakeSSHD) RotateCode() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rotations++
	d.code = fmt.Sprintf("%06d", 500000+d.rotations*13)
	return d.code
}

func (d *fakeSSHD) DropAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.conns {
		c.Close()
	}
	d.conns = nil
}

func (d *fakeSSHD) codeOK(answer string) bool {
	d.codeAttempts.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	if answer != d.code || d.usedCode[answer] {
		return false
	}
	d.usedCode[answer] = true
	return true
}

func (d *fakeSSHD) ask(c ssh.KeyboardInteractiveChallenge, name string, prompts ...string) ([]string, error) {
	echos := make([]bool, len(prompts))
	return c(name, "", prompts, echos)
}

func (d *fakeSSHD) verifyLoop(user string, check func() (bool, error)) error {
	for i := 0; i < 3; i++ {
		ok, err := check()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return fmt.Errorf("authentication failed for %s", user)
}

func (d *fakeSSHD) kiCallback(conn ssh.ConnMetadata, c ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	user := conn.User()
	pwPrompt := fmt.Sprintf("(%s@fakehost) Password: ", user)
	codePrompt := fmt.Sprintf("(%s@fakehost) Verification code: ", user)

	switch d.mode {
	case modeKeyCode:
		err := d.verifyLoop(user, func() (bool, error) {
			a, err := d.ask(c, "", codePrompt)
			if err != nil {
				return false, err
			}
			return d.codeOK(a[0]), nil
		})
		return nil, err
	case modeKeyPasswordCodeOneRound:
		err := d.verifyLoop(user, func() (bool, error) {
			a, err := d.ask(c, "", pwPrompt, codePrompt)
			if err != nil {
				return false, err
			}
			d.pwAttempts.Add(1)
			return a[0] == d.password && d.codeOK(a[1]), nil
		})
		return nil, err
	case modePasswordCodeTwoRounds:
		err := d.verifyLoop(user, func() (bool, error) {
			a, err := d.ask(c, "", pwPrompt)
			if err != nil {
				return false, err
			}
			d.pwAttempts.Add(1)
			return a[0] == d.password, nil
		})
		if err != nil {
			return nil, err
		}
		err = d.verifyLoop(user, func() (bool, error) {
			a, err := d.ask(c, "", codePrompt)
			if err != nil {
				return false, err
			}
			return d.codeOK(a[0]), nil
		})
		return nil, err
	default:
		return nil, d.verifyLoop(user, func() (bool, error) {
			a, err := d.ask(c, "", pwPrompt)
			if err != nil {
				return false, err
			}
			d.pwAttempts.Add(1)
			return a[0] == d.password, nil
		})
	}
}

func (d *fakeSSHD) serve(nc net.Conn) {
	cfg := &ssh.ServerConfig{}
	cfg.AddHostKey(d.ecdsaSigner)
	cfg.AddHostKey(d.hostSigner)

	kiNext := ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: d.kiCallback}
	switch d.mode {
	case modeKeyCode, modeKeyPasswordCodeOneRound:
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) != string(d.clientPub.Marshal()) {
				return nil, fmt.Errorf("unknown key")
			}
			return nil, &ssh.PartialSuccessError{Next: kiNext}
		}
	case modePasswordMethod:
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			d.pwAttempts.Add(1)
			if string(pw) != d.password {
				return nil, fmt.Errorf("wrong password")
			}
			return nil, nil
		}
	default:
		cfg.KeyboardInteractiveCallback = d.kiCallback
	}

	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		nc.Close()
		return
	}
	d.handshakes.Add(1)
	go func() {
		for r := range reqs {
			if d.blackhole.Load() {
				<-d.release
				return
			}
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	for nch := range chans {
		if nch.ChannelType() == "direct-tcpip" {
			go d.forward(nch)
			continue
		}
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go d.session(ch, creqs)
	}
	sc.Close()
}

func (d *fakeSSHD) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range reqs {
		if r.Type != "exec" {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(r.Payload, &payload); err != nil {
			_ = r.Reply(false, nil)
			return
		}
		_ = r.Reply(true, nil)
		fmt.Fprintf(ch, "FakeOS fakehost 6.1.0-test x86_64 (ran: %s)\n", payload.Command)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		return
	}
}

func (d *fakeSSHD) forward(nch ssh.NewChannel) {
	var p struct {
		Host     string
		Port     uint32
		OrigAddr string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nch.ExtraData(), &p); err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	d.forwardedMu.Lock()
	d.forwarded = append(d.forwarded, net.JoinHostPort(p.Host, fmt.Sprint(p.Port)))
	target, ok := d.hosts[p.Host]
	d.forwardedMu.Unlock()
	if d.refuseForwarding.Load() {
		_ = nch.Reject(ssh.Prohibited, "open failed")
		return
	}
	if !ok {
		if net.ParseIP(p.Host) == nil {
			_ = nch.Reject(ssh.ConnectionFailed, "no such host")
			return
		}
		target = net.JoinHostPort(p.Host, fmt.Sprint(p.Port))
	}
	up, err := net.Dial("tcp", target)
	if err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nch.Accept()
	if err != nil {
		up.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		_, _ = io.Copy(up, ch)
		up.Close()
	}()
	_, _ = io.Copy(ch, up)
	ch.Close()
	up.Close()
}

func marshalAuthorized(s ssh.Signer) []byte { return ssh.MarshalAuthorizedKey(s.PublicKey()) }
