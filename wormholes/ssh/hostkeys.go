package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// hostKeyAlgorithms restricts the host key algorithms offered to the server to
// those of the keys we can verify. Without it the server picks its preferred
// key type, and a pinned ed25519 key fails against a host that also has ECDSA
// or RSA keys. nil means no restriction.
func hostKeyAlgorithms(cfg *sshConfig, addr string) ([]string, error) {
	switch {
	case cfg.InsecureSkipHostKeyCheck:
		return nil, nil
	case cfg.HostKey != "":
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cfg.HostKey))
		if err != nil {
			return nil, fmt.Errorf("parsing host_key: %w", err)
		}
		return algorithmsFor([]ssh.PublicKey{key}), nil
	case cfg.KnownHostsFile != "":
		keys, restrict, err := knownKeysFor(cfg.KnownHostsFile, addr)
		if err != nil {
			return nil, err
		}
		if !restrict || len(keys) == 0 {
			return nil, nil
		}
		return algorithmsFor(keys), nil
	}
	return nil, nil
}

func algorithmsFor(keys []ssh.PublicKey) []string {
	var out []string
	seen := map[string]bool{}
	add := func(a ...string) {
		for _, x := range a {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	for _, k := range keys {
		switch k.Type() {
		case ssh.KeyAlgoRSA:
			add(ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA)
		case ssh.CertAlgoRSAv01:
			add(ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSAv01)
		default:
			add(k.Type())
		}
	}
	return out
}

func knownKeysFor(file, addr string) (keys []ssh.PublicKey, restrict bool, err error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, false, fmt.Errorf("loading known_hosts_file: %w", err)
	}
	host := knownhosts.Normalize(addr)
	restrict = true
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		marker, hosts, key, _, _, perr := ssh.ParseKnownHosts([]byte(line))
		if perr != nil || !hostsMatch(hosts, host) {
			continue
		}
		switch marker {
		case "@cert-authority":
			restrict = false
		case "@revoked":
		default:
			keys = append(keys, key)
		}
	}
	return keys, restrict, sc.Err()
}

func hostsMatch(patterns []string, host string) bool {
	matched := false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		if !patternMatch(p, host) {
			continue
		}
		if neg {
			return false
		}
		matched = true
	}
	return matched
}

func patternMatch(p, host string) bool {
	if strings.HasPrefix(p, "|1|") {
		parts := strings.Split(p, "|")
		if len(parts) != 4 {
			return false
		}
		salt, err1 := base64.StdEncoding.DecodeString(parts[2])
		want, err2 := base64.StdEncoding.DecodeString(parts[3])
		if err1 != nil || err2 != nil {
			return false
		}
		mac := hmac.New(sha1.New, salt)
		mac.Write([]byte(host))
		return hmac.Equal(mac.Sum(nil), want)
	}
	return glob(strings.ToLower(p), strings.ToLower(host))
}

// glob matches with only * and ? as wildcards; brackets in "[host]:port" are
// literal.
func glob(p, s string) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for i := 0; i <= len(s); i++ {
				if glob(p[1:], s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(s) == 0 {
				return false
			}
		default:
			if len(s) == 0 || s[0] != p[0] {
				return false
			}
		}
		p, s = p[1:], s[1:]
	}
	return len(s) == 0
}
