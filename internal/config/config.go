// Package config loads the interstellar server configuration.
package config

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/talhaHavadar/interstellar/internal/policy"
)

// Config is the interstellard configuration file (YAML).
type Config struct {
	// Listen is the HTTP address for the streamable MCP endpoint. Defaults
	// to loopback; bind a routable address deliberately (and put auth in
	// front of it) when exposing the gateway beyond the host.
	Listen string `yaml:"listen"`
	// PublicURL is the base URL users reach this gateway's HTTP listener at,
	// used for the interactive authentication pages it serves. Set it when
	// that differs from Listen (e.g. a container bound to 0.0.0.0:8420 that
	// users reach on http://127.0.0.1:8420). Defaults to http://<Listen>, with
	// a wildcard host replaced by 127.0.0.1.
	PublicURL string `yaml:"public_url"`
	// ChallengeTimeout is how long an interactive authentication challenge
	// (e.g. a TOTP code) waits for the user before the link bring-up fails.
	// Keep it well under the remote side's login grace time (sshd: 120s).
	ChallengeTimeout time.Duration `yaml:"challenge_timeout"`
	// WormholeDir is scanned for wormhole plugin executables at startup.
	WormholeDir string `yaml:"wormhole_dir"`
	// AuditLog is the JSONL file every tool call is appended to.
	AuditLog string `yaml:"audit_log"`
	// MCPKeepAlive is the idle interval after which the HTTP listener writes
	// an SSE comment line to an open response stream. The bytes keep client
	// idle read timeouts (e.g. hermes-agent's 300 s httpx read) from firing
	// during long tool calls that would otherwise leave the stream silent.
	// Comment lines are valid in every protocol version, unlike MCP ping
	// requests, which clients on 2026-07-28 or later do not serve and drop
	// the connection over. The gateway therefore never pings in HTTP mode.
	// Zero disables the comments. Stdio ignores this setting: a local pipe has
	// no idle timeout, and pings there are off unless --mcp-keepalive is set.
	MCPKeepAlive time.Duration `yaml:"mcp_keepalive"`
	// Targets are admin-defined endpoints a tool can be pointed at: each
	// binds a wormhole's provided port to a configuration, optionally
	// routed through other targets. Keyed by target name.
	Targets map[string]Target `yaml:"targets"`
	Policy  policy.Config     `yaml:"policy"`
}

// Target binds a wormhole's provided port to admin configuration. Agents
// reference targets by name when calling a tool that needs a linked port;
// they never supply the configuration themselves.
type Target struct {
	// Wormhole providing the port.
	Wormhole string `yaml:"wormhole"`
	// Port is the name of the provided port on that wormhole.
	Port string `yaml:"port"`
	// Config is opaque admin configuration passed to the wormhole when the
	// link is opened (e.g. SSH host/user/key, VPN profile path).
	Config map[string]any `yaml:"config"`
	// Via routes this target's link through other targets: it maps a
	// required port name on the providing wormhole to the target name that
	// satisfies it (e.g. ssh's "net" port -> a vpn target).
	Via map[string]string `yaml:"via"`
	// IdleTimeout is how long the link is kept warm after its last release,
	// for reuse across calls. Zero uses the server default.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// OpenTimeout bounds how long bringing this link up may take. Zero uses
	// the server default (generous, to allow for slow tunnels).
	OpenTimeout time.Duration `yaml:"open_timeout"`
	// Visible controls whether AI agents see this target when listing
	// candidates for a tool's required port and in interstellar__status.
	// Defaults to true. Set to false to hide pure routing facilitators
	// (jump hosts, transport tunnels) — they remain fully usable as `via:`
	// upstreams for other targets.
	Visible *bool `yaml:"visible"`
}

// IsVisible reports whether the target should be exposed to MCP agents.
// Targets default to visible; setting `visible: false` in the config hides
// them from tool target enums and from interstellar__status.
func (t Target) IsVisible() bool { return t.Visible == nil || *t.Visible }

// reservedConfigKeys are target-level field names that must not appear inside
// a target's `config:` block. Catching them turns a silent misindentation
var reservedConfigKeys = []string{"via", "wormhole", "idle_timeout", "open_timeout", "visible"}

// Validate checks the configuration for structural mistakes that YAML itself
// won't catch — chiefly target-level keys accidentally nested under config.
func (c *Config) Validate() error {
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("public_url %q must be an http(s) URL such as http://127.0.0.1:8420", c.PublicURL)
		}
	}
	if c.ChallengeTimeout < 0 {
		return fmt.Errorf("challenge_timeout must not be negative")
	}
	for name, t := range c.Targets {
		if t.IdleTimeout < 0 {
			return fmt.Errorf("target %q: idle_timeout must not be negative", name)
		}
		if t.OpenTimeout < 0 {
			return fmt.Errorf("target %q: open_timeout must not be negative", name)
		}
		for _, key := range reservedConfigKeys {
			if _, ok := t.Config[key]; ok {
				return fmt.Errorf("target %q: %q is a target-level field but is nested under config "+
					"(check your indentation — it should be at the same level as wormhole/port/config)", name, key)
			}
		}
	}
	return nil
}

// Default returns the configuration used when no file is given.
func Default() *Config {
	return &Config{
		Listen:       "127.0.0.1:8420",
		AuditLog:     "interstellar-audit.jsonl",
		MCPKeepAlive: 30 * time.Second,
		Targets:      map[string]Target{},
	}
}

// Load reads the YAML file at path over the defaults. Unknown fields are
// rejected so a typo in the config fails at startup instead of being
// silently ignored.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parsing config %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) BaseURL() string {
	if c.PublicURL != "" {
		return c.PublicURL
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return "http://" + c.Listen
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}
