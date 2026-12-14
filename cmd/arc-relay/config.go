package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/engine"
)

// defaultConfig is the configuration file arc-relay reads when -config is
// not given. Its absence is no error: the defaults then apply.
const defaultConfig = "/etc/arc/relay.yaml"

// configFlag registers -config on fs.
func configFlag(fs *flag.FlagSet) *string {
	return fs.String("config", defaultConfig, "the relay's YAML configuration (README, \"Relay configuration\"); "+
		"a missing default file is ignored, and -config '' reads none")
}

// Config is the relay's configuration, read from YAML. Zero values are
// not defaults: defaultRelayConfig fills those, and a file overrides
// only the keys it sets.
type Config struct {
	Listen          string         `yaml:"listen"`            // UDP address
	KeyFile         string         `yaml:"key-file"`          // static private key, from genkey
	ResetSecretFile string         `yaml:"reset-secret-file"` // stateless reset secret; created if missing
	Network         string         `yaml:"network"`           // relay tunnel address and client network
	MTU             int            `yaml:"mtu"`
	TUN             string         `yaml:"tun"`  // TUN interface name
	DNS             string         `yaml:"dns"`  // IPv4 resolver offered to clients
	Deny            []netip.Prefix `yaml:"deny"` // IPv4 prefixes no client may reach
	TokensFile      string         `yaml:"tokens-file"`
	DiagnosticsDir  string         `yaml:"diagnostics-dir"` // keeps clients' diagnostics uploads
	StatusInterval  time.Duration  `yaml:"status-interval"` // logs each session's paths; 0: off

	Offload    bool   `yaml:"offload"`    // UDP GSO/GRO
	Redundancy bool   `yaml:"redundancy"` // honor clients' requests to duplicate downlink traffic
	FEC        bool   `yaml:"fec"`        // forward error correction for clients' traffic
	SplitTCP   string `yaml:"split-tcp"`  // all, services-only or off

	Accounts AccountsConfig `yaml:"accounts"`
	TLS      TLSConfig      `yaml:"tls"`
	Front    FrontConfig    `yaml:"front"`
	Limits   LimitsConfig   `yaml:"limits"`
	Services ServicesConfig `yaml:"services"`
}

// AccountsConfig keeps accounts in a store, instead of tokens-file.
type AccountsConfig struct {
	Store         string        `yaml:"store"`           // s3://BUCKET/KEY or file:PATH
	Control       string        `yaml:"control"`         // directory of the control socket and writer lock
	Holder        string        `yaml:"holder"`          // this relay's name in the writer lease
	Lease         time.Duration `yaml:"lease"`           // writer lease length
	InviteKeyFile string        `yaml:"invite-key-file"` // lets devices mint invites; created if missing
}

// TLSConfig is the TLS/TCP carrier listener, and the certificate and
// bounds every stream carrier listener (TLS or front) shares.
type TLSConfig struct {
	Listen            string        `yaml:"listen"`
	Cert              string        `yaml:"cert"`
	Key               string        `yaml:"key"`
	Camouflage        bool          `yaml:"camouflage"` // accept browsers' ALPN
	HandshakeTimeout  time.Duration `yaml:"handshake-timeout"`
	MaxConns          int           `yaml:"max-conns"`
	MaxHandshakes     int           `yaml:"max-handshakes"`
	MaxConnsPerSource int           `yaml:"max-conns-per-source"`
}

// FrontConfig is the fail-closed HTTPS front, exclusive with tls.listen.
type FrontConfig struct {
	Listen string `yaml:"listen"`
	Site   string `yaml:"site"` // cover content directory
}

// LimitsConfig bounds sessions and handshake work.
type LimitsConfig struct {
	Sessions            int `yaml:"sessions"`
	PendingHandshakes   int `yaml:"pending-handshakes"`
	HandshakesPerSecond int `yaml:"handshakes-per-second"`
	HandshakesPerSource int `yaml:"handshakes-per-source"`
}

// ServicesConfig bounds service connections.
type ServicesConfig struct {
	MaxStreamsPerSession int `yaml:"max-streams-per-session"`
	MaxConnsPerService   int `yaml:"max-conns-per-service"`
	MaxConns             int `yaml:"max-conns"`
}

// defaultRelayConfig is the configuration with no file.
func defaultRelayConfig() Config {
	return Config{
		Listen: "0.0.0.0:4433", KeyFile: "relay.key", ResetSecretFile: "reset.secret",
		Network: "10.77.0.1/16", MTU: 1280, TUN: "arc0", TokensFile: "tokens",
		Offload: true, Redundancy: true, FEC: true, SplitTCP: "all",
		Accounts: AccountsConfig{Control: defaultControlDir, Holder: defaultHolder(), Lease: accounts.DefaultLease},
		TLS: TLSConfig{Cert: "relay.crt", Key: "relay.tls.key", HandshakeTimeout: 10 * time.Second,
			MaxConns: 4096, MaxHandshakes: 128, MaxConnsPerSource: 64},
		Limits: LimitsConfig{Sessions: 1024, PendingHandshakes: 4096, HandshakesPerSecond: 256, HandshakesPerSource: 8},
		Services: ServicesConfig{MaxStreamsPerSession: engine.DefaultMaxServiceStreams,
			MaxConnsPerService: engine.DefaultMaxServiceConns, MaxConns: engine.DefaultMaxServiceTotal},
	}
}

// readConfig reads the configuration at path over the defaults: none for
// "", nor for a missing file unless explicit (named with -config). It
// returns the file read, if any. An unknown key is an error, so a typo
// is not silently ignored.
func readConfig(path string, explicit bool) (Config, string, error) {
	c := defaultRelayConfig()
	if path == "" {
		return c, "", nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return c, "", nil
	}
	if err != nil {
		return c, "", fmt.Errorf("config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return c, "", fmt.Errorf("%s: %w", path, err)
	}
	if err := c.validate(); err != nil {
		return c, "", fmt.Errorf("%s: %w", path, err)
	}
	return c, path, nil
}

// validate checks the settings that cannot work, or not together, before
// the relay starts.
func (c *Config) validate() error {
	l, s, t := c.Limits, c.Services, c.TLS
	switch {
	case c.SplitTCP != "all" && c.SplitTCP != "services-only" && c.SplitTCP != "off":
		return fmt.Errorf("split-tcp %q: want all, services-only or off", c.SplitTCP)
	case l.Sessions <= 0 || l.PendingHandshakes <= 0 || l.HandshakesPerSecond <= 0 || l.HandshakesPerSource <= 0:
		return errors.New("limits must be positive")
	case t.MaxConns <= 0 || t.MaxHandshakes <= 0 || t.MaxConnsPerSource <= 0 || t.HandshakeTimeout <= 0:
		return errors.New("tls limits and handshake-timeout must be positive")
	case s.MaxStreamsPerSession < 1 || s.MaxConnsPerService < 1 || s.MaxConns < 1:
		return errors.New("services limits must be at least 1")
	case c.MTU < 1280 || c.MTU > 65535:
		return fmt.Errorf("mtu %d: want 1280 to 65535", c.MTU)
	case t.Listen != "" && c.Front.Listen != "":
		return errors.New("tls.listen and front.listen are exclusive: the engine carries one stream carrier")
	case c.SplitTCP == "services-only" && c.Accounts.Store == "":
		return errors.New("split-tcp: services-only needs accounts.store, which holds the services")
	case c.Front.Listen != "" && c.Accounts.Store != "":
		return errors.New("front.listen needs tokens-file: the front admits by plaintext tokens, which accounts.store does not keep")
	case c.Accounts.InviteKeyFile != "" && c.Accounts.Store == "":
		return errors.New("accounts.invite-key-file needs accounts.store")
	}
	for i, p := range c.Deny {
		if !p.Addr().Is4() {
			return fmt.Errorf("deny %v: want an IPv4 prefix", p)
		}
		c.Deny[i] = p.Masked()
	}
	return nil
}

// operatorConfig fills an operator command's -control and -store from the
// relay's configuration (its -config), unless given on the command line.
func operatorConfig(fs *flag.FlagSet, path string, control, store *string) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	c, _, err := readConfig(path, given["config"])
	if err != nil {
		return err
	}
	if !given["control"] {
		*control = c.Accounts.Control
	}
	if !given["store"] {
		*store = c.Accounts.Store
	}
	return nil
}
