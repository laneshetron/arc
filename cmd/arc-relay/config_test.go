package main

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "relay.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestConfigOverDefaults: a file sets only the keys it names, nested
// ones included, and the defaults stand for the rest.
func TestConfigOverDefaults(t *testing.T) {
	p := writeConfig(t, `# a relay
listen: 0.0.0.0:5000
deny:
  - 172.31.0.5/16
  - 10.0.0.0/8
fec: false
split-tcp: services-only
status-interval: 30s
accounts:
  store: file:/var/lib/arc/accounts
  lease: 90s
tls:
  listen: 0.0.0.0:443
  handshake-timeout: 3s
services:
  max-conns: 2048
`)
	c, got, err := readConfig(p, true)
	if err != nil {
		t.Fatal(err)
	}
	if got != p {
		t.Errorf("config read: %q, want %q", got, p)
	}
	want := defaultRelayConfig()
	want.Listen = "0.0.0.0:5000"
	want.Deny = []netip.Prefix{netip.MustParsePrefix("172.31.0.0/16"), netip.MustParsePrefix("10.0.0.0/8")} // masked
	want.FEC = false
	want.SplitTCP = "services-only"
	want.StatusInterval = 30 * time.Second
	want.Accounts.Store, want.Accounts.Lease = "file:/var/lib/arc/accounts", 90*time.Second
	want.TLS.Listen, want.TLS.HandshakeTimeout = "0.0.0.0:443", 3*time.Second
	want.Services.MaxConns = 2048
	if !reflect.DeepEqual(c, want) {
		t.Errorf("config\n got %+v\nwant %+v", c, want)
	}
}

func TestConfigMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "relay.yaml")
	// The default path, absent: no error, defaults apply.
	if c, got, err := readConfig(missing, false); err != nil || got != "" || !reflect.DeepEqual(c, defaultRelayConfig()) {
		t.Errorf("absent default: %q %v", got, err)
	}
	// Named with -config, absent: an error.
	if _, _, err := readConfig(missing, true); err == nil {
		t.Error("a missing -config file was ignored")
	}
	// -config '': none read.
	if _, got, err := readConfig("", true); err != nil || got != "" {
		t.Errorf("-config '': %q %v", got, err)
	}
	// Empty file: the defaults.
	p := writeConfig(t, "# nothing yet\n")
	if c, _, err := readConfig(p, true); err != nil || !reflect.DeepEqual(c, defaultRelayConfig()) {
		t.Errorf("empty file: %v", err)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"unknown", "listen: x\nmax-servce-total: 3\n", "line 2: field max-servce-total not found"},
		{"unknown nested", "tls:\n  lisen: x\n", "line 2: field lisen not found"},
		{"old flag name", "tls-listen: 0.0.0.0:443\n", "field tls-listen not found"},
		{"bad number", "limits:\n  sessions: lots\n", "line 2"},
		{"bad duration", "status-interval: soon\n", "line 1"},
		{"bad prefix", "deny: [172.31.0.0]\n", "no '/'"},
		{"ipv6 deny", "deny: ['fd00::/8']\n", "deny fd00::/8: want an IPv4 prefix"},
		{"list for one value", "listen: [a, b]\n", "line 1"},
		{"not a map", "- listen\n", "line 1"},
		{"syntax", "listen: [\n", "relay.yaml"},
		{"split-tcp", "split-tcp: some\n", `split-tcp "some"`},
		{"limits", "limits:\n  sessions: 0\n", "limits must be positive"},
		{"tls limits", "tls:\n  max-conns: -1\n", "tls limits"},
		{"services limits", "services:\n  max-conns: 0\n", "services limits"},
		{"mtu", "mtu: 576\n", "mtu 576"},
		{"tls and front", "tls:\n  listen: a\nfront:\n  listen: b\n", "exclusive"},
		{"services-only without store", "split-tcp: services-only\n", "needs accounts.store"},
		{"front with store", "front:\n  listen: a\naccounts:\n  store: file:x\n", "front.listen needs tokens-file"},
		{"invite key without store", "accounts:\n  invite-key-file: k\n", "invite-key-file needs accounts.store"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := readConfig(writeConfig(t, c.body), true)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%q: %v, want an error containing %q", c.body, err, c.want)
			}
		})
	}
}

// TestRunTakesNoSettings: run's only settings flag is -config; a former
// flag or a stray argument is refused rather than ignored.
func TestRunTakesNoSettings(t *testing.T) {
	if err := run([]string{"-config", "", "extra"}); err == nil || !strings.Contains(err.Error(), "configuration file") {
		t.Errorf("stray argument: %v", err)
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	configFlag(fs)
	if fs.Lookup("listen") != nil {
		t.Error("run still has -listen")
	}
}

// Operator commands take the store and control directory from the
// relay's configuration, unless given on the command line.
func TestOperatorConfig(t *testing.T) {
	p := writeConfig(t, "accounts:\n  control: /run/arc-a\n  store: file:/var/lib/arc/accounts\n")
	newFS := func() (*flag.FlagSet, *string, *string) {
		fs := flag.NewFlagSet("accounts", flag.ContinueOnError)
		store := fs.String("store", "", "")
		control := fs.String("control", defaultControlDir, "")
		fs.String("config", defaultConfig, "")
		return fs, store, control
	}
	fs, store, control := newFS()
	fs.Parse([]string{"-config", p})
	if err := operatorConfig(fs, p, control, store); err != nil {
		t.Fatal(err)
	}
	if *control != "/run/arc-a" || *store != "file:/var/lib/arc/accounts" {
		t.Errorf("control %q store %q", *control, *store)
	}
	fs, store, control = newFS()
	fs.Parse([]string{"-config", p, "-control", "/run/other"})
	if err := operatorConfig(fs, p, control, store); err != nil || *control != "/run/other" || *store != "file:/var/lib/arc/accounts" {
		t.Errorf("-control given: %q %q %v", *control, *store, err)
	}
	// No configuration: the defaults stand.
	fs, store, control = newFS()
	missing := filepath.Join(t.TempDir(), "none.yaml")
	if err := operatorConfig(fs, missing, control, store); err != nil || *control != defaultControlDir || *store != "" {
		t.Errorf("no configuration: %q %q %v", *control, *store, err)
	}
}
