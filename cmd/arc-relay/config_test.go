package main

import (
	"flag"
	"net"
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
split-tcp: off
status-interval: 30s
accounts:
  store: file:/var/lib/arc/accounts
  lease: 5m
tls:
  listen: 0.0.0.0:443
  handshake-timeout: 3s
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
	want.SplitTCP = "off"
	want.StatusInterval = 30 * time.Second
	want.Accounts.Store, want.Accounts.Lease = "file:/var/lib/arc/accounts", 5*time.Minute
	want.TLS.Listen, want.TLS.HandshakeTimeout = "0.0.0.0:443", 3*time.Second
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
		{"private-dns contradicted", "private-dns: true\nservices:\n  dns: false\n", "disagree"},
		{"mtu", "mtu: 576\n", "mtu 576"},
		{"tls and front", "tls:\n  listen: a\nfront:\n  listen: b\n", "exclusive"},
		{"front with store", "front:\n  listen: a\naccounts:\n  store: file:x\n", "front.listen needs tokens-file"},
		{"invite key without store", "accounts:\n  invite-key-file: k\n", "invite-key-file needs accounts.store"},
		{"bad listen", "listen: 4433\n", "listen:"},
		{"bad network", "network: 10.77.0.1\n", "network:"},
		{"bad dns", "dns: resolver\n", "dns:"},
		{"lease zero", "accounts:\n  lease: 0s\n", "accounts.lease 0s"},
		{"lease short", "accounts:\n  lease: 2m59s\n", "accounts.lease 2m59s: want at least 3m0s"},
		// A second document would go unread, deny list and all.
		{"second document", "listen: 0.0.0.0:4433\naccounts:\n  store: file:/a\n---\ndeny:\n  - 172.31.0.0/16\nsplit-tcp: services-only\n", "want one YAML document"},
		{"invalid second document", "listen: 0.0.0.0:4433\n---\nlisen: [\n", "want one YAML document"},
		{"empty second document", "listen: 0.0.0.0:4433\n---\n", "want one YAML document"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := readConfig(writeConfig(t, c.body), true)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%q: %v, want an error containing %q", c.body, err, c.want)
			}
		})
	}
}

// TestConfigOneDocument: a lone document may open with --- (and an empty
// file is no document), and the lease may be its minimum.
func TestConfigOneDocument(t *testing.T) {
	for _, body := range []string{"", "---\nlisten: 0.0.0.0:4433\n", "accounts:\n  lease: 3m\n"} {
		if _, _, err := readConfig(writeConfig(t, body), true); err != nil {
			t.Errorf("%q: %v", body, err)
		}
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

// Operator commands take the control directory and store from the
// relay's configuration only as a pair: one given on the command line that
// differs from the file needs the other given too, so neither half of the
// configured deployment is mixed with another.
func TestOperatorConfig(t *testing.T) {
	const ctl, store = "/run/arc-a", "file:/var/lib/arc/accounts"
	withStore := writeConfig(t, "accounts:\n  control: "+ctl+"\n  store: "+store+"\n")
	noStore := writeConfig(t, "accounts:\n  control: "+ctl+"\n")
	missing := filepath.Join(t.TempDir(), "none.yaml")
	for _, c := range []struct {
		name, config string
		args         []string
		control      string
		store        string
		err          string
	}{
		{"from the file", withStore, nil, ctl, store, ""},
		{"both given", withStore, []string{"-control", "/run/b", "-store", "file:/b"}, "/run/b", "file:/b", ""},
		{"same control", withStore, []string{"-control", ctl}, ctl, store, ""},
		{"same store", withStore, []string{"-store", store}, ctl, store, ""},
		{"other control", withStore, []string{"-control", "/run/b"}, "", "", "pass -store too"},
		{"other store", withStore, []string{"-store", "file:/b"}, "", "", "pass -control too"},
		{"other control, no store configured", noStore, []string{"-control", "/run/b"}, "/run/b", "", ""},
		{"a store, none configured", noStore, []string{"-store", "file:/b"}, "", "", "pass -control too"},
		{"no file", missing, []string{"-store", "file:/b"}, defaultControlDir, "file:/b", ""},
		{"no file, defaults", missing, nil, defaultControlDir, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			fs := flag.NewFlagSet("accounts", flag.ContinueOnError)
			s := fs.String("store", "", "")
			ctlDir := fs.String("control", defaultControlDir, "")
			fs.String("config", defaultConfig, "")
			if err := fs.Parse(c.args); err != nil {
				t.Fatal(err)
			}
			err := operatorConfig(fs, c.config, ctlDir, s)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err %v, want %q", err, c.err)
				}
				return
			}
			if err != nil || *ctlDir != c.control || *s != c.store {
				t.Errorf("control %q store %q err %v; want %q %q", *ctlDir, *s, err, c.control, c.store)
			}
		})
	}
}

// TestOperatorTargetCommands runs the operator commands, destructive ones
// and takeover among them, with half of another deployment's target. With
// a configured relay's control socket answering, and with no relay (the
// other store, which would be written directly), each is refused before
// it reaches either.
func TestOperatorTargetCommands(t *testing.T) {
	dir := t.TempDir()
	ctl := filepath.Join(dir, "production")
	if err := os.Mkdir(ctl, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(ctl, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reached := make(chan struct{}, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			reached <- struct{}{}
			c.Close()
		}
	}()
	prod := writeConfig(t, "accounts:\n  control: "+ctl+"\n  store: file:"+filepath.Join(dir, "production.store")+"\n")
	staging := "file:" + filepath.Join(dir, "staging.store")
	for _, c := range []struct {
		name string
		cmd  func([]string) error
		args []string
	}{
		{"revoke, other store", accountsCmd, []string{"-config", prod, "-store", staging, "revoke", "ops/laptop"}},
		{"takeover, other store", accountsCmd, []string{"-config", prod, "-store", staging, "takeover"}},
		{"remove, other control", accountsCmd, []string{"-config", prod, "-control", filepath.Join(dir, "staging"), "remove", "ops"}},
		{"takeover, other control", accountsCmd, []string{"-config", prod, "-control", filepath.Join(dir, "staging"), "takeover"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.cmd(c.args); err == nil || !strings.Contains(err.Error(), "pass -") {
				t.Fatalf("%v, want a refusal naming the missing flag", err)
			}
			select {
			case <-reached:
				t.Fatal("reached the configured relay's control socket")
			default:
			}
			for _, p := range []string{"staging.store", "staging", "production.store"} {
				if _, err := os.Stat(filepath.Join(dir, p)); err == nil {
					t.Fatalf("created %s", p)
				}
			}
		})
	}
}

// TestPrivateDNSSetting: private-dns turns the private resolver on or
// off, by default on; services.dns, its former name, still does, and
// may repeat private-dns but not contradict it. dns stays the upstream.
func TestPrivateDNSSetting(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		want bool
	}{
		{"", true},
		{"private-dns: false\n", false},
		{"private-dns: true\n", true},
		{"services:\n  dns: false\n", false},
		{"private-dns: false\nservices:\n  dns: false\n", false},
		{"dns: 192.0.2.53\n", true},
	} {
		p := filepath.Join(t.TempDir(), "relay.yaml")
		if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		c, _, err := readConfig(p, true)
		if err != nil {
			t.Fatalf("%q: %v", tc.yaml, err)
		}
		if got := c.privateDNS(); got != tc.want {
			t.Errorf("%q: private resolver %v, want %v", tc.yaml, got, tc.want)
		}
	}
}

// TestRetiredServiceSettings: a file written for the service data plane
// still starts the relay. Its limits are ignored, each named for a
// warning, and split-tcp: services-only refuses streams, as off does.
func TestRetiredServiceSettings(t *testing.T) {
	p := writeConfig(t, `split-tcp: services-only
accounts:
  store: file:/var/lib/arc/accounts
services:
  dns: true
  max-streams-per-session: 64
  max-conns-per-service: 512
  max-conns: 2048
`)
	c, _, err := readConfig(p, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"services.max-streams-per-session", "services.max-conns-per-service", "services.max-conns", "split-tcp: services-only"}
	if got := c.retiredKeys(); !reflect.DeepEqual(got, want) {
		t.Errorf("retired keys %q, want %q", got, want)
	}
	if !c.noStreams() || !c.privateDNS() {
		t.Errorf("noStreams %v, privateDNS %v", c.noStreams(), c.privateDNS())
	}
	if d := defaultRelayConfig(); len(d.retiredKeys()) != 0 || d.noStreams() {
		t.Errorf("defaults: retired %q, noStreams %v", d.retiredKeys(), d.noStreams())
	}
}
