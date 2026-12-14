package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testFlags is a FlagSet shaped like run's, as far as these tests need.
type testFlags struct {
	fs       *flag.FlagSet
	config   *string
	listen   *string
	tlsList  *string
	maxTotal *int
	only     *bool
	lease    *time.Duration
	deny     []string
}

func newTestFlags() *testFlags {
	f := &testFlags{fs: flag.NewFlagSet("run", flag.ContinueOnError)}
	f.fs.SetOutput(io.Discard)
	f.listen = f.fs.String("listen", "0.0.0.0:4433", "")
	f.tlsList = f.fs.String("tls-listen", "", "")
	f.maxTotal = f.fs.Int("max-service-total", 4096, "")
	f.only = f.fs.Bool("split-tcp-services-only", false, "")
	f.lease = f.fs.Duration("accounts-lease", time.Minute, "")
	f.fs.Func("deny", "", func(v string) error { f.deny = append(f.deny, v); return nil })
	f.config = configFlag(f.fs)
	return f
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "relay.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigSetsFlags(t *testing.T) {
	p := writeConfig(t, `# a relay
listen: 0.0.0.0:5000
tls:
  listen: 0.0.0.0:443
max-service-total: 2048
split-tcp-services-only: true
accounts-lease: 90s
deny:
  - 172.31.0.0/16
  - 10.0.0.0/8
`)
	f := newTestFlags()
	got, err := loadConfig(f.fs, f.config, []string{"-config", p, "-max-service-total", "10"})
	if err != nil {
		t.Fatal(err)
	}
	if got != p {
		t.Errorf("config read: %q, want %q", got, p)
	}
	if *f.listen != "0.0.0.0:5000" || *f.tlsList != "0.0.0.0:443" || !*f.only || *f.lease != 90*time.Second {
		t.Errorf("settings not applied: listen %q tls-listen %q only %v lease %v", *f.listen, *f.tlsList, *f.only, *f.lease)
	}
	if *f.maxTotal != 10 {
		t.Errorf("max-service-total %d: the command line must override the file", *f.maxTotal)
	}
	if strings.Join(f.deny, ",") != "172.31.0.0/16,10.0.0.0/8" {
		t.Errorf("deny %v", f.deny)
	}
}

// A repeatable flag given on the command line replaces the file's list
// rather than adding to it.
func TestConfigRepeatableOverridden(t *testing.T) {
	p := writeConfig(t, "deny: [172.31.0.0/16]\n")
	f := newTestFlags()
	if _, err := loadConfig(f.fs, f.config, []string{"-config", p, "-deny", "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.deny, ",") != "10.0.0.0/8" {
		t.Errorf("deny %v", f.deny)
	}
}

func TestConfigMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "relay.yaml")
	// The default path, absent: no error, defaults apply.
	f := newTestFlags()
	*f.config = missing // as if it were the default
	if got, err := loadConfig(f.fs, f.config, nil); err != nil || got != "" || *f.listen != "0.0.0.0:4433" {
		t.Errorf("absent default: %q %v, listen %q", got, err, *f.listen)
	}
	// Named with -config, absent: an error.
	f = newTestFlags()
	if _, err := loadConfig(f.fs, f.config, []string{"-config", missing}); err == nil {
		t.Error("a missing -config file was ignored")
	}
	// -config '': none read.
	f = newTestFlags()
	if got, err := loadConfig(f.fs, f.config, []string{"-config", ""}); err != nil || got != "" {
		t.Errorf("-config '': %q %v", got, err)
	}
	// Empty file: nothing set.
	f = newTestFlags()
	p := writeConfig(t, "# nothing yet\n")
	if _, err := loadConfig(f.fs, f.config, []string{"-config", p}); err != nil || *f.listen != "0.0.0.0:4433" {
		t.Errorf("empty file: %v, listen %q", err, *f.listen)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"unknown", "listen: x\nmax-servce-total: 3\n", ":2: unknown setting max-servce-total"},
		{"unknown nested", "tls:\n  lisen: x\n", ":2: unknown setting tls-lisen"},
		{"bad value", "max-service-total: lots\n", ":1: max-service-total"},
		{"list for one value", "listen: [a, b]\n", ":1: listen takes one value, not a list"},
		{"null", "listen:\n", ":1: listen has no value"},
		{"twice", "tls-listen: a\ntls:\n  listen: b\n", ":3: tls-listen set again (first at line 1)"},
		{"config", "config: /etc/other.yaml\n", ":1: config cannot name another configuration"},
		{"not a map", "- listen\n", ":1: want a map of settings"},
		{"syntax", "listen: [\n", "relay.yaml"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newTestFlags()
			_, err := loadConfig(f.fs, f.config, []string{"-config", writeConfig(t, c.body)})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%q: %v, want an error containing %q", c.body, err, c.want)
			}
		})
	}
}

// Operator commands take the settings they share with run, and ignore
// run's others.
func TestSharedConfig(t *testing.T) {
	p := writeConfig(t, "accounts:\n  control: /run/arc-a\n  store: file:/var/lib/arc/accounts\nmax-service-total: 2\n")
	newFS := func() (*flag.FlagSet, *string, *string) {
		fs := flag.NewFlagSet("accounts", flag.ContinueOnError)
		store := fs.String("store", "", "")
		control := fs.String("control", defaultControlDir, "")
		fs.String("config", defaultConfig, "")
		return fs, store, control
	}
	mirrors := map[string]string{"control": "accounts-control", "store": "accounts-store"}
	fs, store, control := newFS()
	fs.Parse([]string{"-config", p})
	if err := sharedConfig(fs, p, mirrors); err != nil {
		t.Fatal(err)
	}
	if *control != "/run/arc-a" || *store != "file:/var/lib/arc/accounts" {
		t.Errorf("control %q store %q", *control, *store)
	}
	fs, _, control = newFS()
	fs.Parse([]string{"-config", p, "-control", "/run/other"})
	if err := sharedConfig(fs, p, mirrors); err != nil || *control != "/run/other" {
		t.Errorf("-control given: %q %v", *control, err)
	}
	// No configuration: the defaults stand.
	fs, _, control = newFS()
	missing := filepath.Join(t.TempDir(), "none.yaml")
	if err := sharedConfig(fs, missing, mirrors); err != nil || *control != defaultControlDir {
		t.Errorf("no configuration: %q %v", *control, err)
	}
}
