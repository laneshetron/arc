package tun

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// fakeCommands records commands instead of running them. fail returns the
// error a command should fail with, or nil.
func fakeCommands(t *testing.T, fail func(cmd string) error) *[]string {
	var calls []string
	saved := command
	command = func(stdin, name string, args ...string) error {
		cmd := strings.Join(append([]string{name}, args...), " ")
		if stdin != "" {
			cmd += " <<" + strings.ReplaceAll(strings.TrimSpace(stdin), "\n", "; ")
		}
		calls = append(calls, cmd)
		if fail != nil {
			return fail(cmd)
		}
		return nil
	}
	t.Cleanup(func() { command = saved })
	return &calls
}

func TestConfigureAndReconnect(t *testing.T) {
	calls := fakeCommands(t, nil)
	d := &Device{name: "utun7"}
	if err := d.Configure(netip.MustParsePrefix("10.77.0.2/16"), 1280); err != nil {
		t.Fatal(err)
	}
	// Same network, new address: the route stays.
	if err := d.Configure(netip.MustParsePrefix("10.77.0.9/16"), 1280); err != nil {
		t.Fatal(err)
	}
	// A different network: the old route goes.
	if err := d.Configure(netip.MustParsePrefix("10.88.0.2/24"), 1400); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ifconfig utun7 inet 10.77.0.2 10.77.0.2 netmask 255.255.0.0 mtu 1280 up",
		"route -n add -inet -net 10.77.0.0/16 -interface utun7",
		"ifconfig utun7 inet 10.77.0.9 10.77.0.9 netmask 255.255.0.0 mtu 1280 up",
		"route -n add -inet -net 10.77.0.0/16 -interface utun7",
		"route -n delete -inet -net 10.77.0.0/16",
		"ifconfig utun7 inet 10.88.0.2 10.88.0.2 netmask 255.255.255.0 mtu 1400 up",
		"route -n add -inet -net 10.88.0.0/24 -interface utun7",
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("commands:\n%s", strings.Join(*calls, "\n"))
	}
}

func TestAddRouteReplacesExisting(t *testing.T) {
	calls := fakeCommands(t, func(cmd string) error {
		if strings.Contains(cmd, " add ") {
			return errors.New("route: writing to routing socket: File exists")
		}
		return nil
	})
	d := &Device{name: "utun7"}
	if err := d.AddRoute(netip.MustParsePrefix("198.51.100.7/24")); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"route -n add -inet -net 198.51.100.0/24 -interface utun7",
		"route -n change -inet -net 198.51.100.0/24 -interface utun7",
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("commands:\n%s", strings.Join(*calls, "\n"))
	}
	if err := d.AddRoute(netip.MustParsePrefix("2001:db8::/32")); err == nil {
		t.Fatal("IPv6 route accepted")
	}
}

func TestFullTunnelRoutesAndCleanup(t *testing.T) {
	calls := fakeCommands(t, nil)
	d := &Device{name: "utun7"}
	cleanup, err := d.FullTunnel(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"route -n add -inet -net 0.0.0.0/1 -interface utun7",
		"route -n add -inet -net 128.0.0.0/1 -interface utun7",
		"route -n add -inet6 -net ::/1 ::1 -reject",
		"route -n add -inet6 -net 8000::/1 ::1 -reject",
		"route -n delete -inet -net 0.0.0.0/1",
		"route -n delete -inet -net 128.0.0.0/1",
		"route -n delete -inet6 -net ::/1",
		"route -n delete -inet6 -net 8000::/1",
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("commands:\n%s", strings.Join(*calls, "\n"))
	}
}

func TestFullTunnelUndoesPartialSetup(t *testing.T) {
	failure := errors.New("route: writing to routing socket: Network is unreachable")
	calls := fakeCommands(t, func(cmd string) error {
		if strings.Contains(cmd, "add -inet6 -net ::/1") {
			return failure
		}
		return nil
	})
	d := &Device{name: "utun7"}
	if cleanup, err := d.FullTunnel(0, 0); cleanup != nil || !errors.Is(err, failure) {
		t.Fatalf("FullTunnel: %v", err)
	}
	want := []string{
		"route -n add -inet -net 0.0.0.0/1 -interface utun7",
		"route -n add -inet -net 128.0.0.0/1 -interface utun7",
		"route -n add -inet6 -net ::/1 ::1 -reject",
		"route -n delete -inet -net 0.0.0.0/1",
		"route -n delete -inet -net 128.0.0.0/1",
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("commands:\n%s", strings.Join(*calls, "\n"))
	}
}

func TestConfigureDNSDarwin(t *testing.T) {
	calls := fakeCommands(t, nil)
	d := &Device{name: "utun7"}
	if _, err := d.ConfigureDNS(netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("DNS configured before the interface")
	}
	d.addr = netip.MustParsePrefix("10.77.0.2/16")
	cleanup, err := d.ConfigureDNS(netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	// A reconnect with the same resolver changes nothing.
	if _, err := d.ConfigureDNS(netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"scutil <<d.init; d.add ServerAddresses * 1.1.1.1; set State:/Network/Service/arc/DNS; " +
			"d.init; d.add Addresses * 10.77.0.2; d.add Router 10.77.0.2; d.add InterfaceName utun7; " +
			"d.add OverridePrimary # 1; set State:/Network/Service/arc/IPv4; quit",
		"scutil <<remove State:/Network/Service/arc/IPv4; remove State:/Network/Service/arc/DNS; quit",
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("commands:\n%s", strings.Join(*calls, "\n"))
	}
	if d.dns.current.IsValid() {
		t.Fatal("resolver still recorded after cleanup")
	}
}

func TestParseRouteInterface(t *testing.T) {
	out := []byte(`   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`)
	if name, err := parseRouteInterface(out); err != nil || name != "en0" {
		t.Fatalf("got %q, %v", name, err)
	}
	if _, err := parseRouteInterface([]byte("route: writing to routing socket: not in table\n")); err == nil {
		t.Fatal("no default route parsed as one")
	}
}

// fakeRouteTable makes routeTable return table.
func fakeRouteTable(t *testing.T, table string) {
	saved := routeTable
	routeTable = func() ([]byte, error) { return []byte(table), nil }
	t.Cleanup(func() { routeTable = saved })
}

// TestServiceRoute: the service subnet's route replaces the previous
// session's, and the zero prefix removes it.
func TestServiceRoute(t *testing.T) {
	calls := fakeCommands(t, nil)
	fakeRouteTable(t, netstatSample)
	d := &Device{name: "utun7"}
	for _, p := range []string{"172.21.0.0/16", "172.21.0.0/16", "100.64.0.0/16"} {
		if err := d.SetServiceRoute(netip.MustParsePrefix(p)); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SetServiceRoute(netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"route -n add -inet -net 172.21.0.0/16 -interface utun7",
		"route -n delete -inet -net 172.21.0.0/16 -interface utun7",
		"route -n add -inet -net 100.64.0.0/16 -interface utun7",
		"route -n delete -inet -net 100.64.0.0/16 -interface utun7",
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("commands:\n%s", strings.Join(*calls, "\n"))
	}
}

// TestServiceRouteOverlap: a subnet overlapping a route through another
// interface, covering it, inside it or equal to it, is refused without
// touching the routing table, and nothing is recorded as routed.
func TestServiceRouteOverlap(t *testing.T) {
	calls := fakeCommands(t, nil)
	fakeRouteTable(t, netstatSample)
	for _, p := range []string{"10.78.0.0/16", "172.20.0.0/16", "192.168.1.0/24", "192.168.1.0/30"} {
		d := &Device{name: "utun7"}
		if err := d.SetServiceRoute(netip.MustParsePrefix(p)); err == nil || !strings.Contains(err.Error(), "overlaps") {
			t.Errorf("%s: %v", p, err)
		}
		if d.service.IsValid() {
			t.Errorf("%s: recorded %v as routed", p, d.service)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("commands:\n%s", strings.Join(*calls, "\n"))
	}

	// An exact route added since the table was read is not replaced.
	calls = fakeCommands(t, func(cmd string) error {
		if strings.Contains(cmd, " add ") {
			return errors.New("route: writing to routing socket: File exists")
		}
		return nil
	})
	d := &Device{name: "utun7"}
	if err := d.SetServiceRoute(netip.MustParsePrefix("172.21.0.0/16")); err == nil {
		t.Fatal("replaced the host's route")
	}
	for _, c := range *calls {
		if strings.Contains(c, " change ") {
			t.Errorf("ran %q", c)
		}
	}
	if d.service.IsValid() {
		t.Errorf("recorded %v as routed", d.service)
	}
}

// TestServiceRouteUnreadableTable: a routing table that cannot be read
// fully refuses the subnet rather than risk shadowing a route in it.
func TestServiceRouteUnreadableTable(t *testing.T) {
	calls := fakeCommands(t, nil)
	fakeRouteTable(t, "Routing tables\n\nInternet:\n") // no header: truncated
	d := &Device{name: "utun7"}
	if err := d.SetServiceRoute(netip.MustParsePrefix("172.21.0.0/16")); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("unreadable table: %v", err)
	}
	if len(*calls) != 0 || d.service.IsValid() {
		t.Fatalf("routed anyway: %v, tracking %v", *calls, d.service)
	}
}

// TestServiceRouteRemovalFails: a route that could not be removed stays
// recorded and is removed on the next call, including one for a session
// with no subnet; a route already gone counts as removed.
func TestServiceRouteRemovalFails(t *testing.T) {
	fakeRouteTable(t, netstatSample)
	failing := true
	calls := fakeCommands(t, func(cmd string) error {
		if failing && strings.Contains(cmd, " delete ") {
			return errors.New("route: writing to routing socket: Operation not permitted")
		}
		return nil
	})
	d := &Device{name: "utun7"}
	if err := d.SetServiceRoute(netip.MustParsePrefix("172.21.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if err := d.SetServiceRoute(netip.MustParsePrefix("100.64.0.0/16")); err == nil {
		t.Fatal("a failed removal was not reported")
	}
	if d.service != netip.MustParsePrefix("172.21.0.0/16") {
		t.Fatalf("tracking %v after a failed removal", d.service)
	}
	if err := d.SetServiceRoute(netip.Prefix{}); err == nil {
		t.Fatal("a failed removal was not reported")
	}
	failing = false
	if err := d.SetServiceRoute(netip.Prefix{}); err != nil || d.service.IsValid() {
		t.Fatalf("retry: %v, tracking %v", err, d.service)
	}
	if n := strings.Count(strings.Join(*calls, "\n"), "delete -inet -net 172.21.0.0/16"); n != 3 {
		t.Errorf("%d removals, want 3:\n%s", n, strings.Join(*calls, "\n"))
	}

	calls = fakeCommands(t, func(cmd string) error {
		if strings.Contains(cmd, " delete ") {
			return errors.New("route: writing to routing socket: not in table")
		}
		return nil
	})
	d = &Device{name: "utun7", service: netip.MustParsePrefix("172.21.0.0/16")}
	if err := d.SetServiceRoute(netip.Prefix{}); err != nil || d.service.IsValid() {
		t.Fatalf("route already gone: %v, tracking %v", err, d.service)
	}
}

// TestConfigureDNSDarwinUnremoved: a first install that fails, and whose
// removal fails too, hands back the removal, which works on a retry.
func TestConfigureDNSDarwinUnremoved(t *testing.T) {
	broken := true
	fakeCommands(t, func(cmd string) error {
		if strings.Contains(cmd, "set ") || (strings.Contains(cmd, "remove ") && broken) {
			return errors.New("scutil failed")
		}
		return nil
	})
	d := &Device{name: "utun7", addr: netip.MustParsePrefix("10.77.0.2/16")}
	retry, err := d.ConfigureDNS(netip.MustParseAddr("10.78.0.1"))
	if !errors.Is(err, ErrDNSUnremoved) || retry == nil {
		t.Fatalf("want ErrDNSUnremoved and a retry: %v %v", err, retry != nil)
	}
	broken = false
	if err := retry(); err != nil || d.dns.cleanup != nil || d.dns.current.IsValid() {
		t.Fatalf("retry: %v", err)
	}
	// A failure whose removal works returns no removal: nothing is left.
	if retry, err := d.ConfigureDNS(netip.MustParseAddr("10.78.0.1")); err == nil || errors.Is(err, ErrDNSUnremoved) || retry != nil {
		t.Fatalf("removed failure: %v %v", err, retry != nil)
	}
}

// TestZoneScript: the zone's resolver is a supplemental one, matching
// only the zone, under its own key, apart from ConfigureDNS's service.
func TestZoneScript(t *testing.T) {
	s := zoneScript("arc.internal", netip.MustParseAddr("10.78.0.1"))
	for _, want := range []string{"d.add ServerAddresses * 10.78.0.1", "d.add SupplementalMatchDomains * arc.internal",
		"set " + zoneService + "/DNS"} {
		if !strings.Contains(s, want) {
			t.Errorf("zone script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, dnsService+"/") || strings.Contains(s, "OverridePrimary") {
		t.Errorf("zone script touches the tunnel's primary service:\n%s", s)
	}
}
