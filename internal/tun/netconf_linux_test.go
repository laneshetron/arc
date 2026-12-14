package tun

import (
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
)

// TestServiceRouteLinux: the service subnet's route replaces the previous
// subnet's, and is refused where it overlaps a route through another
// interface. It needs to create a TUN device (root), and skips otherwise.
func TestServiceRouteLinux(t *testing.T) {
	d, err := Create("arcsvc0", 1280)
	if err != nil {
		t.Skipf("no TUN device: %v", err)
	}
	defer d.Close()
	if err := d.Configure(netip.MustParsePrefix("10.177.0.2/24"), 1280); err != nil {
		t.Fatal(err)
	}
	// A host route through another interface (loopback stands in for a LAN).
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	host := &netlink.Route{LinkIndex: lo.Attrs().Index, Dst: &net.IPNet{IP: net.IPv4(10, 178, 5, 0), Mask: net.CIDRMask(24, 32)}}
	if err := netlink.RouteAdd(host); err != nil {
		t.Fatal(err)
	}
	defer netlink.RouteDel(host)

	routed := func(p string) bool {
		t.Helper()
		link, _ := netlink.LinkByName(d.Name())
		rs, err := netlink.RouteList(link, netlink.FAMILY_V4)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			if r.Dst != nil && r.Dst.String() == p {
				return true
			}
		}
		return false
	}
	if err := d.SetServiceRoute(netip.MustParsePrefix("10.178.0.0/16")); err == nil {
		t.Error("a subnet overlapping a route via lo was routed")
	}
	if routed("10.178.0.0/16") || d.service.IsValid() {
		t.Error("the refused subnet was routed")
	}
	if err := d.SetServiceRoute(netip.MustParsePrefix("10.179.0.0/16")); err != nil || !routed("10.179.0.0/16") {
		t.Fatalf("routing 10.179.0.0/16: %v", err)
	}
	if err := d.SetServiceRoute(netip.MustParsePrefix("10.180.0.0/16")); err != nil || !routed("10.180.0.0/16") || routed("10.179.0.0/16") {
		t.Fatalf("replacing it: %v", err)
	}
	if err := d.SetServiceRoute(netip.Prefix{}); err != nil || routed("10.180.0.0/16") {
		t.Fatalf("removing it: %v", err)
	}
}
