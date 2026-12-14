package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Configure assigns addr to the interface, sets its MTU, and brings it up.
// Any previous address is replaced, which matters after a reconnect leases
// a different one.
func (d *Device) Configure(addr netip.Prefix, mtu int) error {
	link, err := netlink.LinkByName(d.name)
	if err != nil {
		return err
	}
	old, err := netlink.AddrList(link, unix.AF_INET)
	if err != nil {
		return err
	}
	for _, a := range old {
		if a.IPNet.String() != prefixNet(addr).String() {
			if err := netlink.AddrDel(link, &a); err != nil {
				return err
			}
		}
	}
	if err := netlink.AddrReplace(link, &netlink.Addr{IPNet: prefixNet(addr)}); err != nil {
		return fmt.Errorf("address %v: %w", addr, err)
	}
	if err := netlink.LinkSetMTU(link, mtu); err != nil {
		return err
	}
	return netlink.LinkSetUp(link)
}

// AddRoute routes prefix through the interface in the main table.
func (d *Device) AddRoute(prefix netip.Prefix) error {
	link, err := netlink.LinkByName(d.name)
	if err != nil {
		return err
	}
	return netlink.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: prefixNet(prefix)})
}

// SetServiceRoute routes the relay's service subnet through the
// interface in place of the one routed before, or routes none for the
// zero prefix. Unlike AddRoute it never replaces a route of the host's:
// a prefix overlapping a route through another interface, such as a LAN
// or another VPN, is refused, and the subnet left unrouted.
func (d *Device) SetServiceRoute(p netip.Prefix) error {
	if p == d.service {
		return nil
	}
	link, err := netlink.LinkByName(d.name)
	if err != nil {
		return err
	}
	if d.service.IsValid() {
		err := netlink.RouteDel(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: prefixNet(d.service)})
		if err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("removing the service subnet route %v: %w", d.service, err)
		}
		d.service = netip.Prefix{}
	}
	if !p.IsValid() {
		return nil
	}
	if !p.Addr().Is4() {
		return errors.New("tun: only IPv4 routes are supported")
	}
	routes, err := netlink.RouteList(nil, unix.AF_INET)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.Dst == nil || r.LinkIndex == link.Attrs().Index {
			continue // the default route, or ours
		}
		ones, _ := r.Dst.Mask.Size()
		dst, ok := netip.AddrFromSlice(r.Dst.IP.To4())
		if !ok || ones == 0 {
			continue
		}
		if q := netip.PrefixFrom(dst, ones); q.Overlaps(p) {
			name := strconv.Itoa(r.LinkIndex)
			if l, err := netlink.LinkByIndex(r.LinkIndex); err == nil {
				name = l.Attrs().Name
			}
			return fmt.Errorf("the service subnet %v overlaps the route to %v via %s", p, q, name)
		}
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: prefixNet(p)}); err != nil {
		return fmt.Errorf("service subnet route %v: %w", p, err)
	}
	d.service = p
	return nil
}

// FullTunnel sends all traffic through the interface except packets
// carrying mark, which the carrier sockets set (§17.1). More-specific
// LAN routes must not bypass this rule: a LAN DNS resolver would leak
// queries outside the tunnel. Custom higher-priority policy rules remain
// the administrator's responsibility.
//
//	ip rule add not fwmark MARK table TABLE
//	ip route add default dev IFACE table TABLE
//
// IPv6 is blackholed in the same table so it cannot leak around an
// IPv4-only tunnel. The returned function removes the rules.
func (d *Device) FullTunnel(mark uint32, table int) (cleanup func() error, err error) {
	link, err := netlink.LinkByName(d.name)
	if err != nil {
		return nil, err
	}
	routes := []*netlink.Route{
		{LinkIndex: link.Attrs().Index, Dst: prefixNet(netip.MustParsePrefix("0.0.0.0/0")), Table: table},
		{Dst: prefixNet(netip.MustParsePrefix("::/0")), Table: table, Type: unix.RTN_UNREACHABLE, Family: unix.AF_INET6},
	}
	var rules []*netlink.Rule
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		viaTunnel := netlink.NewRule()
		viaTunnel.Family, viaTunnel.Mark, viaTunnel.Invert, viaTunnel.Table = family, mark, true, table
		rules = append(rules, viaTunnel)
	}

	cleanup = func() error {
		var errs []error
		for _, r := range rules {
			if err := netlink.RuleDel(r); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, err)
			}
		}
		for _, r := range routes {
			netlink.RouteDel(r) // the routes go away with the interface anyway
		}
		return errors.Join(errs...)
	}
	for _, r := range routes {
		if err := netlink.RouteReplace(r); err != nil {
			cleanup()
			return nil, fmt.Errorf("route %v: %w", r.Dst, err)
		}
	}
	for _, r := range rules {
		if err := netlink.RuleAdd(r); err != nil && !errors.Is(err, unix.EEXIST) {
			cleanup()
			return nil, fmt.Errorf("rule: %w", err)
		}
	}
	return cleanup, nil
}

func prefixNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// DefaultName is the default TUN interface name.
const DefaultName = "arc0"

// DNSManager is the resolver manager ConfigureDNS uses.
const DNSManager = "systemd-resolved"

// SplitZones says ConfigureZone works beside ConfigureDNS: a zone can go
// to one resolver while every other name goes to another.
const SplitZones = false

// PolicyRouting reports whether FullTunnel keeps carrier sockets out of the
// tunnel by their mark. Otherwise each carrier must be bound to its
// underlay interface (see Underlay).
const PolicyRouting = true

// Underlay is not needed with policy routing.
func Underlay() (string, error) { return "", nil }
