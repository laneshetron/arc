package tun

import (
	"errors"
	"fmt"
	"net/netip"
)

// dnsService is the configd dynamic-store service the tunnel's DNS is
// published under. It is fixed, not per interface, so a client restarted
// after a crash replaces whatever the last one left behind.
const dnsService = "State:/Network/Service/arc"

// ConfigureDNS makes addr the system's default resolver. It publishes the
// tunnel as a network service in configd's dynamic store, marked to
// override the primary service, so macOS resolves through the tunnel's DNS
// instead of the underlay's while the tunnel is up (as VPN clients do).
// Nothing persistent is changed: the entries live until removed or reboot,
// and the returned function removes them. A failed change removes the
// earlier entries too; if that fails, the error wraps ErrDNSUnremoved and
// the function to retry the removal is returned with it.
func (d *Device) ConfigureDNS(addr netip.Addr) (func() error, error) {
	if err := ValidateDNS(addr); err != nil {
		return nil, err
	}
	if addr == d.dns.current {
		return d.dns.cleanup, nil
	}
	if !d.addr.IsValid() {
		return nil, errors.New("tun: configure the interface before DNS")
	}
	cleanup := func() error {
		err := command(dnsRemoveScript, "scutil")
		if err == nil {
			d.dns.current, d.dns.cleanup = netip.Addr{}, nil
		}
		return err
	}
	if err := command(dnsScript(d.name, d.addr.Addr(), addr), "scutil"); err != nil {
		// Whatever the service held is removed, not restored: it may be
		// an earlier tunnel network's private resolver.
		err = fmt.Errorf("tun: configure DNS: %w", err)
		if rerr := cleanup(); rerr != nil {
			d.dns.cleanup = cleanup
			return cleanup, errors.Join(err, fmt.Errorf("%w: %w", ErrDNSUnremoved, rerr))
		}
		return nil, err
	}
	d.dns.current, d.dns.cleanup = addr, cleanup
	return cleanup, nil
}

// dnsScript publishes the DNS entry before the IPv4 one that makes the
// service primary, so the service never becomes primary without its
// resolver.
func dnsScript(iface string, local, resolver netip.Addr) string {
	return fmt.Sprintf(`d.init
d.add ServerAddresses * %[3]s
set %[4]s/DNS
d.init
d.add Addresses * %[2]s
d.add Router %[2]s
d.add InterfaceName %[1]s
d.add OverridePrimary # 1
set %[4]s/IPv4
quit
`, iface, local, resolver, dnsService)
}

var dnsRemoveScript = fmt.Sprintf("remove %[1]s/IPv4\nremove %[1]s/DNS\nquit\n", dnsService)

// zoneService is the configd key of the split-DNS resolver ConfigureZone
// publishes, apart from dnsService, so the two coexist.
const zoneService = "State:/Network/Service/arc-zone"

// ConfigureZone routes names under zone alone to the resolver at addr
// (split DNS): a supplemental resolver in configd's dynamic store,
// matching only that domain, beside whatever resolves other names,
// ConfigureDNS's included. The returned function removes it. A failed
// change removes the earlier resolver too; if that fails, the error
// wraps ErrDNSUnremoved and the function to retry it is returned.
func (d *Device) ConfigureZone(zone string, addr netip.Addr) (func() error, error) {
	if err := ValidateDNS(addr); err != nil {
		return nil, err
	}
	if addr == d.zone.current && zone == d.zone.zone {
		return d.zone.cleanup, nil
	}
	cleanup := func() error {
		err := command(zoneRemoveScript, "scutil")
		if err == nil {
			d.zone.current, d.zone.zone, d.zone.cleanup = netip.Addr{}, "", nil
		}
		return err
	}
	if err := command(zoneScript(zone, addr), "scutil"); err != nil {
		// Whatever the key held is removed, not kept: an earlier
		// resolver is an earlier tunnel network's.
		err = fmt.Errorf("tun: configure the %s zone: %w", zone, err)
		if rerr := cleanup(); rerr != nil {
			d.zone.cleanup = cleanup
			return cleanup, errors.Join(err, fmt.Errorf("%w: %w", ErrDNSUnremoved, rerr))
		}
		return nil, err
	}
	d.zone.current, d.zone.zone, d.zone.cleanup = addr, zone, cleanup
	return cleanup, nil
}

func zoneScript(zone string, resolver netip.Addr) string {
	return fmt.Sprintf(`d.init
d.add ServerAddresses * %[2]s
d.add SupplementalMatchDomains * %[1]s
set %[3]s/DNS
quit
`, zone, resolver, zoneService)
}

var zoneRemoveScript = fmt.Sprintf("remove %s/DNS\nquit\n", zoneService)
