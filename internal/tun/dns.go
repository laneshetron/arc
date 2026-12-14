package tun

import (
	"errors"
	"fmt"
	"net/netip"
)

// ValidateDNS rejects resolver addresses that cannot be routed through an
// IPv4 tunnel. Private unicast resolvers supplied by the relay are allowed.
func ValidateDNS(addr netip.Addr) error {
	if !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return errors.New("tun: DNS resolver must be a routable IPv4 unicast address")
	}
	return nil
}

// configureDNS gives systemd-resolved a per-link resolver and the default
// DNS routing domain. Revert removes this interface's settings, including
// partial setup on failure. No global resolver configuration is replaced.
func configureDNS(run func(...string) error, iface string, addr netip.Addr) (func() error, error) {
	return new(dnsState).configure(run, iface, addr, "")
}

// ErrDNSUnremoved, wrapped in a ConfigureZone error, says the change
// failed and the zone's earlier resolver could not be removed either: it
// may still be installed, though its service route may be gone.
var ErrDNSUnremoved = errors.New("tun: the earlier DNS settings could not be removed")

type dnsState struct {
	current netip.Addr
	zone    string // the routing domain current serves; "" for all
	cleanup func() error
}

// Reconnects with the same resolver are no-ops. Changes overwrite the
// per-link settings in place. A failed update between resolvers for
// every name restores the old one without first exposing the other
// links' resolver configuration. A failed update to or from a zone
// removes the link's settings instead: a zone's resolver is a service
// subnet's, valid only while its route is, and the route may have just
// changed. If that removal fails too, the error wraps ErrDNSUnremoved,
// and the function to retry it is returned with the error.
// With a zone, the link resolves that zone alone (a routing domain
// ~zone, and not the default route); without one, every name.
func (s *dnsState) configure(run func(...string) error, iface string, addr netip.Addr, zone string) (func() error, error) {
	if err := ValidateDNS(addr); err != nil {
		return nil, err
	}
	if addr == s.current && zone == s.zone {
		return s.cleanup, nil
	}

	cleanup := func() error {
		err := run("revert", iface)
		if err == nil {
			s.current, s.zone, s.cleanup = netip.Addr{}, "", nil
		}
		return err
	}
	apply := func(resolver netip.Addr, zone string) error {
		domain, defaultRoute := "~.", "yes"
		if zone != "" {
			domain, defaultRoute = "~"+zone, "no"
		}
		for _, args := range [][]string{
			{"dns", iface, resolver.String()},
			{"domain", iface, domain},
			{"default-route", iface, defaultRoute},
		} {
			if err := run(args...); err != nil {
				return err
			}
		}
		return nil
	}
	if err := apply(addr, zone); err != nil {
		var rollback error
		if s.current.IsValid() && s.zone == "" && zone == "" {
			rollback = apply(s.current, s.zone)
			if rollback != nil {
				s.current = netip.Addr{}
			}
		} else if rollback = cleanup(); rollback != nil {
			// Settings of ours may remain: the caller keeps the means to
			// remove them, returned with the error.
			s.cleanup = cleanup
			return cleanup, errors.Join(fmt.Errorf("tun: configure DNS: %w", err), fmt.Errorf("%w: %w", ErrDNSUnremoved, rollback))
		}
		return nil, errors.Join(fmt.Errorf("tun: configure DNS: %w", err), rollback)
	}
	s.current, s.zone, s.cleanup = addr, zone, cleanup
	return cleanup, nil
}
