package main

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/laneshetron/arc/internal/client"
	"github.com/laneshetron/arc/internal/tun"
)

// zoneDNS keeps the host's split DNS for the service names (the private
// resolver, service-publication.md §5.3) consistent with the service
// route, as the client keeps the route itself: a resolver stays
// installed only while the subnet it belongs to is routed. It is
// withdrawn before the route changes, and a failure to install or
// remove one that cannot be shown to have left nothing behind fails the
// network's setup, keeping the means to remove it.
type zoneDNS struct {
	configure func(zone string, addr netip.Addr) (func() error, error)

	at     netip.Addr   // the resolver installed, or zero if unknown
	remove func() error // removes what is installed; nil if nothing is
}

// withdraw removes the zone's resolver unless it is keep. An error
// leaves it to be removed later (by a later withdraw), and the caller
// fails the network's setup.
func (z *zoneDNS) withdraw(keep netip.Addr) error {
	if z.remove == nil || (keep.IsValid() && z.at == keep) {
		return nil
	}
	if err := z.remove(); err != nil {
		return fmt.Errorf("removing the service names' DNS: %w", err)
	}
	z.at, z.remove = netip.Addr{}, nil
	return nil
}

// install routes the zone to the resolver at addr. A failure that left
// nothing installed is returned as warn: the service names do not
// resolve, but services stay reachable by address. One that may have
// left a resolver installed (tun.ErrDNSUnremoved) is returned as fatal,
// and the removal is kept.
func (z *zoneDNS) install(addr netip.Addr) (warn, fatal error) {
	remove, err := z.configure(client.PrivateZone, addr)
	switch {
	case err == nil:
		z.at, z.remove = addr, remove
		return nil, nil
	case errors.Is(err, tun.ErrDNSUnremoved):
		z.at = netip.Addr{}
		if remove != nil {
			z.remove = remove
		}
		return nil, err
	default:
		z.at, z.remove = netip.Addr{}, nil
		return err, nil
	}
}
