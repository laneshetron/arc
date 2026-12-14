package main

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/laneshetron/arc/internal/tun"
)

// hostDNS is one DNS setting the client holds in the host's resolver
// manager: the tunnel's default resolver, or the private zone's
// (service-publication.md §5.3). It keeps a private resolver, one that
// answers in the tunnel network, consistent with that network's route,
// as the client keeps the route itself: the resolver stays installed
// only while its network is routed. One that is not this session's is
// withdrawn before the route changes, and a removal that cannot be
// confirmed fails the network's setup, keeping the means to retry it.
type hostDNS struct {
	configure func(addr netip.Addr) (func() error, error)
	// restores says a failed configure may leave the earlier setting
	// in place (a rollback), rather than nothing.
	restores bool

	at      netip.Addr   // the resolver installed; zero if unknown
	subnet  netip.Prefix // the route it depends on (the tunnel network); zero if none
	unknown bool         // what is installed is unknown (a failed removal)
	remove  func() error // removes what is installed; nil if nothing is
}

// stale reports whether what is installed is a private resolver that is
// not resolver over subnet: one that depends on a route about to change
// or go.
func (h *hostDNS) stale(subnet netip.Prefix, resolver netip.Addr) bool {
	return h.remove != nil && (h.unknown || (h.subnet.IsValid() && (h.subnet != subnet || h.at != resolver)))
}

// withdrawStale removes a private resolver that is not resolver over
// subnet (stale). An error leaves it to be removed later, and the
// caller fails the network's setup.
func (h *hostDNS) withdrawStale(subnet netip.Prefix, resolver netip.Addr) error {
	if !h.stale(subnet, resolver) {
		return nil
	}
	return h.withdraw()
}

// withdraw removes whatever is installed.
func (h *hostDNS) withdraw() error {
	if h.remove == nil {
		return nil
	}
	if err := h.remove(); err != nil {
		return fmt.Errorf("removing DNS settings: %w", err)
	}
	*h = hostDNS{configure: h.configure, restores: h.restores}
	return nil
}

// install makes addr the resolver, depending on the route of subnet if
// valid (a private resolver). An error that may have left a resolver
// installed (tun.ErrDNSUnremoved) keeps the removal it came with.
// Otherwise a failure leaves what was there before if configure
// restores (it rolls back), or nothing.
func (h *hostDNS) install(addr netip.Addr, subnet netip.Prefix) error {
	remove, err := h.configure(addr)
	switch {
	case err == nil:
		h.at, h.subnet, h.unknown, h.remove = addr, subnet, false, remove
	case errors.Is(err, tun.ErrDNSUnremoved):
		h.at, h.subnet, h.unknown = netip.Addr{}, netip.Prefix{}, true
		if remove != nil {
			h.remove = remove
		}
	case !h.restores:
		*h = hostDNS{configure: h.configure, restores: h.restores}
	}
	return err
}
