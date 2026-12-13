package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/session"
)

// Relay-local private ingress (service-publication.md §5.2): a client's
// stream to an address in the service subnet is a service connection,
// admitted against the registry, not an ordinary dial.

// ServiceRecheck is how often the relay rechecks its service
// connections' admission, besides on every state change: it is the most
// a connection outlives its service's or grant's expiry.
const ServiceRecheck = 5 * time.Second

// serviceBinding is what a service stream was admitted to: the endpoint
// the client opened, and the service and generation behind it then. A
// stream is closed when that no longer admits it (§4): any change to the
// service or its grants advances its generation.
type serviceBinding struct {
	dst netip.AddrPort
	id  accounts.ServiceID
	gen uint64
}

// serviceAdmits reports whether the gateway's applied state still admits
// the stream of s to b's service at b's generation (Gateway.RecheckService).
func serviceAdmits(gw serviceGateway, s *session.RelaySession, b serviceBinding) bool {
	x, err := gw.RecheckService(s, b.dst)
	return err == nil && x.ID == b.id && x.Gen == b.gen
}

// serviceGateway is the part of the gateway service ingress uses.
type serviceGateway interface {
	RecheckService(s *session.RelaySession, dst netip.AddrPort) (*accounts.Service, error)
}

// dialService connects to a relay-provided service's upstream: an exact
// tcp:IP:PORT or unix:PATH from the registry, never a name to resolve.
func dialService(ctx context.Context, target string) (net.Conn, error) {
	kind, addr, _ := strings.Cut(target, ":")
	d := net.Dialer{Timeout: DialTimeout}
	switch kind {
	case "tcp", "unix":
		return d.DialContext(ctx, kind, addr)
	}
	return nil, fmt.Errorf("unsupported service target %q", target)
}
