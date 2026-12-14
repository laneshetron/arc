package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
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

// devicePort is the port at its device's tunnel address that a device's
// service connects to: its port:PORT target (§6). A label target, from
// before phase 4, names none.
func devicePort(x *accounts.Service) (uint16, error) {
	v, ok := strings.CutPrefix(x.Target, "port:")
	p, err := strconv.ParseUint(v, 10, 16)
	if !ok || err != nil || p == 0 {
		return 0, fmt.Errorf("target %q is not a device port: give the service one (services provider -device-port)", x.Target)
	}
	return uint16(p), nil
}

// Service stream limits. Service streams share a session's stream cap
// (256) with ordinary and diagnostics streams; these keep services from
// exhausting it, one busy service from taking the relay's sockets, and
// all of them from more than the relay can hold. A refused open is
// reset with CAPACITY: nothing is preempted, and nothing falls back to
// raw IP. Every limit counts a connection from its admission until it is
// settled: a dial counts until its result is back, even once canceled.
const (
	// DefaultMaxServiceStreams bounds the service connections of one
	// session: half the session's stream cap.
	DefaultMaxServiceStreams = 128
	// DefaultMaxServiceConns bounds one service's connections across the
	// relay.
	DefaultMaxServiceConns = 1024
	// DefaultMaxServiceTotal bounds all service connections of the relay.
	DefaultMaxServiceTotal = 4096
	// DefaultMaxProviderConns bounds the connections to one device's
	// services (§6), across its services and its sessions: what a
	// laptop's sshd or dev server should be asked to hold.
	DefaultMaxProviderConns = 256
)

// serviceConn is a service stream from admission until it is settled:
// dialing its upstream, then bridged.
type serviceConn struct {
	binding serviceBinding
	// dialing is set until the dial's result is back; cancel ends the
	// dial. A canceled dial (canceled set) still counts until then, and
	// its result, if a connection, is closed.
	dialing  bool
	canceled bool
	cancel   context.CancelFunc
	// provider is the stack of the device session a device's service is
	// connected through (§6), nil for the relay's own; device is that
	// device.
	provider *providerStack
	device   accounts.ID
}

// serviceTable holds each service stream until it is settled, and counts
// them per session, per service and in all, for the limits.
type serviceTable struct {
	m          map[streamKey]*serviceConn
	bySession  map[*session.RelaySession]int
	byService  map[accounts.ServiceID]int
	byProvider map[accounts.ID]int
}

func newServiceTable() *serviceTable {
	return &serviceTable{m: map[streamKey]*serviceConn{}, bySession: map[*session.RelaySession]int{},
		byService: map[accounts.ServiceID]int{}, byProvider: map[accounts.ID]int{}}
}

func (t *serviceTable) add(k streamKey, c *serviceConn) {
	t.remove(k)
	t.m[k] = c
	t.bySession[k.s]++
	t.byService[c.binding.id]++
	if c.provider != nil {
		c.provider.conns++
		t.byProvider[c.device]++
	}
}

// remove forgets k's stream, if it is held. A dial's entry is removed
// only once its result is back.
func (t *serviceTable) remove(k streamKey) {
	c, ok := t.m[k]
	if !ok {
		return
	}
	delete(t.m, k)
	if t.bySession[k.s]--; t.bySession[k.s] <= 0 {
		delete(t.bySession, k.s)
	}
	if t.byService[c.binding.id]--; t.byService[c.binding.id] <= 0 {
		delete(t.byService, c.binding.id)
	}
	if c.provider != nil {
		c.provider.conns--
		if t.byProvider[c.device]--; t.byProvider[c.device] <= 0 {
			delete(t.byProvider, c.device)
		}
	}
}

// serviceLimits are the relay's limits on service connections.
type serviceLimits struct{ perSession, perService, total, perProvider int }

// full reports which limit refuses another stream of s to service id,
// provided by device (zero for the relay's own), or "" if none does.
func (t *serviceTable) full(s *session.RelaySession, id accounts.ServiceID, device accounts.ID, l serviceLimits) string {
	switch {
	case len(t.m) >= l.total:
		return "the relay's service connections"
	case t.bySession[s] >= l.perSession:
		return "the session's service streams"
	case t.byService[id] >= l.perService:
		return "the service's connections"
	case !device.IsZero() && t.byProvider[device] >= l.perProvider:
		return "the provider device's connections"
	}
	return ""
}
