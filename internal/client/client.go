package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/diag"
	"github.com/laneshetron/arc/internal/engine"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/wire"
)

// Config is a tunnel client, with its keys and token already loaded.
type Config struct {
	// Relay is the session's address. Carriers.Relay and
	// Carriers.FrontToken are taken from Relay and Token.
	Relay    netip.AddrPort
	RelayKey [32]byte // pinned static public key
	Token    []byte   // access token, also the front's admission token
	Static   crypto.StaticKey
	Carriers CarrierOptions

	Redundancy     session.RedundancyPolicy
	FEC            wire.FECMode
	SplitTCP       engine.SplitMode
	StatusInterval time.Duration // log each path's state this often; 0: off
	// Diagnostics, if set, is uploaded to the relay's operator whenever a
	// session is up and the relay accepts diagnostics.
	Diagnostics *diag.Journal
	Logger      *slog.Logger

	// OnNetwork applies the network the relay assigned: the platform's
	// address, MTU, routes and DNS. It runs each time a session becomes
	// active, since a reconnect may lease a different address. An error
	// ends the session, except one wrapping ErrServiceSubnetRefused: the
	// rest of the network is applied but Network.ServiceSubnet was not
	// routed (it would replace or shadow a route of the host's), and the
	// session continues without services.
	OnNetwork func(Network) error
}

// ErrServiceSubnetRefused, wrapped in an OnNetwork error, says the
// service subnet was left unrouted and services are to be turned off.
var ErrServiceSubnetRefused = engine.ErrServiceSubnetRefused

// Network is what the relay assigned this client for the tunnel.
type Network struct {
	Addr netip.Prefix // the client's tunnel address and the tunnel network
	MTU  int          // the tunnel MTU
	// DNS is the relay's resolver for tunnel traffic, or the unspecified
	// address if it offers none.
	DNS netip.Addr
	// ServiceSubnet is the relay's service subnet, as it announced it for
	// the session (service-publication.md §5.1), to route through the
	// tunnel: the zero prefix if it announced none, or one the client
	// refused. A reconnect may announce another, or none, so a route to
	// a previous subnet must go.
	ServiceSubnet netip.Prefix
	// Resolver is the relay's private resolver (service-publication.md
	// §5.3), if the relay offers one: it answers names under PrivateZone
	// for this device, and others as the relay's resolver (DNS) would, if
	// the relay has one. It is in the tunnel network
	// (wire.FeatureTunnelDNS), or, from a relay without that, the first
	// host of ServiceSubnet. The zero address if not offered.
	Resolver netip.Addr
	// ResolverNet is the route Resolver depends on: the tunnel network,
	// or ServiceSubnet. A refused service subnet takes only a resolver in
	// it away.
	ResolverNet netip.Prefix
}

// PrivateZone is the DNS zone of service names, SERVICE.ACCOUNT.zone,
// which Network.Resolver answers.
const PrivateZone = wire.PrivateZone

func networkOf(r wire.AuthResult) Network {
	return Network{
		Addr: netip.PrefixFrom(netip.AddrFrom4(r.IPv4), int(r.Prefix4)),
		MTU:  int(r.TunMTU),
		DNS:  netip.AddrFrom4(r.DNSv4),
	}
}

// Run opens the carriers and runs the client over dev until ctx ends or
// the session fails for good. The caller owns dev. Run returns nil when
// ctx is canceled.
func Run(ctx context.Context, cfg Config, dev engine.PacketDevice) error {
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	guard := &serviceGuard{}
	co := cfg.Carriers
	co.Relay, co.FrontToken, co.guard = cfg.Relay, string(cfg.Token), guard
	carriers, closeCarriers, err := OpenCarriers(ctx, log, co)
	if err != nil {
		return stopped(ctx, err)
	}
	defer closeCarriers()

	log.Info("starting", "relay", cfg.Relay, "version", Version(), "os", runtime.GOOS, "arch", runtime.GOARCH,
		"carriers", carrierNames(carriers), "split_tcp", cfg.SplitTCP, "share_diagnostics", cfg.Diagnostics != nil)
	ecfg := engine.ClientConfig{
		Session: session.ClientConfig{
			Static: cfg.Static, RelayPublic: cfg.RelayKey[:], Credential: cfg.Token, Redundancy: cfg.Redundancy, FEC: cfg.FEC,
		},
		Relay: cfg.Relay, Carriers: carriers, TUN: dev, Logger: log,
		StatusInterval: cfg.StatusInterval, SplitTCP: cfg.SplitTCP, Diagnostics: cfg.Diagnostics,
		OnServiceSubnet: guard.accept,
	}
	ecfg.OnEstablished = func(r wire.AuthResult) error {
		n := networkOf(r)
		n.ServiceSubnet = guard.routed()
		switch {
		case r.Features&wire.FeatureTunnelDNS != 0:
			n.Resolver, n.ResolverNet = wire.TunnelResolver(r.IPv4, r.Prefix4), n.Addr.Masked()
		case n.ServiceSubnet.IsValid() && r.Features&wire.FeaturePrivateDNS != 0:
			n.Resolver, n.ResolverNet = n.ServiceSubnet.Addr().Next(), n.ServiceSubnet
		}
		if cfg.OnNetwork == nil {
			guard.settle(n.ServiceSubnet)
			return nil
		}
		err := cfg.OnNetwork(n)
		switch {
		case err == nil:
			guard.settle(n.ServiceSubnet)
		case errors.Is(err, ErrServiceSubnetRefused):
			guard.settle(netip.Prefix{}) // the host routes no subnet now
		default:
			// What the host routes is unknown: the exclusions stay.
			return fmt.Errorf("applying the tunnel network: %w", err)
		}
		return err
	}
	// RunClient sends its first handshake before it looks at ctx, so a
	// stop during setup must be caught here.
	if err := ctx.Err(); err != nil {
		return stopped(ctx, err)
	}
	return stopped(ctx, engine.RunClient(ctx, ecfg))
}

// serviceGuard keeps the service subnet a relay announces apart from
// the carriers' own endpoints: a subnet holding one is refused, since
// routing it into the tunnel would route the carrier through itself,
// and stream carriers never dial into a subnet routed into the tunnel:
// the one accepted for the session, or the one the host still routes
// from an earlier session until OnNetwork has replaced or removed its
// route. One lock orders claims and acceptance: an endpoint claimed
// before a subnet is accepted makes the subnet refused, and one claimed
// after is refused itself.
type serviceGuard struct {
	mu        sync.Mutex
	endpoints map[netip.Addr]struct{} // stream endpoints resolved or dialed
	subnet    netip.Prefix            // accepted for the session
	installed netip.Prefix            // routed by the host, as OnNetwork last confirmed
}

// add records stream endpoints resolved at startup.
func (g *serviceGuard) add(eps []netip.AddrPort) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, ep := range eps {
		g.addLocked(ep.Addr().Unmap())
	}
}

func (g *serviceGuard) addLocked(a netip.Addr) {
	if g.endpoints == nil {
		g.endpoints = map[netip.Addr]struct{}{}
	}
	g.endpoints[a] = struct{}{}
}

// claim is a stream carrier's Claim: it refuses an endpoint in the
// subnet accepted now, and otherwise records it before it is dialed.
func (g *serviceGuard) claim(a netip.Addr) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	a = a.Unmap()
	for _, p := range []netip.Prefix{g.subnet, g.installed} {
		if p.IsValid() && p.Contains(a) {
			return fmt.Errorf("%v is in the service subnet %v, routed into the tunnel", a, p)
		}
	}
	g.addLocked(a)
	return nil
}

// accept takes the subnet a session was announced (engine
// OnServiceSubnet), or the zero prefix for none, refusing one that holds
// a carrier endpoint.
func (g *serviceGuard) accept(p netip.Prefix) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if p.IsValid() {
		for a := range g.endpoints {
			if p.Contains(a) {
				return fmt.Errorf("%v contains the relay's stream endpoint %v", p, a)
			}
		}
	}
	g.subnet = p
	return nil
}

// settle records the subnet the host routes now, once OnNetwork has
// confirmed it (the zero prefix when it removed the route or refused
// the new one): an earlier subnet's exclusion lasts until then.
func (g *serviceGuard) settle(installed netip.Prefix) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.installed = installed
}

// claimer is the guard's claim, or nil for no guard.
func (g *serviceGuard) claimer() func(netip.Addr) error {
	if g == nil {
		return nil
	}
	return g.claim
}

// routed is the subnet routed into the tunnel now, or the zero prefix.
func (g *serviceGuard) routed() netip.Prefix {
	if g == nil {
		return netip.Prefix{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.subnet
}

// stopped is err, or nil if err is the cancellation of ctx itself. A
// cancellation from elsewhere, such as an OnNetwork whose own operation
// was canceled, is still a failure.
func stopped(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	return err
}

// Version is the module version and VCS revision the binary was built
// from, as far as the build recorded them.
func Version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	v := info.Main.Version
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			v += " " + s.Value
		case "vcs.modified":
			if s.Value == "true" {
				v += "+dirty"
			}
		}
	}
	return v
}

func carrierNames(carriers []engine.Carrier) string {
	names := make([]string, len(carriers))
	for i, c := range carriers {
		names[i] = c.Name
	}
	return strings.Join(names, ",")
}
