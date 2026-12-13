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

	Redundancy session.RedundancyPolicy
	FEC        wire.FECMode
	SplitTCP   engine.SplitMode
	// ServiceSubnet, if valid, is the relay's service subnet
	// (service-publication.md §5.1): connections to it are always split,
	// and OnNetwork routes it through the tunnel. Configure it from the
	// relay's operator, like the relay's key.
	ServiceSubnet  netip.Prefix
	StatusInterval time.Duration // log each path's state this often; 0: off
	// Diagnostics, if set, is uploaded to the relay's operator whenever a
	// session is up and the relay accepts diagnostics.
	Diagnostics *diag.Journal
	Logger      *slog.Logger

	// OnNetwork applies the network the relay assigned: the platform's
	// address, MTU, routes and DNS. It runs each time a session becomes
	// active, since a reconnect may lease a different address. An error
	// ends the session.
	OnNetwork func(Network) error
}

// Network is what the relay assigned this client for the tunnel.
type Network struct {
	Addr netip.Prefix // the client's tunnel address and the tunnel network
	MTU  int          // the tunnel MTU
	// DNS is the relay's resolver for tunnel traffic, or the unspecified
	// address if it offers none.
	DNS netip.Addr
	// ServiceSubnet is Config.ServiceSubnet, to route through the tunnel:
	// the zero prefix if none is configured.
	ServiceSubnet netip.Prefix
}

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
	if err := CheckServiceSubnet(cfg.ServiceSubnet, cfg.Relay.Addr()); err != nil {
		return err
	}
	co := cfg.Carriers
	co.Relay, co.FrontToken, co.ServiceSubnet = cfg.Relay, string(cfg.Token), cfg.ServiceSubnet
	carriers, closeCarriers, err := OpenCarriers(ctx, log, co)
	if err != nil {
		return stopped(ctx, err)
	}
	defer closeCarriers()

	log.Info("starting", "relay", cfg.Relay, "version", Version(), "os", runtime.GOOS, "arch", runtime.GOARCH,
		"carriers", carrierNames(carriers), "split_tcp", cfg.SplitTCP, "service_subnet", cfg.ServiceSubnet, "share_diagnostics", cfg.Diagnostics != nil)
	ecfg := engine.ClientConfig{
		Session: session.ClientConfig{
			Static: cfg.Static, RelayPublic: cfg.RelayKey[:], Credential: cfg.Token, Redundancy: cfg.Redundancy, FEC: cfg.FEC,
		},
		Relay: cfg.Relay, Carriers: carriers, TUN: dev, Logger: log,
		StatusInterval: cfg.StatusInterval, SplitTCP: cfg.SplitTCP, Diagnostics: cfg.Diagnostics,
		ServiceSubnet: cfg.ServiceSubnet,
	}
	ecfg.OnEstablished = func(r wire.AuthResult) error {
		n := networkOf(r)
		n.ServiceSubnet = cfg.ServiceSubnet
		// Checked on every session: a reconnect may lease another network.
		if n.ServiceSubnet.IsValid() && n.ServiceSubnet.Overlaps(n.Addr.Masked()) {
			return fmt.Errorf("the service subnet %v overlaps the tunnel network %v", n.ServiceSubnet, n.Addr.Masked())
		}
		if cfg.OnNetwork == nil {
			return nil
		}
		if err := cfg.OnNetwork(n); err != nil {
			return fmt.Errorf("applying the tunnel network: %w", err)
		}
		return nil
	}
	// RunClient sends its first handshake before it looks at ctx, so a
	// stop during setup must be caught here.
	if err := ctx.Err(); err != nil {
		return stopped(ctx, err)
	}
	return stopped(ctx, engine.RunClient(ctx, ecfg))
}

// CheckServiceSubnet checks a configured service subnet: an IPv4
// prefix without host bits, not containing the relay's address (which
// would loop the tunnel through itself). The zero prefix passes.
func CheckServiceSubnet(p netip.Prefix, relay netip.Addr) error {
	switch {
	case !p.IsValid():
		return nil
	case !p.Addr().Is4() || p != p.Masked():
		return fmt.Errorf("service subnet %v: want an IPv4 prefix without host bits", p)
	case p.Contains(relay.Unmap()):
		return fmt.Errorf("service subnet %v contains the relay address", p)
	}
	return nil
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
