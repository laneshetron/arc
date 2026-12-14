// Command arc-client connects to an ARC relay and brings up a TUN
// interface for the tunnel.
//
//	arc-client run -relay 192.0.2.1:4433 -relay-key BASE64 -token-file token -full-tunnel
//	arc-client run -relay 192.0.2.1:4433 -relay-key BASE64 -token-file token -route 198.51.100.0/24
//	arc-client enroll -profile ~/.config/arc/relay arc1:...
//	arc-client run -profile ~/.config/arc/relay -full-tunnel
//	arc-client invite -profile ~/.config/arc/relay
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/laneshetron/arc/internal/client"
	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/diag"
	"github.com/laneshetron/arc/internal/engine"
	"github.com/laneshetron/arc/internal/keyfile"
	"github.com/laneshetron/arc/internal/profiling"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/tun"
	"github.com/laneshetron/arc/internal/wire"
)

func main() {
	var err error
	switch {
	case len(os.Args) >= 2 && os.Args[1] == "run":
		os.Exit(runMain(os.Args[2:]))
	case len(os.Args) >= 2 && os.Args[1] == "enroll":
		err = enroll(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "invite":
		err = inviteCmd(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "devices":
		err = devicesCmd(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "revoke":
		err = revokeCmd(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "usage: arc-client run [flags]\n       arc-client enroll [flags] INVITE\n       arc-client invite [flags]\n"+
			"       arc-client devices [flags]\n       arc-client revoke [flags] DEVICE")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "arc-client:", err)
		os.Exit(1)
	}
}

type prefixList []netip.Prefix

func (p *prefixList) String() string { return fmt.Sprint(*p) }
func (p *prefixList) Set(s string) error {
	v, err := netip.ParsePrefix(s)
	if err != nil {
		return err
	}
	*p = append(*p, v)
	return nil
}

// runMain runs the tunnel and returns the exit code. It owns the
// console, so the final error goes the same bounded way as every log line.
func runMain(args []string) int {
	// The event loop logs, so a write to stderr must never block it: a
	// terminal or pipe nobody reads would stop the tunnel. Nor may a reader
	// that goes away kill the client: with SIGPIPE ignored, stderr writes
	// fail with EPIPE and the console discards from then on.
	signal.Ignore(syscall.SIGPIPE)
	console := diag.NewConsole(os.Stderr, 0)
	stdlog.SetOutput(console.StdLog()) // libraries' log.Print, and diode's own
	err := run(args, console)
	if err != nil {
		fmt.Fprintln(console, "arc-client:", err)
	}
	// Bounded: a reader that is not keeping up must not keep a client that
	// has failed from exiting, so its supervisor can restart it.
	console.Close(2 * time.Second)
	if err != nil {
		return 1
	}
	return 0
}

func run(args []string, console io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	profileDir := fs.String("profile", "", "use the profile arc-client enroll wrote in this directory: its key, token and relay settings, which other flags override")
	relay := fs.String("relay", "", "relay UDP address, host:port")
	relayKey := fs.String("relay-key", "", "relay static public key (base64), pinned")
	tokenFile := fs.String("token-file", "token", "file containing the access token")
	keyFile := fs.String("key-file", "", "client static private key; a new one is generated if empty")
	tunName := fs.String("tun", tun.DefaultName, "TUN interface name")
	journalFile := fs.String("journal", "", "keep a diagnostics journal in this file: the client's log at debug level, as JSON lines, kept across runs (default journal.jsonl with -share-diagnostics)")
	shareDiagnostics := fs.Bool("share-diagnostics", false, "upload the journal to the relay's operator whenever a session is up, if the relay accepts diagnostics; it holds this client's log (carrier outcomes, path quality, addresses of the relay and of this host's links), not its traffic or token, which ARC does not log")
	fullTunnel := fs.Bool("full-tunnel", false, "route all traffic through the tunnel")
	dns := fs.String("dns", "", "trusted IPv4 DNS resolver (overrides the relay's resolver)")
	serviceDNS := fs.Bool("service-dns", true, "resolve names under "+client.PrivateZone+" (devices and services) through the relay's private resolver, where it offers one")
	dnsMode := fs.String("dns-mode", tun.DNSManager, "full-tunnel DNS setup: "+tun.DNSManager+" or manual (requires -dns and an externally configured resolver)")
	var routes prefixList
	fs.Var(&routes, "route", "route this prefix through the tunnel (repeatable)")
	var binds []string
	fs.Func("bind", "bind a carrier socket to this interface (repeatable; on macOS, a full tunnel binds to the default route's interface if none is given)", func(iface string) error {
		if iface == "" {
			return errors.New("interface name must not be empty")
		}
		binds = append(binds, iface)
		return nil
	})
	redundancy := session.RedundancyOff
	fs.Func("redundancy", "send traffic on two paths at once: off, auto (while the best path loses over 1%), or always; needs two -bind interfaces", func(v string) (err error) {
		redundancy, err = client.ParseRedundancy(v)
		return err
	})
	status := fs.Duration("status", 0, "log each path's state at this interval (0: off)")
	tlsAddr := fs.String("tls", "", "relay TLS/TCP endpoint, host:port: adds a TLS carrier per interface, used only while no UDP path works")
	tlsCA := fs.String("tls-ca", "", "PEM certificates to trust for -tls (default: the system roots)")
	tlsName := fs.String("tls-server-name", "", "name to verify the relay's TLS certificate against (default: the -tls host)")
	tlsCover := fs.String("tls-cover", "", "pose the TLS carrier as this host instead of the -tls host: present it as the server name (SNI); with no -tls-ca, certificate verification is skipped, since ARC authenticates the relay itself (spec D2)")
	tlsFingerprint := fs.String("tls-fingerprint", "", "shape the TLS ClientHello as a browser's: chrome, edge, safari, ios, or firefox (optional; the relay certificate is still verified unless -tls-cover is set)")
	tlsFragment := fs.Int("tls-fragment", 0, "send the TLS ClientHello in TCP segments of at most this many bytes (optional; the relay certificate is still verified unless -tls-cover is set)")
	frontAddr := fs.String("front", "", "relay HTTPS front endpoint, host:port: like -tls, but the carrier rides an authenticated HTTP upgrade inside an ordinary HTTPS session; the relay's front serves cover content to everyone else. The admission token is the session's -token-file token. -tls-cover, -tls-fingerprint, and -tls-fragment shape the outer handshake as for -tls")
	noOffload := fs.Bool("no-offload", false, "send and receive without UDP GSO/GRO, for comparison")
	rotateBytes := fs.Int64("stream-rotate-bytes", 0, "move each -tls or -front carrier to a fresh TCP connection after it has received this many bytes, dialed ahead of time, to stay under a censor's per-connection cap (the TSPU freeze to foreign hosting); 0: learn the cap from stalled connections")
	noUDP := fs.Bool("no-udp", false, "open no UDP carriers: reach the relay only through -tls or -front (-relay is then the session's address, the -tls endpoint, say)")
	censorship := fs.Bool("censorship", false, "censorship posture: presume the relay sits on foreign hosting behind a censor that bans an address for minutes after UDP to it (TSPU), so open no UDP carrier to an address a -tls or -front carrier uses (spec/freeze-and-udp-ban.md §4)")
	fecMode := wire.FECAuto
	fs.Func("fec", "forward error correction: auto (default; while loss is at least 0.5%), off, or always", func(v string) (err error) {
		fecMode, err = client.ParseFEC(v)
		return err
	})
	splitMode := engine.SplitOff
	fs.Func("split-tcp", "carry TCP connections as streams, ended here and opened by the relay (spec §11.3): "+
		"off (default), auto (new connections while the link loses at least 10%), or always", func(v string) (err error) {
		splitMode, err = client.ParseSplitTCP(v)
		return err
	})
	mark := fs.Uint("mark", 0x5243, "fwmark for carrier sockets, used by -full-tunnel (Linux)")
	table := fs.Int("table", 5243, "routing table for -full-tunnel (Linux)")
	prof := profiling.Register(fs)
	fs.Parse(args)
	if *profileDir != "" {
		p, err := loadProfile(*profileDir)
		if err != nil {
			return err
		}
		if err := p.apply(fs); err != nil {
			return err
		}
	}
	if !*fullTunnel {
		var dnsFlag bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "dns" || f.Name == "dns-mode" {
				dnsFlag = true
			}
		})
		if dnsFlag {
			return errors.New("-dns and -dns-mode require -full-tunnel; configure split-tunnel DNS with your resolver manager")
		}
	}
	if *fullTunnel && tun.PolicyRouting && (*mark == 0 || uint64(*mark) > 1<<32-1 || *table <= 0 || (*table >= 253 && *table <= 255)) {
		return errors.New("-full-tunnel requires a nonzero 32-bit -mark and a dedicated routing -table (not 253, 254 or 255)")
	}
	if *dnsMode != tun.DNSManager && *dnsMode != "manual" {
		return errors.New("-dns-mode must be " + tun.DNSManager + " or manual")
	}
	var trustedDNS netip.Addr
	if *dns != "" {
		var err error
		trustedDNS, err = netip.ParseAddr(*dns)
		if err != nil {
			return fmt.Errorf("-dns: %w", err)
		}
		if err := tun.ValidateDNS(trustedDNS); err != nil {
			return err
		}
	}
	if *fullTunnel && *dnsMode == "manual" && !trustedDNS.IsValid() {
		return errors.New("-full-tunnel -dns-mode manual requires an explicit trusted -dns ADDRESS and external resolver configuration")
	}
	stopProfiles, err := prof.Start()
	if err != nil {
		return err
	}
	defer stopProfiles()

	log := slog.New(slog.NewTextHandler(console, nil))
	if *shareDiagnostics && *journalFile == "" {
		*journalFile = "journal.jsonl"
	}
	relayAddr, err := netip.ParseAddrPort(*relay)
	if err != nil {
		return fmt.Errorf("-relay: %w", err)
	}
	pin, err := keyfile.Decode32(*relayKey)
	if err != nil {
		return fmt.Errorf("-relay-key: %w", err)
	}
	var journal *diag.Journal
	if *journalFile != "" {
		// The journal is bound to this relay: its operator never receives
		// what a run against another relay recorded.
		// Diagnostics never keep the tunnel from coming up: without a
		// usable journal, the client runs without one.
		journal, err = diag.OpenJournal(*journalFile, base64.StdEncoding.EncodeToString(pin[:]), 0)
		if err != nil {
			log.Warn("running without a diagnostics journal", "journal", *journalFile, "err", err)
			journal = nil
		} else {
			defer journal.Close()
			log = diag.Tee(log.Handler(), journal.Handler())
			if n := journal.Discarded(); n > 0 {
				log.Warn("journal held another relay's diagnostics; discarded them", "journal", *journalFile, "bytes", n)
			}
		}
	}
	tokens, err := keyfile.ReadLines(*tokenFile)
	if err != nil {
		return err
	}
	if len(tokens) != 1 {
		return fmt.Errorf("%s: want exactly one token", *tokenFile)
	}
	var static crypto.StaticKey
	if *keyFile != "" {
		static, err = keyfile.LoadStatic(*keyFile)
	} else {
		static, err = crypto.GenerateStaticKey(nil)
	}
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.Contains(relayAddr.Addr()) {
			return fmt.Errorf("-route %v contains the relay address; that would loop the tunnel through itself", r)
		}
	}
	if !*fullTunnel && len(routes) == 0 {
		log.Warn("no -route or -full-tunnel given; only the tunnel network is reachable")
	}

	dev, err := tun.Create(*tunName, 1280)
	if err != nil {
		return fmt.Errorf("create TUN: %w", err)
	}
	defer dev.Close()
	var cleanup func() error
	// The tunnel's default resolver (a managed full tunnel) and the
	// service zone's (split DNS), each kept by hostDNS.
	defaults := &hostDNS{configure: dev.ConfigureDNS, restores: true}
	zones := &hostDNS{configure: func(a netip.Addr) (func() error, error) { return dev.ConfigureZone(client.PrivateZone, a) }}
	defer func() {
		if err := zones.withdraw(); err != nil {
			log.Warn("removing the service names' DNS", "err", err)
		}
		if err := defaults.withdraw(); err != nil {
			log.Warn("restoring DNS", "err", err)
		}
		if cleanup != nil {
			if err := cleanup(); err != nil {
				log.Warn("removing routing rules", "err", err)
			}
		}
	}()
	onNetwork := func(n client.Network) error {
		resolver := trustedDNS
		if !resolver.IsValid() {
			resolver = n.DNS
		}
		if *fullTunnel {
			if err := tun.ValidateDNS(resolver); err != nil {
				return fmt.Errorf("full tunnel requires -dns ADDRESS or an authenticated relay resolver: %w", err)
			}
		}
		// A private resolver that is not this session's, in either
		// setting, is withdrawn before the route it depends on changes
		// (hostDNS): the tunnel network's here, or the service subnet's
		// below, whose call removes the old route first.
		keep := n.Resolver
		if !*serviceDNS {
			keep = netip.Addr{}
		}
		for _, h := range []*hostDNS{zones, defaults} {
			if err := h.withdrawStale(n.ResolverNet, keep); err != nil {
				return err
			}
		}
		if err := dev.Configure(n.Addr, n.MTU); err != nil {
			return fmt.Errorf("configure %s: %w", dev.Name(), err)
		}
		for _, p := range routes {
			if err := dev.AddRoute(p); err != nil {
				return fmt.Errorf("route %v: %w", p, err)
			}
		}
		// The relay's service subnet replaces the previous session's, if
		// any. One overlapping a route of the host's (a LAN, another VPN)
		// is left unrouted rather than taking that route over, and the
		// client then turns services off for the session (refused).
		var refused error
		if err := dev.SetServiceRoute(n.ServiceSubnet); err != nil {
			if err := dev.SetServiceRoute(netip.Prefix{}); err != nil {
				return err
			}
			refused = fmt.Errorf("%w: %v", client.ErrServiceSubnetRefused, err)
		}
		if *fullTunnel && cleanup == nil {
			if cleanup, err = dev.FullTunnel(uint32(*mark), *table); err != nil {
				return err
			}
		}
		// The private resolver (service-publication.md §5.3) answers the
		// service names, and, where the relay has a resolver, every other
		// name too: a full tunnel then uses it alone, unless -dns names
		// another. Otherwise it serves the service zone alone (split DNS).
		// A refused service subnet takes only a resolver in it away.
		inSubnet := n.ResolverNet.IsValid() && n.ResolverNet == n.ServiceSubnet
		private := n.Resolver
		if (refused != nil && inSubnet) || !*serviceDNS {
			private = netip.Addr{}
		}
		if *fullTunnel && !trustedDNS.IsValid() && private.IsValid() && n.DNS.IsValid() && !n.DNS.IsUnspecified() {
			resolver = private
		}
		// The route a private resolver depends on, as routed now.
		routed := n.ResolverNet
		if refused != nil && inSubnet {
			routed = netip.Prefix{}
		}
		zone := private.IsValid() && resolver != private
		if *fullTunnel && *dnsMode == tun.DNSManager {
			// A private resolver this session no longer uses (refused, or
			// the relay no longer offers it) goes first: a failed change
			// must not roll back to it.
			if err := defaults.withdrawStale(routed, resolver); err != nil {
				return err
			}
			var dependsOn netip.Prefix
			if resolver == private {
				dependsOn = routed
			}
			if err := defaults.install(resolver, dependsOn); err != nil {
				return err
			}
			if zone && !tun.SplitZones {
				log.Warn("service names are not resolved: the tunnel's one resolver is -dns's; connect to services by address", "dns", resolver)
				zone = false
			}
		} else if *fullTunnel {
			log.Info("using externally configured DNS", "resolver", resolver)
			if zone {
				log.Info("the relay's private resolver answers service names; route "+client.PrivateZone+" to it", "resolver", private)
				zone = false
			}
		} else if !private.IsValid() && !resolver.IsUnspecified() {
			log.Info("relay offers a resolver; configure split-tunnel DNS with your resolver manager", "dns", resolver)
		}
		if !zone {
			if err := zones.withdraw(); err != nil {
				return fmt.Errorf("service names' DNS: %w", err)
			}
			return refused
		}
		switch err := zones.install(private, routed); {
		case errors.Is(err, tun.ErrDNSUnremoved):
			// A resolver may remain whose route is gone.
			return fmt.Errorf("service names' DNS: %w", err)
		case err != nil:
			// Nothing installed: services stay reachable by address.
			log.Warn("service names are not resolved: configuring split DNS failed", "zone", client.PrivateZone, "err", err)
		default:
			log.Info("service names resolved by the relay", "zone", client.PrivateZone, "resolver", private)
		}
		return refused
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("tunnel device", "tun", dev.Name(), "full_tunnel", *fullTunnel, "routes", strings.Trim(routes.String(), "[]"))
	cfg := client.Config{
		Relay: relayAddr, RelayKey: pin, Token: []byte(tokens[0]), Static: static,
		Carriers: client.CarrierOptions{
			Binds: binds, NoOffload: *noOffload, NoUDP: *noUDP, Censorship: *censorship, FullTunnel: *fullTunnel, Mark: uint32(*mark),
			TLS: *tlsAddr, TLSCA: *tlsCA, TLSName: *tlsName, TLSCover: *tlsCover, TLSFingerprint: *tlsFingerprint,
			TLSFragment: *tlsFragment, Front: *frontAddr, RotateBytes: *rotateBytes,
		},
		Redundancy: redundancy, FEC: fecMode, SplitTCP: splitMode, StatusInterval: *status,
		Logger: log, OnNetwork: onNetwork,
	}
	if *shareDiagnostics {
		cfg.Diagnostics = journal
	}
	return client.Run(ctx, cfg, dev)
}
