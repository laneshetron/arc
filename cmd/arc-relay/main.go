// Command arc-relay terminates ARC sessions and forwards their traffic
// through a TUN interface.
//
//	arc-relay genkey > /etc/arc/relay.key
//	arc-relay pubkey < /etc/arc/relay.key
//	arc-relay run [-config /etc/arc/relay.yaml]
//	arc-relay check-config [-config /etc/arc/relay.yaml]
//
// The relay's settings are in a YAML configuration (Config, and the
// README's "Relay configuration"):
//
//	key-file: /etc/arc/relay.key
//	tokens-file: /etc/arc/tokens
//	network: 10.77.0.1/16
//	deny: [172.31.0.0/16]
//
// The tokens file lists the accounts allowed in, one credential per line,
// as NAME TOKEN [relay]. Clients of one account reach each other's tunnel
// addresses; clients of different accounts never do. "relay" lets an
// account's clients reach the relay host: its tunnel address, and the
// addresses of its interfaces, by IP forwarding or split TCP. A bare TOKEN
// line is an account of its own, without relay access. deny keeps every
// account from networks private to the operator.
//
// To change accounts while the relay runs, keep them in a store instead
// (accounts.store; seeded from the tokens file when empty), and use
// arc-relay accounts:
//
//	arc-relay accounts add-token lane laptop
//
// For networks that block UDP, also accept TLS/TCP carriers (tls.listen;
// clients use -tls and, for a self-signed certificate, -tls-ca relay.crt),
// with a certificate from, for instance:
//
//	arc-relay gencert -hosts relay.example.com,203.0.113.5
//
// Or front the carriers with an ordinary HTTPS site (front.listen; clients
// use -front): every visitor gets cover content, and an authenticated
// client's request upgrades into the stream carrier.
//
// The relay does not configure forwarding or NAT for the tunnel network;
// enable net.ipv4.ip_forward and add a masquerade rule for the network on
// the egress interface (see test/netns/e2e.sh), along with whatever egress
// policy the deployment requires (spec §17.2).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/carrier/stream"
	"github.com/laneshetron/arc/internal/carrier/udp"
	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/diag"
	"github.com/laneshetron/arc/internal/engine"
	"github.com/laneshetron/arc/internal/gateway"
	"github.com/laneshetron/arc/internal/keyfile"
	"github.com/laneshetron/arc/internal/profiling"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/tun"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "genkey":
		err = genkey()
	case "pubkey":
		err = pubkey()
	case "gencert":
		err = gencert(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	case "check-config":
		err = checkConfig(os.Args[2:])
	case "accounts":
		err = accountsCmd(os.Args[2:])
	case "services":
		err = servicesCmd(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "arc-relay:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: arc-relay genkey | pubkey | gencert [flags] | run [-config FILE] | check-config [-config FILE] | accounts [flags] COMMAND | services [flags] COMMAND")
	os.Exit(2)
}

// checkConfig reads and validates the relay's configuration as run would,
// and nothing more: it opens no files the configuration names, and
// touches no socket, store or interface. For deployment checks, such as
// a systemd ExecStartPre.
func checkConfig(args []string) error {
	fs := flag.NewFlagSet("check-config", flag.ExitOnError)
	configPath := configFlag(fs)
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("check-config: unexpected argument %q", fs.Arg(0))
	}
	explicit := false
	fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "config" })
	_, read, err := readConfig(*configPath, explicit)
	if err != nil {
		return err
	}
	if read == "" {
		fmt.Println("no configuration file; every setting has its default")
		return nil
	}
	fmt.Println(read + ": ok")
	return nil
}

func genkey() error {
	k, err := crypto.GenerateStaticKey(nil)
	if err != nil {
		return err
	}
	fmt.Println(keyfile.Encode(k.Private))
	return nil
}

func pubkey() error {
	b, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	priv, err := keyfile.Decode32(string(b))
	if err != nil {
		return err
	}
	k, err := keyfile.StaticFromPrivate(priv)
	if err != nil {
		return err
	}
	fmt.Println(keyfile.Encode(k.Public))
	return nil
}

// gencert writes a self-signed certificate and key for tls.listen.
// Clients trust it with -tls-ca pointing at the certificate.
func gencert(args []string) error {
	fs := flag.NewFlagSet("gencert", flag.ExitOnError)
	hosts := fs.String("hosts", "", "comma-separated DNS names and IP addresses clients use to reach the relay")
	certFile := fs.String("cert", "relay.crt", "certificate output (PEM)")
	keyFile := fs.String("key", "relay.tls.key", "private key output (PEM)")
	days := fs.Int("days", 365, "validity in days")
	fs.Parse(args)
	if *hosts == "" {
		return errors.New("gencert: -hosts is required")
	}
	certPEM, keyPEM, err := stream.SelfSigned(strings.Split(*hosts, ","), time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*certFile, certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(*keyFile, keyPEM, 0o600)
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := configFlag(fs)
	prof := profiling.Register(fs)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `usage: arc-relay run [-config FILE]

The relay's settings are in its YAML configuration (README, "Relay
configuration"), /etc/arc/relay.yaml unless -config names another.

flags:`)
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("run: unexpected argument %q; settings are in the configuration file", fs.Arg(0))
	}
	explicit := false
	fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "config" })
	cfg, configFile, err := readConfig(*configPath, explicit)
	if err != nil {
		return err
	}
	stopProfiles, err := prof.Start()
	if err != nil {
		return err
	}
	defer stopProfiles()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if cfg.Services.DNS != nil && cfg.PrivateDNS == nil {
		log.Warn("services.dns is deprecated: set private-dns instead", "config", configFile)
	}
	listenAddr, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil {
		return err
	}
	netPrefix, err := netip.ParsePrefix(cfg.Network)
	if err != nil {
		return fmt.Errorf("network: %w", err)
	}
	static, err := keyfile.LoadStatic(cfg.KeyFile)
	if err != nil {
		return err
	}
	resetSecret, err := keyfile.LoadOrCreateSecret(cfg.ResetSecretFile)
	if err != nil {
		return err
	}
	var staticAccounts []gateway.Account
	var writer *accounts.Writer
	if cfg.Accounts.Store == "" {
		lines, err := keyfile.ReadLines(cfg.TokensFile)
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			return fmt.Errorf("%s: no tokens", cfg.TokensFile)
		}
		if staticAccounts, err = gateway.ParseAccounts(lines); err != nil {
			return fmt.Errorf("%s: %w", cfg.TokensFile, err)
		}
	} else {
		store, err := openStore(cfg.Accounts.Store)
		if err != nil {
			return err
		}
		writer = &accounts.Writer{Store: store, Holder: cfg.Accounts.Holder, Lease: cfg.Accounts.Lease, Log: log,
			Seed: func() (*accounts.State, error) {
				data, err := os.ReadFile(cfg.TokensFile)
				if errors.Is(err, os.ErrNotExist) {
					return &accounts.State{}, nil
				}
				if err != nil {
					return nil, err
				}
				log.Info("accounts store is empty; seeding it from the tokens file", "file", cfg.TokensFile)
				return accounts.Parse(data, time.Now())
			}}
	}
	gwCfg := gateway.Config{
		Network: netPrefix, TunMTU: uint16(cfg.MTU),
		Keepalive: session.DefaultKeepalive, Idle: session.DefaultIdleTimeout,
		Accounts: staticAccounts, Deny: cfg.Deny,
	}
	if writer != nil {
		gwCfg.Gate, gwCfg.Commit, gwCfg.Log = writer.Serving, writer.Commit, log
		if cfg.Accounts.InviteKeyFile != "" {
			k, err := keyfile.LoadOrCreateSecret(cfg.Accounts.InviteKeyFile)
			if err != nil {
				return fmt.Errorf("accounts.invite-key-file: %w", err)
			}
			gwCfg.InviteKey = k[:]
		}
	}
	if gwCfg.HostAddrs, err = hostAddrs(); err != nil {
		return err
	}
	if cfg.DNS != "" {
		if gwCfg.DNS, err = netip.ParseAddr(cfg.DNS); err != nil {
			return fmt.Errorf("dns: %w", err)
		}
	}
	gw, err := gateway.New(gwCfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if writer != nil {
		// The service subnet stays apart from the tunnel network, the
		// host's addresses and denied networks (service-publication.md
		// §3.3).
		avoid := gw.ServiceAvoid()
		ctl := accounts.Control{Dir: cfg.Accounts.Control, RelayKey: static.Public, Avoid: avoid}
		unlock, err := ctl.Lock()
		if err != nil {
			return fmt.Errorf("accounts.control %s: %w", cfg.Accounts.Control, err)
		}
		defer unlock()
		var servicesErr string
		writer.OnState = func(st *accounts.State) {
			gw.Apply(st)
			// A subnet set while this relay was not running was not
			// checked against its networks: the gateway then admits no
			// service connection until it or they change.
			msg := ""
			if st.ServiceNet.Prefix.IsValid() {
				if err := gw.ServiceStatus(); err != nil {
					msg = err.Error()
				}
			}
			if msg != servicesErr {
				if msg != "" {
					log.Error("accounts: services disabled", "err", msg)
				} else if servicesErr != "" {
					log.Info("accounts: services enabled")
				}
				servicesErr = msg
			}
		}
		writer.OnLost = gw.Suspend
		writer.TokenFile = ctl.TokenFile()
		done := make(chan struct{})
		go func() { writer.Run(ctx); close(done) }()
		defer func() { stop(); <-done }() // release the lease on the way out
		go func() {
			if err := ctl.Serve(ctx, writer); err != nil {
				log.Error("accounts control socket stopped", "err", err)
			}
		}()
	}

	dev, err := tun.Create(cfg.TUN, cfg.MTU)
	if err != nil {
		return fmt.Errorf("create TUN: %w", err)
	}
	defer dev.Close()
	if err := dev.Configure(netPrefix, cfg.MTU); err != nil {
		return fmt.Errorf("configure %s: %w", dev.Name(), err)
	}
	conn, err := udp.Listen(listenAddr, udp.Options{NoOffload: !cfg.Offload})
	if err != nil {
		return err
	}
	defer conn.Close()

	var streams engine.DatagramConn
	tlsAddr := ""
	attempts := engine.NewAttemptLog(log)
	t := cfg.TLS
	if t.Listen != "" {
		cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
		if err != nil {
			return fmt.Errorf("tls.listen: %w", err)
		}
		ln, err := stream.Listen(t.Listen, stream.ListenerOptions{
			TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Camouflage: t.Camouflage,
			MaxConns: t.MaxConns, MaxPending: t.MaxHandshakes, MaxConnsPerSource: t.MaxConnsPerSource,
			HandshakeTimeout: t.HandshakeTimeout, Report: attempts.TLS,
		})
		if err != nil {
			return err
		}
		defer ln.Close()
		streams, tlsAddr = ln, ln.Addr().String()
	} else if cfg.Front.Listen != "" {
		cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
		if err != nil {
			return fmt.Errorf("front.listen: %w", err)
		}
		var site http.Handler
		if cfg.Front.Site != "" {
			site = http.FileServer(http.Dir(cfg.Front.Site))
		}
		front, err := stream.ListenFront(cfg.Front.Listen, stream.FrontOptions{
			TLS:    &tls.Config{Certificates: []tls.Certificate{cert}},
			Tokens: gw.Tokens(), Site: site,
			MaxConns: t.MaxConns, MaxPending: t.MaxHandshakes, MaxConnsPerSource: t.MaxConnsPerSource,
			HandshakeTimeout: t.HandshakeTimeout, Report: attempts.TLS,
		})
		if err != nil {
			return err
		}
		defer front.Close()
		streams, tlsAddr = front, front.Addr().String()
	}

	log.Info("relay listening", "config", configFile, "addr", conn.LocalAddr(), "tls", tlsAddr, "tun", dev.Name(), "network", netPrefix, "accounts_store", cfg.Accounts.Store,
		"host_addrs", gwCfg.HostAddrs, "deny", cfg.Deny, "diagnostics_dir", cfg.DiagnosticsDir,
		"public_key", keyfile.Encode(static.Public))
	rcfg := engine.RelayConfig{
		Session: session.RelayConfig{
			Static: static, ResetSecret: resetSecret, IdleTimeout: gwCfg.Idle + 10*time.Second,
			NoRedundancy: !cfg.Redundancy, NoFEC: !cfg.FEC, NoStreams: cfg.SplitTCP == "off",
			MaxSessions: cfg.Limits.Sessions, MaxPending: cfg.Limits.PendingHandshakes,
			HandshakesPerSecond: cfg.Limits.HandshakesPerSecond, HandshakesPerSource: cfg.Limits.HandshakesPerSource,
		},
		Conn: conn, Streams: streams, TUN: dev, Gateway: gw, Logger: log, StatusInterval: cfg.StatusInterval,
		Attempts: attempts, ServicesOnly: cfg.SplitTCP == "services-only",
		MaxServiceStreams: cfg.Services.MaxStreamsPerSession, MaxServiceConns: cfg.Services.MaxConnsPerService,
		MaxServiceTotal: cfg.Services.MaxConns,
		PrivateDNS:      cfg.privateDNS() && cfg.Accounts.Store != "",
	}
	if gwCfg.DNS.IsValid() {
		rcfg.DNSUpstream = netip.AddrPortFrom(gwCfg.DNS, 53)
	}
	if cfg.DiagnosticsDir != "" {
		if err := os.MkdirAll(cfg.DiagnosticsDir, 0o700); err != nil {
			return fmt.Errorf("diagnostics-dir: %w", err)
		}
		rcfg.Diagnostics = &diag.Store{Dir: cfg.DiagnosticsDir}
	}
	err = engine.RunRelay(ctx, rcfg)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// hostAddrs returns the IPv4 addresses of the host's interfaces, which
// only accounts with relay access may reach. They are read once, at
// startup: restart the relay after an interface's address changes.
func hostAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list host addresses: %w", err)
	}
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}
