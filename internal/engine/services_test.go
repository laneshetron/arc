package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/carrier/udp"
	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/gateway"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/wire"
)

// echoServer accepts connections on loopback and echoes them.
func echoServer(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	return l
}

// closeSpy is an upstream connection that reports its closing.
type closeSpy struct {
	*net.TCPConn
	closed chan struct{}
}

func (c *closeSpy) Close() error { close(c.closed); return c.TCPConn.Close() }

// isReset reports whether err ends a connection with a reset: not a
// clean end, not a timeout.
func isReset(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false // gonet's deadline errors do not wrap os.ErrDeadlineExceeded
	}
	return err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded)
}

// TestServiceIngress runs client and relay engines with a service
// registry (service-publication.md §5): the client splits connections to
// the service subnet with ordinary splitting off; the relay admits them
// by the registry and bridges them to the service's upstream, refuses
// everything else in the subnet, and resets a connection whose grant is
// withdrawn. The relay accepts service streams only.
func TestServiceIngress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	loop := netip.MustParseAddrPort("127.0.0.1:0")
	relayKey, _ := crypto.GenerateStaticKey(nil)
	clientKey, _ := crypto.GenerateStaticKey(nil)
	echo := echoServer(t)

	now := time.Now()
	st := &accounts.State{}
	accounts.AddAccount(st, "ops", false, 0)
	_, token, err := accounts.AddToken(st, "ops", "laptop", now)
	if err != nil {
		t.Fatal(err)
	}
	st.Devices[0].Key = clientKey.Public
	for _, step := range []func() (string, error){
		func() (string, error) { return accounts.SetServiceSubnet(st, "10.78.0.0/24") },
		func() (string, error) {
			return accounts.AddService(st, "ops/echo", &accounts.ServiceRequest{Port: 7, Provider: "relay", Target: "tcp:" + echo.Addr().String()}, now)
		},
		func() (string, error) {
			return accounts.AddService(st, "ops/other", &accounts.ServiceRequest{Port: 7, Provider: "relay", Target: "tcp:" + echo.Addr().String()}, now)
		},
		func() (string, error) { return accounts.GrantService(st, "ops/echo", "ops/laptop", nil, now) },
	} {
		if _, err := step(); err != nil {
			t.Fatal(err)
		}
	}
	service := netip.AddrPortFrom(st.Services[0].Addr, 7)
	ungranted := netip.AddrPortFrom(st.Services[1].Addr, 7)
	gw, err := gateway.New(gateway.Config{Network: netip.MustParsePrefix("10.77.0.1/24"), TunMTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	gw.Apply(st)

	relayConn, err := udp.Listen(loop, udp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer relayConn.Close()
	relayTUN := newMemTUN()
	defer relayTUN.Close()
	ordinary := make(chan netip.AddrPort, 4)
	// hold, when set, keeps the next service dial waiting until closed.
	holdDial := make(chan chan struct{}, 1)
	dialed := make(chan struct{}, 4)
	upstreamClosed := make(chan struct{})
	go RunRelay(ctx, RelayConfig{
		DialService: func(ctx context.Context, target string) (net.Conn, error) {
			select {
			case hold := <-holdDial:
				dialed <- struct{}{}
				<-hold
				c, err := dialService(context.Background(), target) // a connect that ignores cancellation
				if err != nil {
					return nil, err
				}
				return &closeSpy{c.(*net.TCPConn), upstreamClosed}, nil
			default:
			}
			return dialService(ctx, target)
		},
		Session: session.RelayConfig{Static: relayKey, ResetSecret: [32]byte{1}},
		Conn:    relayConn, TUN: relayTUN, Gateway: gw, ServicesOnly: true,
		AllowDial: func(netip.AddrPort) bool { return true },
		Dial: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			ordinary <- dst
			return nil, errors.New("not dialed in services-only mode")
		},
	})

	clientConn, err := udp.Listen(loop, udp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	clientTUN := newMemTUN()
	defer clientTUN.Close()
	established := make(chan wire.AuthResult, 1)
	go RunClient(ctx, ClientConfig{
		Session: session.ClientConfig{Static: clientKey, RelayPublic: relayKey.Public, Credential: token},
		Relay:   relayConn.LocalAddr(), Carriers: []Carrier{{Name: "lo", Conn: clientConn}}, TUN: clientTUN,
		OnEstablished: func(r wire.AuthResult) error { established <- r; return nil },
		SplitTCP:      SplitOff,
	})
	var lease netip.Addr
	select {
	case r := <-established:
		lease = netip.AddrFrom4(r.IPv4)
		if r.Features&wire.FeatureStreams == 0 {
			t.Fatal("a services-only relay did not offer streams")
		}
	case <-ctx.Done():
		t.Fatal("session not established")
	}

	// Raw IP to the subnet never leaves the client; sent before the app
	// stack starts, so nothing else is on the TUN.
	clientTUN.in <- [][]byte{ipv4(lease, service.Addr(), 60, 1)}
	app := appStack(t, ctx, clientTUN, lease)
	dial := func(dst netip.AddrPort) (*gonet.TCPConn, error) {
		return gonet.DialContextTCP(ctx, app, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dst.Addr().As4()),
			Port: dst.Port()}, gvipv4.ProtocolNumber)
	}
	refusedRead := func(name string, dst netip.AddrPort) {
		t.Helper()
		conn, err := dial(dst)
		if err == nil {
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, err = conn.Read(make([]byte, 1))
			conn.Close()
		}
		if !isReset(err) {
			t.Errorf("%s: %v, want a reset", name, err)
		}
	}

	conn, err := dial(service)
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("service over arc "), 1000)
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo through the service: %v", err)
	}

	refusedRead("wrong port", netip.AddrPortFrom(service.Addr(), 8))
	refusedRead("ungranted service", ungranted)
	refusedRead("unallocated address", netip.MustParseAddrPort("10.78.0.200:7"))
	refusedRead("resolver address", netip.MustParseAddrPort("10.78.0.1:53"))

	// Withdrawing the grant resets the live connection.
	next := st.Clone()
	if _, err := accounts.UngrantService(next, "ops/echo", "ops/laptop"); err != nil {
		t.Fatal(err)
	}
	gw.Apply(next)
	// Well within ServiceRecheck: the state change itself closes it.
	conn.SetReadDeadline(time.Now().Add(ServiceRecheck / 2))
	if _, err := conn.Read(make([]byte, 1)); !isReset(err) {
		t.Errorf("connection after its grant was withdrawn: %v, want a reset", err)
	}
	refusedRead("after the ungrant", service)

	// A grant withdrawn while the upstream is being dialed: the dial's
	// completion is not bridged.
	if _, err := accounts.GrantService(next, "ops/echo", "ops/laptop", nil, now); err != nil {
		t.Fatal(err)
	}
	gw.Apply(next)
	hold := make(chan struct{})
	holdDial <- hold
	conn, err = dial(service)
	if err != nil {
		t.Fatal(err)
	}
	<-dialed
	last := next.Clone()
	if _, err := accounts.UngrantService(last, "ops/echo", "ops/laptop"); err != nil {
		t.Fatal(err)
	}
	gw.Apply(last)
	close(hold)
	conn.Write([]byte("x"))
	conn.SetReadDeadline(time.Now().Add(ServiceRecheck / 2))
	if _, err := conn.Read(make([]byte, 1)); !isReset(err) {
		t.Errorf("connection whose grant was withdrawn while dialing: %v, want a reset", err)
	}
	select {
	case <-upstreamClosed:
	case <-time.After(ServiceRecheck / 2):
		t.Error("the upstream connection of a stream revoked while dialing was kept")
	}

	select {
	case d := <-ordinary:
		t.Errorf("services-only relay dialed %v", d)
	default:
	}
	for {
		select {
		case p := <-relayTUN.out:
			if dst := netip.AddrFrom4([4]byte(p[16:20])); gw.IsService(dst) {
				t.Errorf("a packet for the service subnet reached the relay's TUN: %x", p[:20])
			}
			continue
		default:
		}
		break
	}
}

// TestServicesOnlyRefusesOrdinaryStreams: a services-only relay resets
// streams to destinations outside the service subnet, without dialing.
func TestServicesOnlyRefusesOrdinaryStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	loop := netip.MustParseAddrPort("127.0.0.1:0")
	relayKey, _ := crypto.GenerateStaticKey(nil)
	clientKey, _ := crypto.GenerateStaticKey(nil)
	gw, err := gateway.New(gateway.Config{Network: netip.MustParsePrefix("10.77.0.1/24"), TunMTU: 1280,
		Tokens: [][]byte{[]byte("secret")}})
	if err != nil {
		t.Fatal(err)
	}
	relayConn, _ := udp.Listen(loop, udp.Options{})
	defer relayConn.Close()
	relayTUN := newMemTUN()
	defer relayTUN.Close()
	dialed := make(chan netip.AddrPort, 1)
	go RunRelay(ctx, RelayConfig{
		Session: session.RelayConfig{Static: relayKey, ResetSecret: [32]byte{1}},
		Conn:    relayConn, TUN: relayTUN, Gateway: gw, ServicesOnly: true,
		AllowDial: func(netip.AddrPort) bool { return true },
		Dial: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			dialed <- dst
			return nil, errors.New("refused")
		},
	})
	clientConn, _ := udp.Listen(loop, udp.Options{})
	defer clientConn.Close()
	clientTUN := newMemTUN()
	defer clientTUN.Close()
	established := make(chan wire.AuthResult, 1)
	go RunClient(ctx, ClientConfig{
		Session: session.ClientConfig{Static: clientKey, RelayPublic: relayKey.Public, Credential: []byte("secret")},
		Relay:   relayConn.LocalAddr(), Carriers: []Carrier{{Name: "lo", Conn: clientConn}}, TUN: clientTUN,
		OnEstablished: func(r wire.AuthResult) error { established <- r; return nil },
		SplitTCP:      SplitAlways,
	})
	var lease netip.Addr
	select {
	case r := <-established:
		lease = netip.AddrFrom4(r.IPv4)
	case <-ctx.Done():
		t.Fatal("session not established")
	}
	app := appStack(t, ctx, clientTUN, lease)
	conn, err := gonet.DialContextTCP(ctx, app, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 7}), Port: 443},
		gvipv4.ProtocolNumber)
	if err == nil {
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, err = conn.Read(make([]byte, 1))
	}
	if !isReset(err) {
		t.Errorf("ordinary stream on a services-only relay: %v, want a reset", err)
	}
	select {
	case d := <-dialed:
		t.Errorf("dialed %v", d)
	default:
	}
}

// TestServiceSubnetNeverRawIP: a client announced a service subnet
// sends nothing to it as raw IP, whatever the protocol or fragment. The
// relay would drop such packets too; the hook sees what the client sent.
func TestServiceSubnetNeverRawIP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	subnet := netip.MustParsePrefix("10.78.0.0/24")
	raw := make(chan []byte, 16)
	testHookRelayIP = func(p []byte) {
		if len(p) >= 20 && subnet.Contains(netip.AddrFrom4([4]byte(p[16:20]))) {
			raw <- bytes.Clone(p)
		}
	}
	t.Cleanup(func() { testHookRelayIP = nil })
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"a"}, split: SplitAlways})
	lease := rig.lease
	svc := rig.services[0].Addr()
	udpPkt := ipv4(lease, svc, 60, 1)
	syn := ipv4(lease, svc, 60, 2)
	syn[9], syn[20+13] = 6, 0x02 // split: a stream, not raw IP
	frag := ipv4(lease, svc, 60, 3)
	frag[9], frag[6], frag[7] = 6, 0x00, 0x10 // a later fragment of a TCP packet
	unknown := ipv4(lease, svc, 60, 4)
	unknown[9], unknown[20+13] = 6, 0x10 // an ACK of no split connection
	rig.clientTUN.in <- [][]byte{udpPkt, syn, frag, unknown}
	// An ordinary packet after them shows the path works and that the
	// others had their chance to arrive first.
	marker := ipv4(lease, netip.MustParseAddr("198.51.100.7"), 60, 5)
	rig.clientTUN.in <- [][]byte{marker}
	for {
		p := recv(t, rig.relayTUN.out)
		if bytes.Equal(p, marker) {
			break
		}
	}
	select {
	case p := <-raw:
		t.Fatalf("raw IP to the service subnet left the client: %x", p[:24])
	default:
	}
}

// rigOptions configure a serviceRig.
type rigOptions struct {
	names []string // echo services ops/NAME, each granted to the device
	relay RelayConfig
	gate  func() bool      // the gateway's serving gate; nil: always serving
	now   func() time.Time // the gateway's clock; nil: time.Now
	split SplitMode        // the client's ordinary splitting
	// refuseRoute, if set, says whether the host refuses to route a
	// session's service subnet (OnEstablished's ErrServiceSubnetRefused).
	refuseRoute func(netip.Prefix) bool
	// subnets, if set, receives every OnServiceSubnet call's prefix.
	subnets chan netip.Prefix
	// dials, if set, counts the relay's upstream dials.
	dials *atomic.Int32
	// held, if set, holds service dials (see heldDialer).
	held *heldDialer
	// relayCtx, if set, runs the relay (else the rig's context), so a
	// test can stop it alone; the rig's relayDone closes once it returns.
	relayCtx context.Context
	// provider, if set, also runs the device ops/desktop, key-bound, as
	// a client on this context (the rig's desktop), once the laptop's
	// session is up.
	provider context.Context
}

// heldDialer holds the next service dial until released, reporting
// when it started and whether its context was canceled meanwhile. The
// dial then completes regardless, as a slow connect can, into a
// connection that reports its closing.
type heldDialer struct {
	hold     chan chan struct{}
	started  chan struct{}
	canceled chan struct{}
	closed   chan struct{}
}

func newHeldDialer() *heldDialer {
	return &heldDialer{hold: make(chan chan struct{}, 1), started: make(chan struct{}, 16),
		canceled: make(chan struct{}, 16), closed: make(chan struct{}, 16)}
}

// next holds the next dial until the returned function is called.
func (h *heldDialer) next() (release func()) {
	ch := make(chan struct{})
	h.hold <- ch
	return func() { close(ch) }
}

func (h *heldDialer) dial(ctx context.Context, target string) (net.Conn, error) {
	select {
	case hold := <-h.hold:
		h.started <- struct{}{}
		select {
		case <-ctx.Done():
			h.canceled <- struct{}{}
			<-hold
		case <-hold:
		}
		c, err := dialService(context.Background(), target)
		if err != nil {
			return nil, err
		}
		return &signalConn{c.(*net.TCPConn), h.closed}, nil
	default:
	}
	return dialService(ctx, target)
}

// signalConn is an upstream connection that reports its closing.
type signalConn struct {
	*net.TCPConn
	closed chan struct{}
}

func (c *signalConn) Close() error { c.closed <- struct{}{}; return c.TCPConn.Close() }

// serviceRig is a relay with a registry of echo services, each granted
// to the client's device, and a client whose application stack dials
// through it.
type serviceRig struct {
	services []netip.AddrPort
	gw       *gateway.Gateway
	st       *accounts.State // the applied state; change a Clone and apply it
	app      *stack.Stack
	logs     *syncBuffer
	lease    netip.Addr
	echo     netip.AddrPort // the echo upstream every service targets
	// clientTUN and relayTUN are the client's and relay's TUN devices:
	// raw IP in at the client, out at the relay.
	clientTUN, relayTUN *memTUN
	// relayDone is closed once RunRelay has returned.
	relayDone chan struct{}
	// desktop is the provider device's client, with rigOptions.provider:
	// its lease, and its host (an application stack on its TUN).
	desktopLease netip.Addr
	desktop      *stack.Stack
	// relayPublic and relayAddr reach the relay, for more devices.
	relayPublic []byte
	relayAddr   netip.AddrPort
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startServiceRig(t *testing.T, ctx context.Context, o rigOptions) *serviceRig {
	t.Helper()
	loop := netip.MustParseAddrPort("127.0.0.1:0")
	relayKey, _ := crypto.GenerateStaticKey(nil)
	clientKey, _ := crypto.GenerateStaticKey(nil)
	echo := echoServer(t)
	now := time.Now()
	if o.now != nil {
		now = o.now()
	}
	st := &accounts.State{}
	accounts.AddAccount(st, "ops", false, 0)
	_, token, err := accounts.AddToken(st, "ops", "laptop", now)
	if err != nil {
		t.Fatal(err)
	}
	st.Devices[0].Key = clientKey.Public
	desktopKey, _ := crypto.GenerateStaticKey(nil)
	var desktopToken []byte
	if o.provider != nil {
		if _, desktopToken, err = accounts.AddToken(st, "ops", "desktop", now); err != nil {
			t.Fatal(err)
		}
		st.Devices[len(st.Devices)-1].Key = desktopKey.Public
	}
	if _, err := accounts.SetServiceSubnet(st, "10.78.0.0/24"); err != nil {
		t.Fatal(err)
	}
	rig := &serviceRig{logs: &syncBuffer{}, relayDone: make(chan struct{}), echo: netip.MustParseAddrPort(echo.Addr().String())}
	for _, name := range o.names {
		if _, err := accounts.AddService(st, "ops/"+name, &accounts.ServiceRequest{Port: 7, Provider: "relay", Target: "tcp:" + echo.Addr().String()}, now); err != nil {
			t.Fatal(err)
		}
		if _, err := accounts.GrantService(st, "ops/"+name, "ops/laptop", nil, now); err != nil {
			t.Fatal(err)
		}
		rig.services = append(rig.services, netip.AddrPortFrom(st.Services[len(st.Services)-1].Addr, 7))
	}
	rig.gw, err = gateway.New(gateway.Config{Network: netip.MustParsePrefix("10.77.0.1/24"), TunMTU: 1280, Gate: o.gate, Now: o.now})
	if err != nil {
		t.Fatal(err)
	}
	rig.st = st
	rig.gw.Apply(st)
	relayConn, _ := udp.Listen(loop, udp.Options{})
	t.Cleanup(func() { relayConn.Close() })
	relayTUN := newMemTUN()
	t.Cleanup(relayTUN.Close)
	rc := o.relay
	rc.Session = session.RelayConfig{Static: relayKey, ResetSecret: [32]byte{1}}
	rc.Conn, rc.TUN, rc.Gateway = relayConn, relayTUN, rig.gw
	rc.Logger = slog.New(slog.NewTextHandler(rig.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if o.held != nil {
		rc.DialService = o.held.dial
	}
	if o.dials != nil {
		rc.DialService = func(ctx context.Context, target string) (net.Conn, error) {
			o.dials.Add(1)
			return dialService(ctx, target)
		}
	}
	relayCtx := ctx
	if o.relayCtx != nil {
		relayCtx = o.relayCtx
	}
	go func() { RunRelay(relayCtx, rc); close(rig.relayDone) }()
	clientConn, _ := udp.Listen(loop, udp.Options{})
	t.Cleanup(func() { clientConn.Close() })
	clientTUN := newMemTUN()
	t.Cleanup(clientTUN.Close)
	established := make(chan wire.AuthResult, 1)
	var offered netip.Prefix
	go RunClient(ctx, ClientConfig{
		Session: session.ClientConfig{Static: clientKey, RelayPublic: relayKey.Public, Credential: token},
		Relay:   relayConn.LocalAddr(), Carriers: []Carrier{{Name: "lo", Conn: clientConn}}, TUN: clientTUN,
		OnServiceSubnet: func(p netip.Prefix) error {
			offered = p
			if o.subnets != nil {
				o.subnets <- p
			}
			return nil
		},
		OnEstablished: func(r wire.AuthResult) error {
			select {
			case established <- r:
			default:
			}
			if o.refuseRoute != nil && offered.IsValid() && o.refuseRoute(offered) {
				return fmt.Errorf("%w: overlaps a host route", ErrServiceSubnetRefused)
			}
			return nil
		},
		SplitTCP: o.split,
	})
	var lease netip.Addr
	select {
	case r := <-established:
		lease = netip.AddrFrom4(r.IPv4)
	case <-ctx.Done():
		t.Fatal("session not established")
	}
	rig.lease, rig.clientTUN, rig.relayTUN = lease, clientTUN, relayTUN
	rig.app = appStack(t, ctx, clientTUN, lease)
	rig.relayPublic, rig.relayAddr = relayKey.Public, relayConn.LocalAddr()
	if o.provider != nil {
		var tun *memTUN
		rig.desktopLease, tun = rig.runDevice(t, ctx, o.provider, desktopKey, desktopToken)
		rig.desktop = appStack(t, ctx, tun, rig.desktopLease)
	}
	return rig
}

// deviceEcho runs an echo service on a device's host at its lease and
// port, and returns the peer address of each connection it accepts.
func deviceEcho(t *testing.T, host *stack.Stack, lease netip.Addr, port uint16) chan netip.Addr {
	t.Helper()
	ln, err := gonet.ListenTCP(host, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(lease.As4()), Port: port}, gvipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	peers := make(chan netip.Addr, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case peers <- netip.MustParseAddrPort(c.RemoteAddr().String()).Addr():
			default:
			}
			go func() {
				io.Copy(c, c)
				c.(*gonet.TCPConn).CloseWrite()
			}()
		}
	}()
	return peers
}

// addDeviceService adds the service ops/NAME at port, provided by the
// device provider with target, granted to the laptop: its address.
func (r *serviceRig) addDeviceService(t *testing.T, name, provider string, port uint16, target string) netip.AddrPort {
	t.Helper()
	r.apply(t, func(st *accounts.State) (string, error) {
		if _, err := accounts.AddService(st, "ops/"+name, &accounts.ServiceRequest{Port: port, Provider: provider, Target: target}, time.Now()); err != nil {
			return "", err
		}
		return accounts.GrantService(st, "ops/"+name, "ops/laptop", nil, time.Now())
	})
	return netip.AddrPortFrom(r.st.Services[len(r.st.Services)-1].Addr, port)
}

// runDevice runs a device's client, with key and credential, on runCtx
// until it ends: its lease and TUN.
func (r *serviceRig) runDevice(t *testing.T, ctx, runCtx context.Context, key crypto.StaticKey, credential []byte) (netip.Addr, *memTUN) {
	t.Helper()
	conn, _ := udp.Listen(netip.MustParseAddrPort("127.0.0.1:0"), udp.Options{})
	t.Cleanup(func() { conn.Close() })
	tun := newMemTUN()
	t.Cleanup(tun.Close)
	up := make(chan wire.AuthResult, 1)
	go RunClient(runCtx, ClientConfig{
		Session: session.ClientConfig{Static: key, RelayPublic: r.relayPublic, Credential: credential},
		Relay:   r.relayAddr, Carriers: []Carrier{{Name: "lo", Conn: conn}}, TUN: tun,
		OnEstablished: func(a wire.AuthResult) error {
			select {
			case up <- a:
			default:
			}
			return nil
		},
	})
	select {
	case a := <-up:
		return netip.AddrFrom4(a.IPv4), tun
	case <-ctx.Done():
		t.Fatal("the device's session not established")
	}
	return netip.Addr{}, nil
}

// addDevice adds the device ops/NAME, key-bound, and runs it on runCtx:
// its lease, and its TUN.
func (r *serviceRig) addDevice(t *testing.T, ctx, runCtx context.Context, name string) (netip.Addr, *memTUN) {
	t.Helper()
	key, _ := crypto.GenerateStaticKey(nil)
	var token []byte
	r.apply(t, func(st *accounts.State) (string, error) {
		var err error
		if _, token, err = accounts.AddToken(st, "ops", name, time.Now()); err != nil {
			return "", err
		}
		st.Devices[len(st.Devices)-1].Key = key.Public
		return "", nil
	})
	return r.runDevice(t, ctx, runCtx, key, token)
}

// apply applies change to a copy of the rig's state.
func (r *serviceRig) apply(t *testing.T, change func(*accounts.State) (string, error)) {
	t.Helper()
	next := r.st.Clone()
	if _, err := change(next); err != nil {
		t.Fatal(err)
	}
	r.st = next
	r.gw.Apply(next)
}

// dial connects the application to dst, returning its endpoint too, to
// reset the connection (Abort).
func (r *serviceRig) dial(t *testing.T, ctx context.Context, dst netip.AddrPort) (*gonet.TCPConn, tcpip.Endpoint, error) {
	t.Helper()
	var wq waiter.Queue
	ep, terr := r.app.NewEndpoint(tcp.ProtocolNumber, gvipv4.ProtocolNumber, &wq)
	if terr != nil {
		t.Fatal(terr)
	}
	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	terr = ep.Connect(tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dst.Addr().As4()), Port: dst.Port()})
	if _, started := terr.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ready:
		case <-ctx.Done():
			ep.Close()
			return nil, nil, ctx.Err()
		}
		terr = ep.LastError()
	}
	if terr != nil {
		ep.Close()
		return nil, nil, errors.New(terr.String())
	}
	return gonet.NewTCPConn(&wq, ep), ep, nil
}

// open dials dst and checks it echoes.
func (r *serviceRig) open(t *testing.T, ctx context.Context, dst netip.AddrPort) *gonet.TCPConn {
	t.Helper()
	conn, _, err := r.dial(t, ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoes(conn); err != nil {
		t.Fatalf("open to %v: %v", dst, err)
	}
	return conn
}

// refused dials dst and checks it is reset, and that the relay logged
// the refusal with want.
func (r *serviceRig) refused(t *testing.T, ctx context.Context, name string, dst netip.AddrPort, want string) {
	t.Helper()
	before := strings.Count(r.logs.String(), want)
	conn, _, err := r.dial(t, ctx, dst)
	if err == nil {
		err = echoes(conn)
		conn.Close()
	}
	if !isReset(err) {
		t.Errorf("%s: %v, want a reset", name, err)
	}
	if want != "" && strings.Count(r.logs.String(), want) <= before {
		t.Errorf("%s: no %q logged:\n%s", name, want, r.logs.String())
	}
}

// echoes reports whether conn is bridged to an echo service, or why not.
func echoes(conn *gonet.TCPConn) error {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if string(got) != "ping" {
		return fmt.Errorf("echoed %q", got)
	}
	return nil
}

// openHeld opens a connection to dst whose dial is held, retrying while
// the relay refuses it (a place not yet freed), and returns it once the
// dial has started.
func (r *serviceRig) openHeld(t *testing.T, ctx context.Context, held *heldDialer, dst netip.AddrPort) (*gonet.TCPConn, tcpip.Endpoint, func()) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		release := held.next()
		conn, ep, err := r.dial(t, ctx, dst)
		if err == nil {
			select {
			case <-held.started:
				return conn, ep, release
			case <-time.After(time.Second):
				conn.Close()
			}
		}
		<-held.hold // not dialed: take the hold back
		if time.Now().After(deadline) {
			t.Fatalf("no held dial to %v: %v", dst, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// eventually retries f until it succeeds or 10 s pass.
func eventually(t *testing.T, what string, f func() error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// wait waits for a signal on ch, or fails.
func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("no %s", what)
	}
}

// TestServiceLimits: a session's service streams, a service's
// connections and the relay's service connections are bounded; an open
// past any is reset (CAPACITY) without preempting a connection, a closed
// connection frees its place, and ordinary streams still open while
// services are at their limit.
func TestServiceLimits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ordinary := echoServer(t)
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"a", "b", "c"}, split: SplitAlways, relay: RelayConfig{
		MaxServiceStreams: 3, MaxServiceConns: 2, MaxServiceTotal: 4,
		AllowDial: func(netip.AddrPort) bool { return true },
		Dial: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ordinary.Addr().String())
		},
	}})
	a, b := rig.services[0], rig.services[1]
	a1, a2 := rig.open(t, ctx, a), rig.open(t, ctx, a)
	rig.refused(t, ctx, "a third connection to a", a, "the service's connections")
	b1 := rig.open(t, ctx, b)
	rig.refused(t, ctx, "a fourth service stream in the session", b, "the session's service streams")
	for i, c := range []*gonet.TCPConn{a1, a2, b1} {
		if err := echoes(c); err != nil {
			t.Errorf("connection %d after refusals: %v", i, err)
		}
	}
	// Ordinary streams share the session's cap but not the service limits.
	o := rig.open(t, ctx, netip.MustParseAddrPort("198.51.100.7:443"))
	o.Close()

	// Closing a connection frees its place, once the relay sees it end.
	a1.Close()
	eventually(t, "a place freed after a close", func() error {
		conn, _, err := rig.dial(t, ctx, a)
		if err != nil {
			return err
		}
		defer conn.Close()
		return echoes(conn)
	})
}

// TestServiceTotalLimit: the relay's service connections are bounded in
// all, across services.
func TestServiceTotalLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"a", "b", "c"}, relay: RelayConfig{MaxServiceTotal: 2}})
	a1 := rig.open(t, ctx, rig.services[0])
	rig.open(t, ctx, rig.services[1])
	rig.refused(t, ctx, "a third service connection on the relay", rig.services[2], "the relay's service connections")
	a1.Close()
	eventually(t, "a place freed after a close", func() error {
		conn, _, err := rig.dial(t, ctx, rig.services[2])
		if err != nil {
			return err
		}
		defer conn.Close()
		return echoes(conn)
	})
}

// TestPendingServiceDial: a service connection whose upstream is still
// being dialed is ended by a revocation or the client's reset: its dial's
// context is canceled, a late connection is closed, and it keeps its
// place in the limits until the dial is settled. A FIN is not a reset.
func TestPendingServiceDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	held := newHeldDialer()
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"a"}, held: held, relay: RelayConfig{MaxServiceConns: 1}})
	a := rig.services[0]

	// Revoked while dialing.
	conn, _, release := rig.openHeld(t, ctx, held, a)
	rig.apply(t, func(st *accounts.State) (string, error) { return accounts.UngrantService(st, "ops/a", "ops/laptop") })
	waitSignal(t, held.canceled, "dial cancellation after the ungrant")
	if err := echoes(conn); !isReset(err) {
		t.Errorf("connection revoked while dialing: %v, want a reset", err)
	}
	// Granted again before the canceled dial is settled: it still holds
	// the service's one place.
	rig.apply(t, func(st *accounts.State) (string, error) {
		return accounts.GrantService(st, "ops/a", "ops/laptop", nil, time.Now())
	})
	rig.refused(t, ctx, "an open while a canceled dial is unsettled", a, "the service's connections")
	release()
	waitSignal(t, held.closed, "the late upstream connection closed")
	eventually(t, "the place freed once the dial settled", func() error {
		conn, _, err := rig.dial(t, ctx, a)
		if err != nil {
			return err
		}
		defer conn.Close()
		return echoes(conn)
	})

	// Reset by the client while dialing.
	_, ep, release := rig.openHeld(t, ctx, held, a)
	ep.Abort()
	waitSignal(t, held.canceled, "dial cancellation after the client's reset")
	release()
	waitSignal(t, held.closed, "the late upstream connection closed")

	// A FIN while dialing is not a reset: the dial completes and the
	// bridge carries what was sent before it.
	conn, _, release = rig.openHeld(t, ctx, held, a)
	conn.Write([]byte("fin"))
	conn.CloseWrite()
	time.Sleep(100 * time.Millisecond)
	select {
	case <-held.canceled:
		t.Fatal("a FIN canceled the dial")
	default:
	}
	release()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if got, err := io.ReadAll(conn); err != nil || string(got) != "fin" {
		t.Errorf("half-closed while dialing: %q %v", got, err)
	}
}

// TestRelayShutdownClosesLateDials: dials still pending when the relay
// stops, completing afterwards into connections despite their
// cancellation, are closed rather than left in a queue nobody reads,
// for service and ordinary streams alike.
func TestRelayShutdownClosesLateDials(t *testing.T) {
	for _, kind := range []string{"service", "ordinary"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			relayCtx, stop := context.WithCancel(ctx)
			defer stop()
			held := newHeldDialer()
			o := rigOptions{names: []string{"a"}, held: held, relayCtx: relayCtx}
			if kind == "ordinary" {
				echo := echoServer(t)
				o.split = SplitAlways
				o.relay = RelayConfig{
					AllowDial: func(netip.AddrPort) bool { return true },
					Dial: func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
						return held.dial(ctx, "tcp:"+echo.Addr().String())
					},
				}
			}
			rig := startServiceRig(t, ctx, o)
			dst := rig.services[0]
			if kind == "ordinary" {
				dst = netip.MustParseAddrPort("192.0.2.1:7")
			}
			// Each late result would be queued or closed at random were
			// results buffered: with eight, all closed by chance is 1/256.
			const n = 8
			var releases []func()
			for range n {
				_, _, release := rig.openHeld(t, ctx, held, dst)
				releases = append(releases, release)
			}
			stop()
			waitSignal(t, rig.relayDone, "the relay's return")
			for i := range n {
				waitSignal(t, held.canceled, fmt.Sprintf("dial %d canceled", i+1))
			}
			for _, release := range releases {
				release()
			}
			for i := range n {
				waitSignal(t, held.closed, fmt.Sprintf("late connection %d closed", i+1))
			}
		})
	}
}

// TestServiceSubnetChangeReconnects: a session's service subnet is fixed
// for its lifetime, so when the relay's changes the relay reconnects the
// session, which is announced the new one and reaches a service there,
// with ordinary splitting off (so only the announcement routes it).
func TestServiceSubnetChangeReconnects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rig := startServiceRig(t, ctx, rigOptions{split: SplitOff}) // 10.78.0.0/24, nothing allocated
	rig.apply(t, func(st *accounts.State) (string, error) {
		if _, err := accounts.SetServiceSubnet(st, "10.79.0.0/24"); err != nil {
			return "", err
		}
		if _, err := accounts.AddService(st, "ops/moved", &accounts.ServiceRequest{Port: 7, Provider: "relay",
			Target: "tcp:" + rig.echo.String()}, time.Now()); err != nil {
			return "", err
		}
		return accounts.GrantService(st, "ops/moved", "ops/laptop", nil, time.Now())
	})
	dst := netip.AddrPortFrom(rig.st.Services[len(rig.st.Services)-1].Addr, 7)
	if !netip.MustParsePrefix("10.79.0.0/24").Contains(dst.Addr()) {
		t.Fatalf("service at %v", dst)
	}
	eventually(t, "the service in the new subnet reached", func() error {
		dctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		conn, _, err := rig.dial(t, dctx, dst)
		if err != nil {
			return err
		}
		defer conn.Close()
		return echoes(conn)
	})
	if !strings.Contains(rig.logs.String(), "session reconnected: the service subnet changed") {
		t.Error("the relay did not reconnect the session")
	}
}

// TestServiceDialCompletionChecksGate: a dial completing while the
// writer does not serve (a change unresolved, so the applied state may
// be stale) is not bridged, while established connections go on.
func TestServiceDialCompletionChecksGate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var serving atomic.Bool
	serving.Store(true)
	held := newHeldDialer()
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"a"}, held: held, gate: serving.Load,
		relay: RelayConfig{ServiceRecheck: 50 * time.Millisecond}})
	a := rig.services[0]
	established := rig.open(t, ctx, a)
	release := held.next()
	conn, _, err := rig.dial(t, ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	waitSignal(t, held.started, "dial")
	serving.Store(false)
	release()
	waitSignal(t, held.closed, "the upstream closed")
	if err := echoes(conn); !isReset(err) {
		t.Errorf("a dial completed while not serving: %v, want a reset", err)
	}
	time.Sleep(200 * time.Millisecond) // several rechecks
	if err := echoes(established); err != nil {
		t.Errorf("an established connection while not serving: %v", err)
	}
	rig.refused(t, ctx, "a new open while not serving", a, "not serving")
	serving.Store(true)
	rig.open(t, ctx, a).Close()
}

// TestServiceExpiry: connections end once their grant or service
// expires, with no change to the registry, within the recheck interval;
// new opens are refused at once.
func TestServiceExpiry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var clock atomic.Int64
	start := time.Now().Truncate(time.Second)
	clock.Store(start.UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"a", "b"}, now: now, relay: RelayConfig{ServiceRecheck: 50 * time.Millisecond}})
	rig.apply(t, func(st *accounts.State) (string, error) {
		if _, err := accounts.UngrantService(st, "ops/a", "ops/laptop"); err != nil {
			return "", err
		}
		return accounts.GrantService(st, "ops/a", "ops/laptop", &accounts.ServiceRequest{TTL: time.Hour}, now())
	})
	rig.apply(t, func(st *accounts.State) (string, error) {
		x, err := st.ServiceByID(st.Services[1].ID), error(nil)
		x.Expires = now().Add(2 * time.Hour)
		return "", err
	})
	a, b := rig.open(t, ctx, rig.services[0]), rig.open(t, ctx, rig.services[1])

	clock.Store(start.Add(time.Hour).UnixNano())
	a.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := a.Read(make([]byte, 1)); !isReset(err) {
		t.Errorf("connection after its grant expired: %v, want a reset", err)
	}
	if err := echoes(b); err != nil {
		t.Errorf("connection to an unexpired service: %v", err)
	}
	rig.refused(t, ctx, "an open after the grant expired", rig.services[0], "service connection refused")

	clock.Store(start.Add(2 * time.Hour).UnixNano())
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := b.Read(make([]byte, 1)); !isReset(err) {
		t.Errorf("connection after its service expired: %v, want a reset", err)
	}
	rig.refused(t, ctx, "an open after the service expired", rig.services[1], "service connection refused")
}

func TestServiceTableCounts(t *testing.T) {
	tab := newServiceTable()
	s1, s2 := &session.RelaySession{}, &session.RelaySession{}
	x, y := accounts.NewServiceID(), accounts.NewServiceID()
	conn := func(id accounts.ServiceID) *serviceConn { return &serviceConn{binding: serviceBinding{id: id}} }
	tab.add(streamKey{s1, 1}, conn(x))
	tab.add(streamKey{s1, 1}, conn(x)) // again: counted once
	tab.add(streamKey{s1, 2}, conn(y))
	tab.add(streamKey{s2, 1}, conn(x))
	limits := func(perSession, perService, total int) serviceLimits {
		return serviceLimits{perSession, perService, total, 9}
	}
	none := accounts.ID{}
	if tab.bySession[s1] != 2 || tab.byService[x] != 2 || tab.full(s1, y, none, limits(2, 9, 9)) == "" ||
		tab.full(s2, x, none, limits(9, 2, 9)) == "" || tab.full(s2, y, none, limits(9, 9, 3)) == "" ||
		tab.full(s2, y, none, limits(2, 2, 4)) != "" {
		t.Fatalf("counts %v %v", tab.bySession, tab.byService)
	}
	// A device's connections count against it across its services and
	// sessions, and against its sessions' stacks, until removed.
	dev := accounts.ID{7}
	st1, st2 := &providerStack{}, &providerStack{}
	devConn := func(id accounts.ServiceID, st *providerStack) *serviceConn {
		return &serviceConn{binding: serviceBinding{id: id}, provider: st, device: dev}
	}
	tab.add(streamKey{s1, 3}, devConn(x, st1))
	tab.add(streamKey{s2, 3}, devConn(y, st2))
	l := serviceLimits{9, 9, 9, 2}
	if tab.byProvider[dev] != 2 || st1.conns != 1 || st2.conns != 1 ||
		tab.full(s1, x, dev, l) != "the provider device's connections" || tab.full(s1, x, none, l) != "" {
		t.Fatalf("provider counts %v %d %d", tab.byProvider, st1.conns, st2.conns)
	}
	tab.remove(streamKey{s1, 3})
	if tab.full(s1, x, dev, l) != "" || st1.conns != 0 {
		t.Errorf("after a provider connection settled: %q, %d", tab.full(s1, x, dev, l), st1.conns)
	}
	tab.remove(streamKey{s2, 3})
	tab.remove(streamKey{s1, 1})
	tab.remove(streamKey{s1, 1})
	tab.remove(streamKey{s1, 2})
	tab.remove(streamKey{s2, 1})
	if len(tab.m)+len(tab.bySession)+len(tab.byService)+len(tab.byProvider) != 0 {
		t.Fatalf("left %v %v %v %v", tab.m, tab.bySession, tab.byService, tab.byProvider)
	}
}

// TestSplitOrdinary: ordinary connections follow SplitTCP alone, so a
// service subnet, which runs the stack with splitting off, splits
// nothing else, even on a lossy path.
func TestSplitOrdinary(t *testing.T) {
	for _, tc := range []struct {
		mode SplitMode
		loss float64
		want bool
	}{
		{SplitOff, 0, false}, {SplitOff, 1, false},
		{SplitAuto, 0, false}, {SplitAuto, SplitAutoLoss, true},
		{SplitAlways, 0, true},
	} {
		if got := splitOrdinary(tc.mode, tc.loss); got != tc.want {
			t.Errorf("%v at loss %v: %v, want %v", tc.mode, tc.loss, got, tc.want)
		}
	}
}

// TestServiceSubnetLeavesOrdinaryRaw: with a service subnet and
// splitting off, an ordinary TCP connection goes as raw IP, not as a
// stream.
func TestServiceSubnetLeavesOrdinaryRaw(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"a"}, split: SplitOff})
	syn := ipv4(rig.lease, netip.MustParseAddr("198.51.100.7"), 60, 0)
	syn[9], syn[20+13] = 6, 0x02
	rig.clientTUN.in <- [][]byte{syn}
	if p := recv(t, rig.relayTUN.out); !bytes.Equal(p, syn) {
		t.Errorf("relay received %x, want the raw SYN", p[:24])
	}
}

// TestCheckServiceSubnet: a client routes an announced subnet only if it
// is wholly private, apart from its tunnel network, and does not hold
// the relay's address.
func TestCheckServiceSubnet(t *testing.T) {
	r := wire.AuthResult{IPv4: [4]byte{10, 77, 0, 2}, Prefix4: 16}
	relay := netip.MustParseAddr("192.168.1.10")
	for p, ok := range map[string]bool{
		"10.78.0.0/16":    true,
		"100.64.0.0/16":   true,
		"198.51.100.0/24": false, // public
		"10.77.4.0/24":    false, // inside the tunnel network
		"10.0.0.0/8":      false, // holds the tunnel network
		"192.168.1.0/24":  false, // holds the relay
	} {
		if _, err := checkServiceSubnet(netip.MustParsePrefix(p), r, relay); (err == nil) != ok {
			t.Errorf("%s: %v", p, err)
		}
	}
	// Only a conflict with the client's configuration is refused space.
	for p, refused := range map[string]bool{"192.168.1.0/24": true, "198.51.100.0/24": false, "10.77.4.0/24": false} {
		if got, _ := checkServiceSubnet(netip.MustParsePrefix(p), r, relay); got != refused {
			t.Errorf("%s: refused space %v, want %v", p, got, refused)
		}
	}
}

// TestServiceSubnetLocalConflict: a valid announcement the client
// refuses for its own configuration (here, as if it held the relay's
// address) is refused space: a granted service in it is not reached,
// even with every connection split, and nothing reaches the upstream.
func TestServiceSubnetLocalConflict(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	saved := checkSubnet
	checkSubnet = func(p netip.Prefix, r wire.AuthResult, relay netip.Addr) (bool, error) {
		return true, fmt.Errorf("%v contains the relay's address (test)", p)
	}
	t.Cleanup(func() { checkSubnet = saved })
	dials := &atomic.Int32{}
	subnets := make(chan netip.Prefix, 4)
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"a"}, split: SplitAlways, dials: dials, subnets: subnets})
	if p := <-subnets; p.IsValid() {
		t.Fatalf("OnServiceSubnet got %v, want none", p)
	}
	dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
	conn, _, err := rig.dial(t, dctx, rig.services[0])
	dcancel()
	if err == nil {
		err = echoes(conn)
		conn.Close()
		if err == nil {
			t.Fatal("reached a service in a refused subnet")
		}
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("the relay dialed the upstream %d times", n)
	}
	// Ordinary connections are still split and carried.
	marker := ipv4(rig.lease, netip.MustParseAddr("198.51.100.7"), 60, 5)
	rig.clientTUN.in <- [][]byte{marker}
	for !bytes.Equal(recv(t, rig.relayTUN.out), marker) {
	}
}

// TestServiceRouteRefused: when the host will not route the announced
// subnet, the client withdraws it everywhere (OnServiceSubnet is told
// the zero prefix) and sends nothing to it, split or raw, whatever its
// ordinary splitting: a granted service there is not reached, as if the
// packets came through a full tunnel whose routes cover the subnet.
// Ordinary traffic is unaffected, and a later session whose subnet the
// host routes reaches the service.
func TestServiceRouteRefused(t *testing.T) {
	for _, mode := range []SplitMode{SplitOff, SplitAlways} {
		t.Run(mode.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			subnet := netip.MustParsePrefix("10.78.0.0/24")
			raw := make(chan []byte, 16)
			testHookRelayIP = func(p []byte) {
				if len(p) >= 20 && subnet.Contains(netip.AddrFrom4([4]byte(p[16:20]))) {
					raw <- bytes.Clone(p)
				}
			}
			t.Cleanup(func() { testHookRelayIP = nil })
			subnets := make(chan netip.Prefix, 16)
			var refusing atomic.Bool
			refusing.Store(true)
			dials := &atomic.Int32{}
			rig := startServiceRig(t, ctx, rigOptions{names: []string{"a"}, split: mode, subnets: subnets, dials: dials,
				refuseRoute: func(netip.Prefix) bool { return refusing.Load() }})
			next := func() netip.Prefix {
				t.Helper()
				select {
				case p := <-subnets:
					return p
				case <-time.After(5 * time.Second):
					t.Fatal("OnServiceSubnet not called")
					return netip.Prefix{}
				}
			}
			if got := []netip.Prefix{next(), next()}; got[0] != subnet || got[1].IsValid() {
				t.Fatalf("OnServiceSubnet got %v, want %v then none", got, subnet)
			}
			svc := rig.services[0]
			dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
			conn, _, err := rig.dial(t, dctx, svc)
			dcancel()
			if err == nil {
				err = echoes(conn)
				conn.Close()
				if err == nil {
					t.Fatal("reached a service in a refused subnet")
				}
			}
			// An ordinary packet still goes, after anything the dial sent.
			marker := ipv4(rig.lease, netip.MustParseAddr("198.51.100.7"), 60, 5)
			rig.clientTUN.in <- [][]byte{marker}
			for !bytes.Equal(recv(t, rig.relayTUN.out), marker) {
			}
			select {
			case p := <-raw:
				t.Fatalf("raw IP to a refused subnet left the client: %x", p[:24])
			default:
			}
			if n := dials.Load(); n != 0 {
				t.Fatalf("the relay dialed the upstream %d times", n)
			}

			// The next session's subnet is routed: the service is reached.
			refusing.Store(false)
			rig.gw.Suspend(errors.New("test: reconnect"))
			for next() != subnet {
			}
			eventually(t, "the service reached once routed", func() error {
				dctx, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				conn, _, err := rig.dial(t, dctx, svc)
				if err != nil {
					return err
				}
				defer conn.Close()
				return echoes(conn)
			})
			if dials.Load() == 0 {
				t.Error("the upstream was never dialed")
			}
		})
	}
}

// TestDeviceService: a service a device provides (service-publication.md
// §6) is reached at its port on the device's tunnel address, connected
// from the relay's provider source, with nothing on the device but the
// service. A closed port, and a device without a session, refuse; the
// device's session ending resets its connections.
func TestDeviceService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	provCtx, leave := context.WithCancel(ctx)
	defer leave()
	rig := startServiceRig(t, ctx, rigOptions{provider: provCtx})

	// The desktop's sshd: an echo at its tunnel address.
	peers := deviceEcho(t, rig.desktop, rig.desktopLease, 2222)
	addService := func(name string, port uint16, target string) netip.AddrPort {
		return rig.addDeviceService(t, name, "ops/desktop", port, target)
	}
	reset := func(dst netip.AddrPort) error {
		conn, _, err := rig.dial(t, ctx, dst)
		if err != nil {
			return err // refused before the dial returned
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		conn.Write([]byte("x"))
		_, err = conn.Read(make([]byte, 1))
		return err
	}

	ssh := addService("ssh", 22, "port:2222")
	conn := rig.open(t, ctx, ssh)
	defer conn.Close()
	if src := <-peers; src != rig.gw.ProviderSource() || src != netip.MustParseAddr("10.77.0.254") {
		t.Errorf("the device saw a connection from %v, want the provider source %v", src, rig.gw.ProviderSource())
	}
	if !strings.Contains(rig.logs.String(), "provider="+rig.desktopLease.String()+":2222") {
		t.Errorf("the connection's log names no provider:\n%s", rig.logs)
	}

	// Nothing listens at the device's port: the device refuses, and so
	// does the relay.
	closed := addService("web", 80, "port:81")
	if err := reset(closed); err == nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a closed device port: %v, want a reset", err)
	}

	// The device leaves: its connections are reset at once, and the
	// service is offline.
	leave()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("after the device left: %v, want a reset", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if rig.gw.ProviderSession(rig.st.Devices[1].ID) == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the device's session never ended")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := reset(ssh); err == nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("an offline device's service: %v, want a reset", err)
	}
	if !strings.Contains(rig.logs.String(), "its device has no session") {
		t.Errorf("no offline refusal logged:\n%s", rig.logs)
	}
}

// TestDeviceServiceLeaseReuse: a connection to a device's service
// belongs to the device session it was admitted through, not to that
// session's address. A dial held before it starts, while its device
// leaves and another device takes the address, with a listener at the
// same port, sends that device nothing once released: not a SYN, not a
// byte. The consumer's stream is reset when the provider leaves.
func TestDeviceServiceLeaseReuse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	provCtx, leave := context.WithCancel(ctx)
	defer leave()
	rig := startServiceRig(t, ctx, rigOptions{provider: provCtx})
	deviceEcho(t, rig.desktop, rig.desktopLease, 2222)
	ssh := rig.addDeviceService(t, "ssh", "ops/desktop", 22, "port:2222")
	rig.open(t, ctx, ssh).Close() // reachable

	started, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	releaseDial := func() { once.Do(func() { close(release) }) }
	defer releaseDial()
	hold := func() {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}
	testHookProviderDial.Store(&hold)
	defer testHookProviderDial.Store(nil)

	conn, _, err := rig.dial(t, ctx, ssh)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("the dial never started")
	}

	// The desktop leaves; another device connects and takes its address,
	// listening at the same port, and counting what the relay sends it.
	leave()
	eventually(t, "the desktop's session ending", func() error {
		if rig.gw.ProviderSession(rig.st.Devices[1].ID) != nil {
			return errors.New("still live")
		}
		return nil
	})
	lease, tun := rig.addDevice(t, ctx, ctx, "intruder")
	if lease != rig.desktopLease {
		t.Fatalf("the next device leased %v, not the desktop's %v", lease, rig.desktopLease)
	}
	var fromRelay atomic.Int32
	inner := newMemTUN()
	go func() {
		for {
			select {
			case p := <-tun.out:
				if len(p) >= 20 && netip.AddrFrom4([4]byte(p[12:16])) == rig.gw.ProviderSource() {
					fromRelay.Add(1)
				}
				inner.out <- p
			case p := <-inner.in:
				tun.in <- p
			case <-ctx.Done():
				return
			}
		}
	}()
	host := appStack(t, ctx, inner, lease)
	accepted := deviceEcho(t, host, lease, 2222)

	// The consumer's stream was reset when its provider left.
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); !isReset(err) {
		t.Errorf("the consumer's connection after its provider left: %v, want a reset", err)
	}
	releaseDial()
	time.Sleep(time.Second) // what the released dial could send, it has
	if n := fromRelay.Load(); n != 0 {
		t.Errorf("the device now at the address received %d packets from the relay", n)
	}
	select {
	case p := <-accepted:
		t.Errorf("the device now at the address accepted a connection from %v", p)
	default:
	}

	// The tap sees the relay's packets: a service the new device provides
	// reaches it.
	testHookProviderDial.Store(nil)
	own := rig.addDeviceService(t, "intruder-ssh", "ops/intruder", 23, "port:2222")
	rig.open(t, ctx, own).Close()
	if fromRelay.Load() == 0 {
		t.Error("the tap saw nothing of the device's own service")
	}
}

// TestProviderConnLimit: one device's services together take at most
// services.max-conns-per-provider connections, counted across its
// services; the relay's own services are not counted, and a settled
// connection frees its place.
func TestProviderConnLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"local"}, provider: ctx, relay: RelayConfig{MaxProviderConns: 2}})
	deviceEcho(t, rig.desktop, rig.desktopLease, 2222)
	deviceEcho(t, rig.desktop, rig.desktopLease, 2223)
	ssh := rig.addDeviceService(t, "ssh", "ops/desktop", 22, "port:2222")
	web := rig.addDeviceService(t, "web", "ops/desktop", 80, "port:2223")

	a := rig.open(t, ctx, ssh)
	b := rig.open(t, ctx, web)
	rig.refused(t, ctx, "a third connection to the device", ssh, "the provider device's connections")
	rig.refused(t, ctx, "a third connection, to its other service", web, "the provider device's connections")
	rig.open(t, ctx, rig.services[0]).Close() // the relay's own: not counted
	b.Close()
	eventually(t, "a place freed", func() error {
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		conn, _, err := rig.dial(t, dctx, web)
		if err != nil {
			return err
		}
		defer conn.Close()
		return echoes(conn)
	})
	a.Close()
}
