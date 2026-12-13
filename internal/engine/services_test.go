package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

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
				c, err := dialService(ctx, target)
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
		SplitTCP:      SplitOff, ServiceSubnet: netip.MustParsePrefix("10.78.0.0/24"),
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

// TestServiceSubnetNeverRawIP: a client configured with a service subnet
// sends nothing to it as raw IP, whatever the protocol or fragment, even
// when the relay offers no streams. The relay here knows no subnet and
// would forward whatever arrived.
func TestServiceSubnetNeverRawIP(t *testing.T) {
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
	go RunRelay(ctx, RelayConfig{
		Session: session.RelayConfig{Static: relayKey, ResetSecret: [32]byte{1}, NoStreams: true},
		Conn:    relayConn, TUN: relayTUN, Gateway: gw,
	})
	clientConn, _ := udp.Listen(loop, udp.Options{})
	defer clientConn.Close()
	clientTUN := newMemTUN()
	defer clientTUN.Close()
	established := make(chan wire.AuthResult, 1)
	subnet := netip.MustParsePrefix("10.78.0.0/24")
	go RunClient(ctx, ClientConfig{
		Session: session.ClientConfig{Static: clientKey, RelayPublic: relayKey.Public, Credential: []byte("secret")},
		Relay:   relayConn.LocalAddr(), Carriers: []Carrier{{Name: "lo", Conn: clientConn}}, TUN: clientTUN,
		OnEstablished: func(r wire.AuthResult) error { established <- r; return nil },
		SplitTCP:      SplitAlways, ServiceSubnet: subnet,
	})
	var lease netip.Addr
	select {
	case r := <-established:
		lease = netip.AddrFrom4(r.IPv4)
	case <-ctx.Done():
		t.Fatal("session not established")
	}
	svc := netip.MustParseAddr("10.78.0.2")
	udpPkt := ipv4(lease, svc, 60, 1)
	syn := ipv4(lease, svc, 60, 2)
	syn[9], syn[20+13] = 6, 0x02
	frag := ipv4(lease, svc, 60, 3)
	frag[9], frag[6], frag[7] = 6, 0x00, 0x10 // a later fragment of a TCP packet
	clientTUN.in <- [][]byte{udpPkt, syn, frag}
	// An ordinary packet after them shows the path works and that the
	// others had their chance to arrive first.
	marker := ipv4(lease, netip.MustParseAddr("198.51.100.7"), 60, 4)
	clientTUN.in <- [][]byte{marker}
	for {
		p := recv(t, relayTUN.out)
		if subnet.Contains(netip.AddrFrom4([4]byte(p[16:20]))) {
			t.Fatalf("raw IP to the service subnet reached the relay: %x", p[:24])
		}
		if bytes.Equal(p, marker) {
			break
		}
	}
}
