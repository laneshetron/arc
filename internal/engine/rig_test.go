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
	"sync"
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

// isReset reports whether err ends a connection with a reset: not a
// clean end, not a timeout.
func isReset(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false // gonet's deadline errors do not wrap os.ErrDeadlineExceeded
	}
	return err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded)
}

type rigOptions struct {
	relay RelayConfig
	gate  func() bool      // the gateway's serving gate; nil: always serving
	now   func() time.Time // the gateway's clock; nil: time.Now
	split SplitMode        // the client's ordinary splitting
	// relayCtx, if set, runs the relay (else the rig's context), so a
	// test can stop it alone; the rig's relayDone closes once it returns.
	relayCtx context.Context
}

// heldDialer holds the next dial until released, reporting when it
// started and whether its context was canceled meanwhile. The dial then
// completes regardless, as a slow connect can, into a connection that
// reports its closing.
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

// dial connects to the TCP address addr, holding the dial if next was
// called for it.
func (h *heldDialer) dial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	select {
	case hold := <-h.hold:
		h.started <- struct{}{}
		select {
		case <-ctx.Done():
			h.canceled <- struct{}{}
			<-hold
		case <-hold:
		}
		c, err := d.DialContext(context.Background(), "tcp", addr)
		if err != nil {
			return nil, err
		}
		return &signalConn{c.(*net.TCPConn), h.closed}, nil
	default:
	}
	return d.DialContext(ctx, "tcp", addr)
}

// signalConn is an upstream connection that reports its closing.
type signalConn struct {
	*net.TCPConn
	closed chan struct{}
}

func (c *signalConn) Close() error { c.closed <- struct{}{}; return c.TCPConn.Close() }

// relayRig is a relay with one account, ops, and a client of its device
// ops/laptop whose application stack sends through it.
type relayRig struct {
	gw    *gateway.Gateway
	st    *accounts.State // the applied state; change a Clone and apply it
	app   *stack.Stack
	logs  *syncBuffer
	lease netip.Addr
	// clientTUN and relayTUN are the client's and relay's TUN devices:
	// raw IP in at the client, out at the relay.
	clientTUN, relayTUN *memTUN
	// relayDone is closed once RunRelay has returned.
	relayDone chan struct{}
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

func startRig(t *testing.T, ctx context.Context, o rigOptions) *relayRig {
	t.Helper()
	loop := netip.MustParseAddrPort("127.0.0.1:0")
	relayKey, _ := crypto.GenerateStaticKey(nil)
	clientKey, _ := crypto.GenerateStaticKey(nil)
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
	rig := &relayRig{logs: &syncBuffer{}, relayDone: make(chan struct{})}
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
	rc.Session.Static, rc.Session.ResetSecret = relayKey, [32]byte{1} // keeping the test's other session options
	rc.Conn, rc.TUN, rc.Gateway = relayConn, relayTUN, rig.gw
	rc.Logger = slog.New(slog.NewTextHandler(rig.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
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
	go RunClient(ctx, ClientConfig{
		Session: session.ClientConfig{Static: clientKey, RelayPublic: relayKey.Public, Credential: token},
		Relay:   relayConn.LocalAddr(), Carriers: []Carrier{{Name: "lo", Conn: clientConn}}, TUN: clientTUN,
		OnEstablished: func(r wire.AuthResult) error {
			select {
			case established <- r:
			default:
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
	return rig
}

// apply applies change to a copy of the rig's state.
func (r *relayRig) apply(t *testing.T, change func(*accounts.State) (string, error)) {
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
func (r *relayRig) dial(t *testing.T, ctx context.Context, dst netip.AddrPort) (*gonet.TCPConn, tcpip.Endpoint, error) {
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

// openHeld opens a connection to dst whose dial is held, retrying while
// the relay refuses it, and returns it once the dial has started.
func (r *relayRig) openHeld(t *testing.T, ctx context.Context, held *heldDialer, dst netip.AddrPort) (*gonet.TCPConn, tcpip.Endpoint, func()) {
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

// waitSignal waits for a signal on ch, or fails.
func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("no %s", what)
	}
}

// TestRelayShutdownClosesLateDials: a dial still running when the relay
// returns is canceled, and the connection it returns anyway is closed,
// never left open with nothing to bridge it.
func TestRelayShutdownClosesLateDials(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	relayCtx, stop := context.WithCancel(ctx)
	defer stop()
	held := newHeldDialer()
	echo := echoServer(t)
	rig := startRig(t, ctx, rigOptions{split: SplitAlways, relayCtx: relayCtx, relay: RelayConfig{
		AllowDial: func(netip.AddrPort) bool { return true },
		Dial: func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
			return held.dial(ctx, echo.Addr().String())
		},
	}})
	dst := netip.MustParseAddrPort("192.0.2.1:7")
	// Each late result would be queued or closed at random were results
	// buffered: with eight, all closed by chance is 1/256.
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
}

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
