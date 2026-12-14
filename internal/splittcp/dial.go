package splittcp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Dialer is a userspace TCP/IP stack that only connects out, from one
// address of its own: the relay's connections to services its clients'
// devices provide (service-publication.md §6), one Dialer per device
// session. Its packets travel as IP packets in that session: what the
// stack sends comes out of ReadOutbound, and what is addressed to it goes
// in through Inject. It accepts no connections, and answers anything not
// of its own with a reset.
type Dialer struct {
	s    *stack.Stack
	ep   *channel.Endpoint
	addr netip.Addr

	// mu orders dials against Close: no dial starts once Close has.
	mu     sync.Mutex
	closed bool
}

// NewDialer creates a dialing stack at addr, an IPv4 address, whose
// packets are at most mtu bytes.
func NewDialer(addr netip.Addr, mtu uint32) (*Dialer, error) {
	if !addr.Is4() {
		return nil, fmt.Errorf("splittcp: dialer address %v is not IPv4", addr)
	}
	s, ep, err := newStack(mtu)
	if err != nil {
		return nil, err
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(addr.As4()).WithPrefix()}, stack.AddressProperties{}); err != nil {
		s.Close()
		return nil, fmt.Errorf("splittcp: %v", err)
	}
	return &Dialer{s: s, ep: ep, addr: addr}, nil
}

// Addr is the dialer's own address.
func (d *Dialer) Addr() netip.Addr { return d.addr }

// ErrDialerClosed is the error of a dial to a closed Dialer.
var ErrDialerClosed = errors.New("splittcp: dialer closed")

// Dial connects to dst, waiting until it answers, refuses, or ctx ends.
// Once Close has begun, it sends nothing, and fails with ErrDialerClosed.
func (d *Dialer) Dial(ctx context.Context, dst netip.AddrPort) (*Conn, error) {
	if !dst.Addr().Is4() || dst.Port() == 0 {
		return nil, fmt.Errorf("splittcp: cannot dial %v", dst)
	}
	var wq waiter.Queue
	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	ep, terr, err := d.connect(&wq, dst)
	if err != nil {
		return nil, err
	}
	if _, started := terr.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ready:
			if terr := ep.LastError(); terr != nil {
				err = fmt.Errorf("splittcp: connect %v: %v", dst, terr)
			}
		case <-ctx.Done():
			ep.Abort()
			err = ctx.Err()
		}
	} else if terr != nil {
		err = fmt.Errorf("splittcp: connect %v: %v", dst, terr)
	}
	if err != nil {
		ep.Close()
		return nil, err
	}
	local, _ := ep.GetLocalAddress()
	return &Conn{TCPConn: gonet.NewTCPConn(&wq, ep), ep: ep,
		Src: netip.AddrPortFrom(d.addr, local.Port), Dst: dst}, nil
}

// connect starts a connection to dst, unless the dialer is closed: the
// endpoint and Connect's result, or the error.
func (d *Dialer) connect(wq *waiter.Queue, dst netip.AddrPort) (tcpip.Endpoint, tcpip.Error, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, nil, ErrDialerClosed
	}
	ep, terr := d.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, wq)
	if terr != nil {
		return nil, nil, fmt.Errorf("splittcp: %v", terr)
	}
	ep.SocketOptions().SetKeepAlive(true)
	// Connect only starts the handshake: it never waits for the peer.
	return ep, ep.Connect(tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(dst.Addr().As4()), Port: dst.Port()}), nil
}

// Inject delivers an IPv4 packet addressed to the dialer. It copies the
// packet.
func (d *Dialer) Inject(pkt []byte) { inject(d.ep, pkt) }

// ReadOutbound returns the packets the dialer sends, up to max of them,
// waiting for the first until ctx ends or the dialer closes.
func (d *Dialer) ReadOutbound(ctx context.Context, max int) ([][]byte, error) {
	return readOutbound(ctx, d.ep, max)
}

// Close shuts the dialer down: its connections end, without a word to
// their peers, and nothing more is dialed.
func (d *Dialer) Close() {
	d.mu.Lock()
	closed := d.closed
	d.closed = true
	d.mu.Unlock()
	if closed {
		return
	}
	d.s.Close()
	d.ep.Close()
	d.s.Wait()
}
