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
// devices provide (service-publication.md §6). Its packets travel as IP
// packets in the devices' sessions: what the stack sends comes out of
// ReadOutbound, and what is addressed to it goes in through Inject. It
// accepts no connections, and answers anything not of its own with a
// reset.
type Dialer struct {
	s    *stack.Stack
	ep   *channel.Endpoint
	addr netip.Addr

	mu sync.Mutex
	// conns are the endpoints to each remote address, from the start of
	// their dial, so AbortTo ends dials in progress too.
	conns map[netip.Addr]map[tcpip.Endpoint]struct{}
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
	return &Dialer{s: s, ep: ep, addr: addr, conns: map[netip.Addr]map[tcpip.Endpoint]struct{}{}}, nil
}

// Addr is the dialer's own address.
func (d *Dialer) Addr() netip.Addr { return d.addr }

// DialConn is a connection the dialer made.
type DialConn struct {
	*Conn
	d *Dialer
}

// Close closes the connection, gracefully.
func (c *DialConn) Close() error {
	c.d.forget(c.Dst.Addr(), c.ep)
	return c.Conn.Close()
}

// Abort ends the connection with a reset.
func (c *DialConn) Abort() {
	c.d.forget(c.Dst.Addr(), c.ep)
	c.Conn.Abort()
}

// Dial connects to dst, waiting until it answers, refuses, or ctx ends.
func (d *Dialer) Dial(ctx context.Context, dst netip.AddrPort) (*DialConn, error) {
	if !dst.Addr().Is4() || dst.Port() == 0 {
		return nil, fmt.Errorf("splittcp: cannot dial %v", dst)
	}
	var wq waiter.Queue
	ep, terr := d.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if terr != nil {
		return nil, fmt.Errorf("splittcp: %v", terr)
	}
	ep.SocketOptions().SetKeepAlive(true)
	if !d.track(dst.Addr(), ep) {
		ep.Close()
		return nil, errDialerClosed
	}
	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	terr = ep.Connect(tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(dst.Addr().As4()), Port: dst.Port()})
	if _, started := terr.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ready:
			terr = ep.LastError()
		case <-ctx.Done():
			d.forget(dst.Addr(), ep)
			ep.Abort()
			ep.Close()
			return nil, ctx.Err()
		}
	}
	if terr != nil {
		d.forget(dst.Addr(), ep)
		ep.Close()
		return nil, fmt.Errorf("splittcp: connect %v: %v", dst, terr)
	}
	local, _ := ep.GetLocalAddress()
	return &DialConn{Conn: &Conn{TCPConn: gonet.NewTCPConn(&wq, ep), ep: ep,
		Src: netip.AddrPortFrom(d.addr, local.Port), Dst: dst}, d: d}, nil
}

var errDialerClosed = errors.New("splittcp: dialer closed")

// track records ep as connecting to addr, unless the dialer is closed.
func (d *Dialer) track(addr netip.Addr, ep tcpip.Endpoint) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conns == nil {
		return false
	}
	m := d.conns[addr]
	if m == nil {
		m = map[tcpip.Endpoint]struct{}{}
		d.conns[addr] = m
	}
	m[ep] = struct{}{}
	return true
}

func (d *Dialer) forget(addr netip.Addr, ep tcpip.Endpoint) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if m := d.conns[addr]; m != nil {
		delete(m, ep)
		if len(m) == 0 {
			delete(d.conns, addr)
		}
	}
}

// AbortTo resets every connection to addr, and ends every dial to it in
// progress: its device's session ended, so nothing more of them would
// arrive, and the address may next be another device's.
func (d *Dialer) AbortTo(addr netip.Addr) {
	d.mu.Lock()
	m := d.conns[addr]
	delete(d.conns, addr)
	d.mu.Unlock()
	for ep := range m {
		ep.Abort()
	}
}

// Inject delivers an IPv4 packet addressed to the dialer. It copies the
// packet.
func (d *Dialer) Inject(pkt []byte) { inject(d.ep, pkt) }

// ReadOutbound returns the packets the dialer sends, up to max of them,
// waiting for the first until ctx ends.
func (d *Dialer) ReadOutbound(ctx context.Context, max int) ([][]byte, error) {
	return readOutbound(ctx, d.ep, max)
}

// Close shuts the dialer down, resetting its connections.
func (d *Dialer) Close() {
	d.mu.Lock()
	d.conns = nil
	d.mu.Unlock()
	d.s.Close()
	d.ep.Close()
	d.s.Wait()
}
