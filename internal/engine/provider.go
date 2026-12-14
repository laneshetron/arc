package engine

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/splittcp"
)

// The relay's connections to services its clients' devices provide
// (service-publication.md §6) come from userspace TCP stacks at the
// gateway's ProviderSource, one per provider session, created with its
// first connection. A stack belongs to its session for good: its packets
// go only to that session, while the session holds its lease, and only
// that session's packets reach it. A lease's address outlives its
// session, and the next device to connect may hold it; nothing of one
// session's stack, a connection, a dial or a queued packet, reaches the
// next.

// providerGateway is what the provider stacks need of the gateway.
type providerGateway interface {
	// Holds reports whether s holds its lease now: live, bound to s,
	// unrevoked (Gateway.Holds).
	Holds(s *session.RelaySession) bool
}

// providerStack is the relay's dialing stack for one provider session.
type providerStack struct {
	s     *session.RelaySession
	lease netip.Addr
	d     *splittcp.Dialer
	// conns counts the service connections it carries, from admission
	// until they are settled (serviceTable).
	conns int
	// idle is set when a sweep found it without connections: the next
	// such sweep retires it.
	idle bool
}

// providerOutput is packets a provider stack sent, for its session alone.
type providerOutput struct {
	st   *providerStack
	pkts [][]byte
}

// providers holds the relay's live provider stacks.
type providers struct {
	ctx context.Context
	src netip.Addr
	mtu uint32
	gw  providerGateway
	m   map[*session.RelaySession]*providerStack
	out chan providerOutput
	// send sends a packet in a session: SendIP, but for tests.
	send func(now time.Time, s *session.RelaySession, pkt []byte)
}

func newProviders(ctx context.Context, src netip.Addr, mtu int, gw providerGateway) *providers {
	return &providers{ctx: ctx, src: src, mtu: uint32(mtu), gw: gw, m: map[*session.RelaySession]*providerStack{},
		out: make(chan providerOutput, 16), send: func(now time.Time, s *session.RelaySession, pkt []byte) { s.SendIP(now, pkt) }}
}

// get returns s's stack, creating it if it has none; lease is s's.
func (p *providers) get(s *session.RelaySession, lease netip.Addr) (*providerStack, error) {
	if st := p.m[s]; st != nil {
		return st, nil
	}
	d, err := splittcp.NewDialer(p.src, p.mtu)
	if err != nil {
		return nil, err
	}
	st := &providerStack{s: s, lease: lease, d: d}
	p.m[s] = st
	go func() {
		for {
			pkts, err := d.ReadOutbound(p.ctx, 64)
			if err != nil {
				return // closed: retired, or the relay is stopping
			}
			select {
			case p.out <- providerOutput{st, pkts}:
			case <-p.ctx.Done():
				return
			}
		}
	}()
	return st, nil
}

// live reports whether st is its session's stack still, and the session
// holds its lease.
func (p *providers) live(st *providerStack) bool {
	return p.m[st.s] == st && p.gw.Holds(st.s)
}

// retire closes s's stack, if it has one: its connections end, nothing
// more is dialed on it, and what it already sent is dropped.
func (p *providers) retire(s *session.RelaySession) {
	if st := p.m[s]; st != nil {
		delete(p.m, s)
		st.d.Close()
	}
}

// deliver sends a stack's packets to its own session, and only while the
// stack is live; never to whoever holds the lease's address now.
func (p *providers) deliver(now time.Time, o providerOutput) {
	if !p.live(o.st) {
		return
	}
	for _, pkt := range o.pkts {
		if len(pkt) >= 20 && netip.AddrFrom4([4]byte(pkt[16:20])) == o.st.lease {
			p.send(now, o.st.s, pkt)
		}
	}
}

// inject takes a packet session s sent, if it is addressed to the
// provider source: it reports false for any other packet. One is passed
// to s's stack only if s has one, holds its lease, and the packet is
// what a device's half of the relay's connections sends (providerTCP);
// the rest are dropped, unanswered.
func (p *providers) inject(s *session.RelaySession, pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || netip.AddrFrom4([4]byte(pkt[16:20])) != p.src {
		return false
	}
	st := p.m[s]
	if st != nil && providerTCP(pkt, st.lease) && p.gw.Holds(s) {
		st.d.Inject(pkt)
	}
	return true
}

// providerTCP reports whether pkt is a well-formed, unfragmented IPv4
// TCP segment from lease that answers a connection the relay opened: an
// ACK or a reset. The relay listens for nothing, so a device has no
// reason to send it a bare SYN, or anything but TCP.
func providerTCP(pkt []byte, lease netip.Addr) bool {
	ihl := int(pkt[0]&0x0f) * 4
	switch {
	case ihl < 20 || len(pkt) < ihl+20 || int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt):
		return false
	case pkt[9] != 6: // TCP
		return false
	case binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0: // MF, or a later fragment
		return false
	case netip.AddrFrom4([4]byte(pkt[12:16])) != lease:
		return false
	}
	t := pkt[ihl:]
	off, flags := int(t[12]>>4)*4, t[13]
	return off >= 20 && ihl+off <= len(pkt) && flags&0x14 != 0 // ACK or RST
}

// sweep retires the stacks that have carried no connection since the
// last sweep.
func (p *providers) sweep() {
	for s, st := range p.m {
		switch {
		case st.conns > 0:
			st.idle = false
		case st.idle:
			p.retire(s)
		default:
			st.idle = true
		}
	}
}

// close retires every stack.
func (p *providers) close() {
	for s := range p.m {
		p.retire(s)
	}
}
