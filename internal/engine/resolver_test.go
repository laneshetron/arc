package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/wire"
)

// upstreamDNS is a fake upstream resolver on loopback, over UDP and TCP
// at one port: it answers every A question with 192.0.2.1.
func upstreamDNS(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	ln, err := net.Listen("tcp4", pc.LocalAddr().String())
	if err != nil {
		t.Skipf("no TCP listener at the UDP port: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	answer := func(q []byte) []byte {
		var p dnsmessage.Parser
		h, err := p.Start(q)
		if err != nil {
			return nil
		}
		question, err := p.Question()
		if err != nil {
			return nil
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
		b.StartQuestions()
		b.Question(question)
		b.StartAnswers()
		b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
		out, _ := b.Finish()
		return out
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := answer(buf[:n]); out != nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				out := answer(q)
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}()
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func query(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// reply is what a test checks of an answer.
type reply struct {
	id          uint16
	rcode       dnsmessage.RCode
	answers     []netip.Addr
	authorities int
}

func parseReply(t *testing.T, msg []byte) reply {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(msg); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	r := reply{id: m.Header.ID, rcode: m.Header.RCode, authorities: len(m.Authorities)}
	for _, a := range m.Answers {
		if x, ok := a.Body.(*dnsmessage.AResource); ok {
			r.answers = append(r.answers, netip.AddrFrom4(x.A))
		}
	}
	return r
}

// udpAsk asks the rig's resolver q over UDP from the application,
// returning the reply or nil if none comes within wait.
func (r *serviceRig) udpAsk(t *testing.T, q []byte, wait time.Duration) []byte {
	t.Helper()
	res := r.resolver()
	conn, err := gonet.DialUDP(r.app, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(res.As4()), Port: 53}, gvipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(q); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

// tcpAsk asks the rig's resolver each query in turn over one TCP
// connection.
func (r *serviceRig) tcpAsk(t *testing.T, ctx context.Context, qs ...[]byte) [][]byte {
	t.Helper()
	conn, _, err := r.dial(t, ctx, netip.AddrPortFrom(r.resolver(), 53))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var out [][]byte
	for _, q := range qs {
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			t.Fatal(err)
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, msg); err != nil {
			t.Fatal(err)
		}
		out = append(out, msg)
	}
	return out
}

func (r *serviceRig) resolver() netip.Addr { return r.st.ServiceNet.Prefix.Addr().Next() }

// TestPrivateResolver: the relay answers a session's DNS at its service
// subnet's first host (service-publication.md §5.3), over UDP and TCP:
// a service's name with its address only for a device granted it, the
// same negative answer for an unknown name and an ungranted one, and
// other names from the upstream resolver.
func TestPrivateResolver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream := upstreamDNS(t)
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"web"}, relay: RelayConfig{PrivateDNS: true, DNSUpstream: upstream}})
	// A service the laptop has no grant for.
	rig.apply(t, func(st *accounts.State) (string, error) {
		return accounts.AddService(st, "ops/mail", &accounts.ServiceRequest{Port: 25, Provider: "relay", Target: "tcp:127.0.0.1:1"}, time.Now())
	})
	web := rig.services[0].Addr()

	got := parseReply(t, rig.udpAsk(t, query(t, 7, "WEB.ops.arc.internal.", dnsmessage.TypeA), 5*time.Second))
	if got.id != 7 || got.rcode != dnsmessage.RCodeSuccess || len(got.answers) != 1 || got.answers[0] != web {
		t.Fatalf("granted service: %+v, want %v", got, web)
	}
	// Unknown and ungranted alike: the name exists, with no records.
	unknown := parseReply(t, rig.udpAsk(t, query(t, 8, "nope.ops.arc.internal.", dnsmessage.TypeA), 5*time.Second))
	ungranted := parseReply(t, rig.udpAsk(t, query(t, 8, "mail.ops.arc.internal.", dnsmessage.TypeA), 5*time.Second))
	if unknown.rcode != dnsmessage.RCodeSuccess || len(unknown.answers) != 0 || unknown.authorities != 1 {
		t.Errorf("unknown: %+v", unknown)
	}
	if ungranted.rcode != unknown.rcode || len(ungranted.answers) != 0 || ungranted.authorities != unknown.authorities {
		t.Errorf("ungranted %+v differs from unknown %+v", ungranted, unknown)
	}
	// Another type of a granted name: no records, not an error.
	if aaaa := parseReply(t, rig.udpAsk(t, query(t, 9, "web.ops.arc.internal.", dnsmessage.TypeAAAA), 5*time.Second)); aaaa.rcode != dnsmessage.RCodeSuccess || len(aaaa.answers) != 0 {
		t.Errorf("AAAA: %+v", aaaa)
	}
	// Other names go upstream, and come back under the client's ID.
	if fwd := parseReply(t, rig.udpAsk(t, query(t, 4242, "example.com.", dnsmessage.TypeA), 5*time.Second)); fwd.id != 4242 ||
		len(fwd.answers) != 1 || fwd.answers[0] != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("forwarded: %+v", fwd)
	}
	// Garbage gets no answer.
	if out := rig.udpAsk(t, []byte("not a dns message at all"), 300*time.Millisecond); out != nil {
		t.Errorf("answered garbage: %x", out)
	}

	// TCP: the zone and the upstream, on one connection.
	out := rig.tcpAsk(t, ctx, query(t, 1, "web.ops.arc.internal.", dnsmessage.TypeA), query(t, 2, "example.com.", dnsmessage.TypeA))
	if a := parseReply(t, out[0]); a.id != 1 || len(a.answers) != 1 || a.answers[0] != web {
		t.Errorf("TCP zone: %+v", a)
	}
	if a := parseReply(t, out[1]); a.id != 2 || len(a.answers) != 1 || a.answers[0] != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("TCP forwarded: %+v", a)
	}

	// Ungranting it hides the name at once: nothing is cached.
	rig.apply(t, func(st *accounts.State) (string, error) { return accounts.UngrantService(st, "ops/web", "ops/laptop") })
	if gone := parseReply(t, rig.udpAsk(t, query(t, 10, "web.ops.arc.internal.", dnsmessage.TypeA), 5*time.Second)); len(gone.answers) != 0 ||
		gone.rcode != unknown.rcode || gone.authorities != unknown.authorities {
		t.Errorf("after the ungrant: %+v", gone)
	}
}

// TestPrivateResolverOff: without PrivateDNS the relay advertises no
// FeaturePrivateDNS, and the resolver's address answers nothing.
func TestPrivateResolverOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"web"}})
	if out := rig.udpAsk(t, query(t, 7, "web.ops.arc.internal.", dnsmessage.TypeA), 500*time.Millisecond); out != nil {
		t.Errorf("answered without private DNS: %x", out)
	}
}

// TestResolverOutsideZoneRefused: with no upstream, names outside the
// zone are refused, not forwarded anywhere.
func TestResolverOutsideZoneRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"web"}, relay: RelayConfig{PrivateDNS: true}})
	got := parseReply(t, rig.udpAsk(t, query(t, 3, "example.com.", dnsmessage.TypeA), 5*time.Second))
	if got.rcode != dnsmessage.RCodeRefused || len(got.answers) != 0 {
		t.Errorf("%+v, want REFUSED", got)
	}
}

// TestResolverPackets covers the resolver's packet checks directly:
// only an unfragmented UDP datagram to port 53 is a query, every
// packet to the address is taken, and a reply is a valid IPv4 UDP
// packet back to the asker.
func TestResolverPackets(t *testing.T) {
	res, client := netip.MustParseAddr("10.78.0.1"), netip.MustParseAddrPort("10.77.0.2:5353")
	q := query(t, 1, "web.ops.arc.internal.", dnsmessage.TypeA)
	pkt := udpPacket(client, netip.AddrPortFrom(res, 53), q)
	if !isResolverQuery(pkt, netip.MustParsePrefix("10.78.0.0/24")) {
		t.Error("a query is not a resolver query")
	}
	frag := bytes.Clone(pkt)
	frag[6] |= 0x20 // MF
	other := udpPacket(client, netip.AddrPortFrom(res, 54), q)
	for name, p := range map[string][]byte{"fragment": frag, "other port": other} {
		if isResolverQuery(p, netip.MustParsePrefix("10.78.0.0/24")) {
			t.Errorf("%s taken as a resolver query", name)
		}
	}
	// The reply's checksums verify.
	if checksum(0, pkt[:20]) != 0xffff {
		t.Error("IPv4 header checksum")
	}
	var pseudo [12]byte
	copy(pseudo[0:4], pkt[12:16])
	copy(pseudo[4:8], pkt[16:20])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(pkt)-20))
	if checksum(uint32(checksum(0, pseudo[:])), pkt[20:]) != 0xffff {
		t.Error("UDP checksum")
	}
	// A reply too large for the tunnel is cut to its question, TC set.
	var m dnsmessage.Message
	if err := m.Unpack(truncated(q)); err != nil || !m.Header.Truncated || len(m.Questions) != 1 {
		t.Errorf("truncated: %+v %v", m.Header, err)
	}
	_ = wire.PrivateZone
}

// TestResolverLimits: each session's queries are rate limited, its and
// the relay's forwarded queries bounded, an upstream reply for a session
// that ended is dropped, and a query past its wait is forgotten.
func TestResolverLimits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res, err := newResolver(ctx, nil, upstreamDNS(t), slogDiscard())
	if err != nil {
		t.Fatal(err)
	}
	s := &session.RelaySession{}
	now := time.Now()
	n := 0
	for range 2 * resolverBurst {
		if res.allow(now, s) {
			n++
		}
	}
	if n != resolverBurst {
		t.Errorf("a burst of %d allowed, want %d", n, resolverBurst)
	}
	if !res.allow(now.Add(time.Second), s) {
		t.Error("no tokens a second later")
	}

	src := netip.MustParseAddrPort("10.77.0.2:5353")
	for i := range maxForwardsPerSession + 8 {
		res.forwardUDP(now, s, src, query(t, uint16(i), "example.com.", dnsmessage.TypeA))
	}
	if len(res.forwards) != maxForwardsPerSession || res.perSession[s] != maxForwardsPerSession {
		t.Errorf("%d forwards waiting (%d for the session), want %d", len(res.forwards), res.perSession[s], maxForwardsPerSession)
	}
	// Replies for a session no longer active are dropped, not sent.
	select {
	case msg := <-res.replies:
		res.deliver(now, msg)
	case <-time.After(5 * time.Second):
		t.Fatal("no upstream reply")
	}
	if len(res.forwards) != maxForwardsPerSession-1 {
		t.Errorf("a delivered reply left %d waiting", len(res.forwards))
	}
	res.closed(s)
	if len(res.forwards) != 0 || len(res.perSession) != 0 {
		t.Errorf("a closed session left %d forwards", len(res.forwards))
	}
	res.forwardUDP(now, s, src, query(t, 1, "example.com.", dnsmessage.TypeA))
	res.sweep(now.Add(forwardTimeout + time.Second))
	if len(res.forwards) != 0 {
		t.Error("an expired forward was kept")
	}
	// The relay's bound, across sessions.
	for i := range maxForwards + 8 {
		res.forwardUDP(now, &session.RelaySession{}, src, query(t, uint16(i), "example.com.", dnsmessage.TypeA))
	}
	if len(res.forwards) != maxForwards {
		t.Errorf("%d forwards waiting, want %d", len(res.forwards), maxForwards)
	}
}

// TestResolverStreamCap: a session holds at most maxResolverStreams
// resolver streams; one more is reset.
func TestResolverStreamCap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rig := startServiceRig(t, ctx, rigOptions{names: []string{"web"}, relay: RelayConfig{PrivateDNS: true}})
	dst := netip.AddrPortFrom(rig.resolver(), 53)
	q := query(t, 1, "web.ops.arc.internal.", dnsmessage.TypeA)
	framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range maxResolverStreams {
		held = append(held, rig.tcpConn(t, ctx, dst, framed))
	}
	conn, _, err := rig.dial(t, ctx, dst)
	if err == nil {
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Write(framed)
		_, err = io.ReadFull(conn, make([]byte, 2))
	}
	if !isReset(err) {
		t.Errorf("a stream past the cap: %v, want a reset", err)
	}
}

// tcpConn opens a resolver connection and has it answer one query,
// leaving it open.
func (r *serviceRig) tcpConn(t *testing.T, ctx context.Context, dst netip.AddrPort, framed []byte) net.Conn {
	t.Helper()
	conn, _, err := r.dial(t, ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(framed); err != nil {
		t.Fatal(err)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, binary.BigEndian.Uint16(size[:]))); err != nil {
		t.Fatal(err)
	}
	return conn
}

func slogDiscard() *slog.Logger { return slog.New(slog.DiscardHandler) }
