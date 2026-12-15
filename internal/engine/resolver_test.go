package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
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
// at one port: it answers every A question with 192.0.2.1, and those
// for names under big. with 100 records, more than a tunnel MTU holds.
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
		n := 1
		if strings.HasSuffix(question.Name.String(), ".big.") {
			n = 100
		}
		for i := range n {
			b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(1 + i)}})
		}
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

// resolver is the rig client's private resolver: its tunnel network's
// (FeatureTunnelDNS).
func (r *serviceRig) resolver() netip.Addr {
	return wire.TunnelResolver(r.lease.As4(), 24)
}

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
	// A device of the account: the laptop's own name is its address.
	if self := parseReply(t, rig.udpAsk(t, query(t, 11, "Laptop.ops.arc.internal.", dnsmessage.TypeA), 5*time.Second)); self.rcode != dnsmessage.RCodeSuccess ||
		len(self.answers) != 1 || self.answers[0] != rig.lease {
		t.Errorf("device name: %+v, want %v", self, rig.lease)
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
	if !isResolverQuery(pkt, res) {
		t.Error("a query is not a resolver query")
	}
	frag := bytes.Clone(pkt)
	frag[6] |= 0x20 // MF
	other := udpPacket(client, netip.AddrPortFrom(res, 54), q)
	for name, p := range map[string][]byte{"fragment": frag, "other port": other} {
		if isResolverQuery(p, res) {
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

// fakeResolverGW admits sessions to their resolver until denied, and
// knows no services.
type fakeResolverGW struct {
	deny  atomic.Bool
	asked atomic.Int32
}

func (g *fakeResolverGW) AllowResolver(*session.RelaySession) bool {
	g.asked.Add(1)
	return !g.deny.Load()
}

func (g *fakeResolverGW) ResolveService(*session.RelaySession, string) (*accounts.Service, error) {
	return nil, &accounts.ServiceDenied{Reason: "none"}
}

func (g *fakeResolverGW) ResolveDevice(*session.RelaySession, string) []netip.Addr { return nil }

func newTestResolver(t *testing.T, upstream netip.AddrPort) (*resolver, *fakeResolverGW) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	gw := &fakeResolverGW{}
	res, err := newResolver(ctx, gw, upstream, slogDiscard())
	if err != nil {
		t.Fatal(err)
	}
	return res, gw
}

// counts are the resolver's upstream places in use, and s's streams.
func (r *resolver) counts(st *resolverSession) (inflight, streams int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inflight, st.streams
}

// settled waits until nothing is upstream and st has no streams.
func settled(t *testing.T, r *resolver, st *resolverSession) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		inflight, streams := r.counts(st)
		if inflight == 0 && streams == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("not settled: %d upstream, %d streams", inflight, streams)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestResolverLimits: each session's queries are rate limited, its and
// the relay's forwarded queries bounded, an upstream reply for a session
// that ended is dropped, and a query past its wait is forgotten.
func TestResolverLimits(t *testing.T) {
	res, _ := newTestResolver(t, upstreamDNS(t))
	s := &session.RelaySession{}
	now := time.Now()
	st := res.session(now, s)
	n := 0
	for range 2 * resolverBurst {
		if res.allow(now, st) {
			n++
		}
	}
	if n != resolverBurst {
		t.Errorf("a burst of %d allowed, want %d", n, resolverBurst)
	}
	if !res.allow(now.Add(time.Second), st) {
		t.Error("no tokens a second later")
	}

	src := netip.MustParseAddrPort("10.77.0.2:5353")
	for i := range maxForwardsPerSession + 8 {
		res.forwardUDP(now, s, testResolver, src, query(t, uint16(i), "example.com.", dnsmessage.TypeA))
	}
	if len(res.forwards) != maxForwardsPerSession || res.perSession[s] != maxForwardsPerSession {
		t.Errorf("%d forwards waiting (%d for the session), want %d", len(res.forwards), res.perSession[s], maxForwardsPerSession)
	}
	// Replies for a session no longer active are dropped, not sent.
	select {
	case msg := <-res.replies:
		if d := res.deliver(now, msg); d != deliverRefused {
			t.Errorf("reply for an inactive session: %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no upstream reply")
	}
	if len(res.forwards) != maxForwardsPerSession-1 {
		t.Errorf("a delivered reply left %d waiting", len(res.forwards))
	}
	res.closed(s)
	if len(res.forwards) != 0 || len(res.perSession) != 0 || res.inflight != 0 {
		t.Errorf("a closed session left %d forwards, %d upstream", len(res.forwards), res.inflight)
	}
	res.forwardUDP(now, s, testResolver, src, query(t, 1, "example.com.", dnsmessage.TypeA))
	res.sweep(now.Add(forwardTimeout + time.Second))
	if len(res.forwards) != 0 || res.inflight != 0 {
		t.Error("an expired forward was kept")
	}
	// The relay's bound, across sessions.
	for i := range maxForwards + 8 {
		res.forwardUDP(now, &session.RelaySession{}, testResolver, src, query(t, uint16(i), "example.com.", dnsmessage.TypeA))
	}
	if len(res.forwards) != maxForwards || res.inflight != maxForwards {
		t.Errorf("%d forwards waiting, %d upstream, want %d", len(res.forwards), res.inflight, maxForwards)
	}
}

// TestResolverDeliverDeadline: a reply is accepted up to its query's
// deadline and not after, without waiting for the sweep, and a late one
// frees its place.
func TestResolverDeliverDeadline(t *testing.T) {
	res, _ := newTestResolver(t, upstreamDNS(t))
	s := &session.RelaySession{}
	src := netip.MustParseAddrPort("10.77.0.2:5353")
	now := time.Now()
	reply := func() []byte {
		select {
		case msg := <-res.replies:
			return msg
		case <-time.After(5 * time.Second):
			t.Fatal("no upstream reply")
			return nil
		}
	}
	res.forwardUDP(now, s, testResolver, src, query(t, 1, "example.com.", dnsmessage.TypeA))
	if d := res.deliver(now.Add(forwardTimeout), reply()); d == deliverLate || d == deliverIgnored {
		t.Errorf("a reply at its deadline: %v", d)
	}
	res.forwardUDP(now, s, testResolver, src, query(t, 2, "example.com.", dnsmessage.TypeA))
	if d := res.deliver(now.Add(forwardTimeout+time.Nanosecond), reply()); d != deliverLate {
		t.Errorf("a reply past its deadline: %v", d)
	}
	if len(res.forwards) != 0 || res.inflight != 0 {
		t.Errorf("a late reply left %d waiting, %d upstream", len(res.forwards), res.inflight)
	}
}

// TestResolverAdmission: a session that may not use its resolver (its
// lease revoked, or never bound) has no UDP query answered or forwarded
// and no state made, opens no stream, gets no answer to a query already
// upstream, and an established stream ends at its next query.
func TestResolverAdmission(t *testing.T) {
	res, gw := newTestResolver(t, upstreamDNS(t))
	s := &session.RelaySession{}
	resolverAddr := netip.MustParseAddr("10.78.0.1")
	src := netip.MustParseAddrPort("10.77.0.2:5353")
	now := time.Now()
	pkt := udpPacket(src, netip.AddrPortFrom(resolverAddr, 53), query(t, 1, "example.com.", dnsmessage.TypeA))

	gw.deny.Store(true)
	if !res.takeUDP(now, s, resolverAddr, pkt) {
		t.Fatal("the resolver's packet was not taken")
	}
	if len(res.forwards) != 0 || len(res.sessions) != 0 {
		t.Fatalf("refused session: %d forwards, %d sessions", len(res.forwards), len(res.sessions))
	}
	if _, _, refuse := res.openStream(now, s); refuse != wire.CodeUnauthorized {
		t.Fatalf("stream for a refused session: %v", refuse)
	}
	gw.deny.Store(false)
	if res.takeUDP(now, s, resolverAddr, pkt); len(res.forwards) != 1 {
		t.Fatal("admitted session's query not forwarded")
	}
	// Revoked while its query is upstream: the answer is not sent.
	gw.deny.Store(true)
	asked := gw.asked.Load()
	select {
	case msg := <-res.replies:
		if d := res.deliver(now, msg); d != deliverRefused || gw.asked.Load() == asked {
			t.Errorf("late reply for a revoked session: %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no upstream reply")
	}

	// An established stream answers until its session is refused.
	gw.deny.Store(false)
	conn, release, refuse := res.openStream(now, s)
	if refuse != 0 {
		t.Fatal(refuse)
	}
	defer release()
	if r := ask(t, conn, query(t, 7, "web.ops.arc.internal.", dnsmessage.TypeA)); r == nil || parseReply(t, r).id != 7 {
		t.Fatal("no answer on an admitted stream")
	}
	gw.deny.Store(true)
	if r := ask(t, conn, query(t, 8, "example.com.", dnsmessage.TypeA)); r != nil {
		t.Error("a refused session's stream answered")
	}
	settled(t, res, res.sessions[s])
}

// ask writes a framed query on conn and reads its framed answer, or nil
// if the stream ends first.
func ask(t *testing.T, conn net.Conn, q []byte) []byte {
	t.Helper()
	type result struct{ b []byte }
	done := make(chan result, 1)
	go func() {
		conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			done <- result{}
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			done <- result{}
			return
		}
		done <- result{b}
	}()
	select {
	case r := <-done:
		return r.b
	case <-time.After(5 * time.Second):
		t.Fatal("no answer and no end")
		return nil
	}
}

// heldUpstream is an upstream that accepts TCP queries and never
// answers, reporting each connection it accepts and each that closes.
func heldUpstream(t *testing.T) (addr netip.AddrPort, accepted, closed chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted, closed = make(chan struct{}, 64), make(chan struct{}, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			go func() {
				io.Copy(io.Discard, c)
				c.Close()
				closed <- struct{}{}
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()), accepted, closed
}

func waitFor(t *testing.T, c chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(2 * time.Second): // well inside forwardTimeout
		t.Fatalf("no %s", what)
	}
}

// TestResolverStreamLifecycle: a stream's work upstream is canceled when
// the stream is reset, its place (and the relay's upstream place) held
// until that work settles; resets and reopens cannot pile up work; a
// session's end cancels all its streams; and with the relay's upstream
// places taken, a TCP query gets SERVFAIL.
func TestResolverStreamLifecycle(t *testing.T) {
	up, accepted, closed := heldUpstream(t)
	res, _ := newTestResolver(t, up)
	s := &session.RelaySession{}
	now := time.Now()
	q := query(t, 3, "example.com.", dnsmessage.TypeA)
	framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)

	// Churn: each stream's held query is canceled at its reset.
	for range 3 * maxResolverStreams {
		conn, release, refuse := res.openStream(now, s)
		if refuse != 0 {
			t.Fatalf("stream refused during churn: %v", refuse)
		}
		conn.Write(framed)
		waitFor(t, accepted, "upstream query")
		if inflight, streams := res.counts(res.sessions[s]); inflight != 1 || streams != 1 {
			t.Fatalf("one held query: %d upstream, %d streams", inflight, streams)
		}
		release()
		conn.Close()
		waitFor(t, closed, "upstream cancellation")
		settled(t, res, res.sessions[s])
	}

	// The cap counts streams until their work settles.
	var releases []func()
	for range maxResolverStreams {
		conn, release, refuse := res.openStream(now, s)
		if refuse != 0 {
			t.Fatal(refuse)
		}
		releases = append(releases, release)
		conn.Write(framed)
		waitFor(t, accepted, "upstream query")
	}
	if _, _, refuse := res.openStream(now, s); refuse != wire.CodeCapacity {
		t.Fatalf("stream past the cap: %v", refuse)
	}
	// The session's end cancels every stream's work, and its state
	// cannot come back: a stream's goroutine holds the closed state.
	st := res.sessions[s]
	res.closed(s)
	for range maxResolverStreams {
		waitFor(t, closed, "upstream cancellation at the session's end")
	}
	settled(t, res, st)
	if res.allow(time.Now(), st) {
		t.Error("a closed session's state allowed a query")
	}
	res.mu.Lock()
	_, back := res.sessions[s]
	res.mu.Unlock()
	if back {
		t.Error("a closed session's state was recreated")
	}
	for _, release := range releases {
		release()
	}

	// The relay's upstream places, UDP and TCP together.
	s2 := &session.RelaySession{}
	res.mu.Lock()
	res.inflight = maxForwards
	res.mu.Unlock()
	conn, release, refuse := res.openStream(now, s2)
	if refuse != 0 {
		t.Fatal(refuse)
	}
	defer release()
	if r := ask(t, conn, q); r == nil || parseReply(t, r).rcode != dnsmessage.RCodeServerFailure {
		t.Errorf("TCP query with no upstream place: %v", r)
	}
	res.forwardUDP(now, s2, testResolver, netip.MustParseAddrPort("10.77.0.2:5353"), q)
	if len(res.forwards) != 0 {
		t.Error("UDP forward with no upstream place")
	}
}

// TestResolverTCPValidation: an upstream TCP answer must be a response
// to the query's own ID and question, as over UDP.
func TestResolverTCPValidation(t *testing.T) {
	q := query(t, 9, "example.com.", dnsmessage.TypeA)
	var question dnsmessage.Question
	{
		var p dnsmessage.Parser
		p.Start(q)
		question, _ = p.Question()
	}
	response := func(id uint16, name string, qtype dnsmessage.Type, isResponse bool) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: isResponse})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET})
		out, _ := b.Finish()
		return out
	}
	cases := []struct {
		name string
		msg  []byte
		ok   bool
	}{
		{"the answer", response(9, "EXAMPLE.com.", dnsmessage.TypeA, true), true},
		{"another ID", response(10, "example.com.", dnsmessage.TypeA, true), false},
		{"another name", response(9, "example.net.", dnsmessage.TypeA, true), false},
		{"another type", response(9, "example.com.", dnsmessage.TypeAAAA, true), false},
		{"query-shaped", response(9, "example.com.", dnsmessage.TypeA, false), false},
		{"malformed", []byte{0, 9, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xff}, false},
	}
	for _, c := range cases {
		if answers(c.msg, 9, question) != c.ok {
			t.Errorf("%s: answers = %v", c.name, !c.ok)
		}
	}
	// Over TCP, each refused answer ends the stream unanswered.
	for _, c := range cases[1:] {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func(msg []byte) {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			var size [2]byte
			io.ReadFull(conn, size[:])
			io.ReadFull(conn, make([]byte, binary.BigEndian.Uint16(size[:])))
			conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
		}(c.msg)
		res, _ := newTestResolver(t, netip.MustParseAddrPort(ln.Addr().String()))
		conn, release, _ := res.openStream(time.Now(), &session.RelaySession{})
		if r := ask(t, conn, q); r != nil {
			t.Errorf("%s: answered over TCP", c.name)
		}
		release()
		ln.Close()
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

// testResolver is the resolver address forwarded queries were asked at.
var testResolver = netip.MustParseAddr("10.78.0.1")

// TestTunnelResolver: the private resolver answers at the tunnel
// network's resolver address with no service subnet at all, over UDP
// and TCP: device names of the account, other names upstream.
func TestTunnelResolver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rig := startServiceRig(t, ctx, rigOptions{noSubnet: true, relay: RelayConfig{PrivateDNS: true, DNSUpstream: upstreamDNS(t)}})
	if rig.resolver() != netip.MustParseAddr("10.77.0.254") {
		t.Fatalf("resolver %v, want the /24's last host", rig.resolver())
	}
	self := parseReply(t, rig.udpAsk(t, query(t, 3, "laptop.ops.arc.internal.", dnsmessage.TypeA), 5*time.Second))
	if self.rcode != dnsmessage.RCodeSuccess || len(self.answers) != 1 || self.answers[0] != rig.lease {
		t.Errorf("device name over UDP: %+v, want %v", self, rig.lease)
	}
	replies := rig.tcpAsk(t, ctx, query(t, 4, "laptop.ops.arc.internal.", dnsmessage.TypeA), query(t, 5, "example.com.", dnsmessage.TypeA))
	if got := parseReply(t, replies[0]); got.rcode != dnsmessage.RCodeSuccess || len(got.answers) != 1 || got.answers[0] != rig.lease {
		t.Errorf("device name over TCP: %+v, want %v", got, rig.lease)
	}
	if got := parseReply(t, replies[1]); got.id != 5 || got.rcode != dnsmessage.RCodeSuccess || len(got.answers) == 0 {
		t.Errorf("a name upstream over TCP: %+v", got)
	}
}

// TestResolverTCPWithoutStreams: a relay with streams off (NoStreams)
// still carries DNS over TCP to its private resolver, the one stream
// FeatureTunnelDNS allows: an answer too large for the tunnel's MTU is
// truncated over UDP, and the client gets it in full over TCP. Ordinary
// TCP stays unsplit.
func TestResolverTCPWithoutStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rc := RelayConfig{PrivateDNS: true, DNSUpstream: upstreamDNS(t)}
	rc.Session.NoStreams = true
	rig := startServiceRig(t, ctx, rigOptions{noSubnet: true, relay: rc})

	var m dnsmessage.Message
	if err := m.Unpack(rig.udpAsk(t, query(t, 1, "many.big.", dnsmessage.TypeA), 5*time.Second)); err != nil {
		t.Fatalf("UDP: %v", err)
	}
	if !m.Header.Truncated || len(m.Answers) != 0 {
		t.Fatalf("a large answer over UDP: truncated %v with %d answers, want truncated and none", m.Header.Truncated, len(m.Answers))
	}
	replies := rig.tcpAsk(t, ctx, query(t, 2, "many.big.", dnsmessage.TypeA), query(t, 3, "laptop.ops.arc.internal.", dnsmessage.TypeA))
	if got := parseReply(t, replies[0]); got.id != 2 || got.rcode != dnsmessage.RCodeSuccess || len(got.answers) != 100 {
		t.Errorf("the large answer over TCP: id %d rcode %v, %d answers, want 100", got.id, got.rcode, len(got.answers))
	}
	if got := parseReply(t, replies[1]); got.rcode != dnsmessage.RCodeSuccess || len(got.answers) != 1 || got.answers[0] != rig.lease {
		t.Errorf("device name over TCP: %+v, want %v", got, rig.lease)
	}
}
