package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/wire"
)

// The private resolver (service-publication.md §5.3). A session given
// FeatureTunnelDNS sends DNS to its tunnel network's last host
// (wire.TunnelResolver), over UDP as raw IP and over TCP as a stream. The relay answers names
// under wire.PrivateZone itself, for the session's device alone, and
// forwards other names to its upstream resolver. The session is the
// asker's identity: nothing in a query, nor its source address, says who
// asks, and answers go back only on the session that asked.

const (
	// resolverTTL is the TTL of the zone's answers, and of its negative
	// answers (the SOA minimum): DNS is discovery, and every connection
	// is admitted afresh, so a stale answer reaches nothing it should not.
	resolverTTL = 30
	// resolverRate and resolverBurst bound each session's queries, per
	// second and at once, UDP and TCP together.
	resolverRate, resolverBurst = 50, 100
	// maxResolverQuery bounds a query's DNS message, over UDP or TCP.
	maxResolverQuery = 1232
	// maxResolverReply bounds a forwarded reply over TCP.
	maxResolverReply = 65535
	// Queries forwarded upstream and not yet settled: a session's over
	// UDP, and the relay's over UDP and TCP together; and how long each
	// waits. (A session's over TCP are bounded by its streams, each
	// carrying one query at a time.)
	maxForwardsPerSession, maxForwards = 32, 1024
	forwardTimeout                     = 4 * time.Second
	// resolverSweep is how often forwarded UDP queries past their wait
	// are forgotten, freeing their places.
	resolverSweepInterval = time.Second
	// A session's resolver TCP streams at once, the queries each carries,
	// and how long one waits for its next query.
	maxResolverStreams, resolverStreamQueries = 4, 64
	resolverIdle                              = 10 * time.Second
)

// resolverGateway is the part of the gateway the resolver uses.
type resolverGateway interface {
	// AllowResolver reports whether s may use its resolver now: its
	// lease live and bound to it (Gateway.AllowResolver).
	AllowResolver(s *session.RelaySession) bool
	ResolveService(s *session.RelaySession, canonical string) (*accounts.Service, error)
	// ResolveDevice returns the tunnel addresses of the device of s's
	// account with host name name, if any (Gateway.ResolveDevice).
	ResolveDevice(s *session.RelaySession, name string) []netip.Addr
}

// resolver answers sessions' DNS. Its forwards are the relay loop's;
// what TCP streams' goroutines share is under mu.
//
// Every query is admitted afresh (resolverGateway.AllowResolver): a UDP
// query, a stream, each query on a stream, and each answer from the
// upstream before it is sent. A session that ends, or loses its lease,
// asks nothing more, and its streams' work upstream is canceled.
type resolver struct {
	ctx      context.Context
	gw       resolverGateway
	upstream netip.AddrPort // zero: names outside the zone are refused
	conn     *net.UDPConn   // forwards UDP queries; nil without upstream
	log      *slog.Logger

	mu       sync.Mutex
	sessions map[*session.RelaySession]*resolverSession
	inflight int // queries upstream not yet settled, UDP and TCP

	forwards   map[uint16]*forward // by the ID sent upstream
	perSession map[*session.RelaySession]int
	replies    chan []byte // from the upstream, for the loop
}

// resolverSession is a session's use of the resolver, under resolver.mu.
// Its streams' goroutines hold it, not the map: once closed, it is gone
// from the map and nothing recreates it.
type resolverSession struct {
	ctx     context.Context // ends when the session does
	cancel  context.CancelFunc
	tokens  float64
	last    time.Time
	streams int // streams whose goroutine has not yet returned
	closed  bool
}

// forward is a UDP query sent upstream, awaiting its reply.
type forward struct {
	s        *session.RelaySession
	res      netip.Addr     // the resolver address the client asked
	id       uint16         // the client's query ID
	src      netip.AddrPort // the client's lease and port
	question dnsmessage.Question
	expires  time.Time
}

// newResolver returns a resolver forwarding to upstream, if valid. Its
// forwarding socket's reader runs until ctx ends.
func newResolver(ctx context.Context, gw resolverGateway, upstream netip.AddrPort, log *slog.Logger) (*resolver, error) {
	r := &resolver{ctx: ctx, gw: gw, log: log, sessions: map[*session.RelaySession]*resolverSession{}, forwards: map[uint16]*forward{},
		perSession: map[*session.RelaySession]int{}, replies: make(chan []byte, 64)}
	if !upstream.IsValid() {
		return r, nil
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	r.upstream, r.conn = upstream, conn
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			if from.Addr().Unmap() != upstream.Addr() || from.Port() != upstream.Port() || n < 12 {
				continue
			}
			select {
			case r.replies <- append([]byte(nil), buf[:n]...):
			case <-ctx.Done():
				return
			default: // the loop is behind: the client retries
			}
		}
	}()
	return r, nil
}

// session is s's state, made if s has none. Only the loop calls it, for
// a session it has just admitted.
func (r *resolver) session(now time.Time, s *session.RelaySession) *resolverSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.sessions[s]
	if st == nil {
		ctx, cancel := context.WithCancel(r.ctx)
		st = &resolverSession{ctx: ctx, cancel: cancel, tokens: resolverBurst, last: now}
		r.sessions[s] = st
	}
	return st
}

// allow takes one of a session's query tokens, if it has one left and
// has not closed.
func (r *resolver) allow(now time.Time, st *resolverSession) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st.closed {
		return false
	}
	st.tokens = min(resolverBurst, st.tokens+now.Sub(st.last).Seconds()*resolverRate)
	st.last = now
	if st.tokens < 1 {
		return false
	}
	st.tokens--
	return true
}

// acquire takes a place for a query upstream, if the relay has one.
func (r *resolver) acquire() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inflight >= maxForwards {
		return false
	}
	r.inflight++
	return true
}

func (r *resolver) settle() {
	r.mu.Lock()
	r.inflight--
	r.mu.Unlock()
}

// handleUDP takes a packet from s if it is for s's resolver: every
// packet to that address, of which only a well-formed, unfragmented DNS
// query to UDP port 53 is answered; the rest are dropped. It reports
// whether it took p, which the caller then releases.
func (r *resolver) handleUDP(now time.Time, s *session.RelaySession, p []byte) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	dst := netip.AddrFrom4([4]byte(p[16:20]))
	if !s.IsResolver(dst) {
		return false
	}
	return r.takeUDP(now, s, dst, p)
}

// takeUDP is handleUDP for a session whose resolver is res.
func (r *resolver) takeUDP(now time.Time, s *session.RelaySession, res netip.Addr, p []byte) bool {
	if !res.IsValid() || len(p) < 20 || p[0]>>4 != 4 || netip.AddrFrom4([4]byte(p[16:20])) != res {
		return false
	}
	ihl := int(p[0]&0x0f) * 4
	if ihl < 20 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) || len(p) < ihl+8 || p[9] != 17 ||
		binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 { // MF or an offset: a fragment
		return true
	}
	udp := p[ihl:]
	if binary.BigEndian.Uint16(udp[2:4]) != 53 || int(binary.BigEndian.Uint16(udp[4:6])) != len(udp) {
		return true
	}
	q := udp[8:]
	if len(q) < 12 || len(q) > maxResolverQuery || !r.gw.AllowResolver(s) || !r.allow(now, r.session(now, s)) {
		return true
	}
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), binary.BigEndian.Uint16(udp[0:2]))
	resp, fwd := r.answer(s, q)
	switch {
	case fwd:
		r.forwardUDP(now, s, res, src, q)
	case resp != nil:
		r.reply(now, s, res, src, resp)
	}
	return true
}

// reply sends a DNS message to the client at dst from s's resolver at res,
// truncated (TC, with its question alone) if it would not fit the
// tunnel's MTU, so the client asks again over TCP.
func (r *resolver) reply(now time.Time, s *session.RelaySession, res netip.Addr, dst netip.AddrPort, msg []byte) {
	if mtu := int(s.Config().TunMTU); mtu > 0 && 28+len(msg) > mtu {
		msg = truncated(msg)
		if msg == nil {
			return
		}
	}
	if err := s.SendIP(now, udpPacket(netip.AddrPortFrom(res, 53), dst, msg)); err != nil {
		r.log.Debug("resolver reply not sent", "err", err)
	}
}

// truncated is msg's header, with TC set and no records, and its
// question: what a client needs to retry over TCP.
func truncated(msg []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	h.Truncated = true
	b := dnsmessage.NewBuilder(nil, h)
	b.EnableCompression()
	if b.StartQuestions() != nil {
		return nil
	}
	for _, q := range qs {
		if b.Question(q) != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// answer answers query q of session s: a reply, or forward to send it
// upstream, or neither for a message not worth an answer (not a query,
// or unparsable). Safe from any goroutine.
func (r *resolver) answer(s *session.RelaySession, q []byte) (resp []byte, forward bool) {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil, false
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, false
	}
	if h.OpCode != 0 || len(qs) != 1 {
		return r.message(h, qs, dnsmessage.RCodeFormatError, false, nil, false), false
	}
	question := qs[0]
	name := strings.ToLower(question.Name.String())
	zone := wire.PrivateZone + "."
	inZone := name == zone || strings.HasSuffix(name, "."+zone)
	switch {
	case !inZone && r.upstream.IsValid():
		return nil, true
	case !inZone:
		return r.message(h, qs, dnsmessage.RCodeRefused, false, nil, false), false
	case question.Class != dnsmessage.ClassINET:
		return r.message(h, qs, dnsmessage.RCodeRefused, true, nil, false), false
	case name == zone:
		if question.Type == dnsmessage.TypeSOA {
			return r.message(h, qs, dnsmessage.RCodeSuccess, true, nil, true), false
		}
		return r.message(h, qs, dnsmessage.RCodeSuccess, true, nil, false), false
	}
	// A name in the zone is a service's or a device's of the asker's
	// account. Every other name, and a service the device may not use,
	// whether no such service exists or the device has no grant, has the
	// same answer: the name exists, with no records. (Not NXDOMAIN: a
	// name such as ACCOUNT.arc.internal has names below it, and an
	// account's name may have several labels.)
	var addrs []netip.Addr
	if question.Type == dnsmessage.TypeA || question.Type == dnsmessage.TypeALL {
		host := strings.TrimSuffix(name, "."+zone)
		if x, err := r.gw.ResolveService(s, host); err == nil {
			addrs = []netip.Addr{x.Addr}
		} else {
			addrs = r.gw.ResolveDevice(s, host)
		}
	}
	return r.message(h, qs, dnsmessage.RCodeSuccess, true, addrs, false), false
}

// message builds a reply to the query with header h and questions qs:
// rcode, authoritative for the zone, with an A record of each of addrs,
// the zone's SOA as an answer if soa, and otherwise, for a reply in the
// zone with no answer, the SOA as its negative TTL.
func (r *resolver) message(h dnsmessage.Header, qs []dnsmessage.Question, rcode dnsmessage.RCode, auth bool, addrs []netip.Addr, soa bool) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: auth, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: r.upstream.IsValid(), RCode: rcode})
	b.EnableCompression()
	if b.StartQuestions() != nil {
		return nil
	}
	for _, q := range qs {
		if b.Question(q) != nil {
			return nil
		}
	}
	if !auth || rcode != dnsmessage.RCodeSuccess {
		out, _ := b.Finish()
		return out
	}
	zone := dnsmessage.MustNewName(wire.PrivateZone + ".")
	soaRecord := dnsmessage.SOAResource{NS: zone, MBox: dnsmessage.MustNewName("hostmaster." + wire.PrivateZone + "."),
		Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: resolverTTL}
	soaHeader := dnsmessage.ResourceHeader{Name: zone, Class: dnsmessage.ClassINET, TTL: resolverTTL}
	if b.StartAnswers() != nil {
		return nil
	}
	switch {
	case len(addrs) > 0:
		for _, a := range addrs {
			if b.AResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Class: dnsmessage.ClassINET, TTL: resolverTTL},
				dnsmessage.AResource{A: a.As4()}) != nil {
				return nil
			}
		}
	case soa:
		if b.SOAResource(soaHeader, soaRecord) != nil {
			return nil
		}
	default:
		if b.StartAuthorities() != nil || b.SOAResource(soaHeader, soaRecord) != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// forwardUDP sends query q of the client at src upstream, under an ID
// of the relay's choosing, unless s or the relay has too many waiting.
func (r *resolver) forwardUDP(now time.Time, s *session.RelaySession, res netip.Addr, src netip.AddrPort, q []byte) {
	if r.perSession[s] >= maxForwardsPerSession || !r.acquire() {
		return // the client retries
	}
	settled := false
	defer func() {
		if !settled {
			r.settle()
		}
	}()
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return
	}
	question, err := p.Question()
	if err != nil {
		return
	}
	var id uint16
	for {
		var b [2]byte
		rand.Read(b[:])
		if id = binary.BigEndian.Uint16(b[:]); r.forwards[id] == nil {
			break
		}
	}
	out := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(out[0:2], id)
	if _, err := r.conn.WriteToUDPAddrPort(out, r.upstream); err != nil {
		r.log.Debug("resolver forward failed", "err", err)
		return
	}
	r.forwards[id] = &forward{s: s, res: res, id: h.ID, src: src, question: question, expires: now.Add(forwardTimeout)}
	r.perSession[s]++
	settled = true // by done
}

// What deliver did with an upstream reply.
type delivery int

const (
	deliverIgnored delivery = iota // answers no waiting query
	deliverLate                    // past its query's wait: dropped, the query forgotten
	deliverRefused                 // its session may no longer use the resolver
	deliverSent
)

// deliver returns an upstream reply to the client that asked, if it
// answers a query still waiting, within its wait, for a session still
// admitted and live.
func (r *resolver) deliver(now time.Time, msg []byte) delivery {
	if len(msg) < 12 {
		return deliverIgnored
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	f := r.forwards[id]
	if f == nil {
		return deliverIgnored
	}
	if now.After(f.expires) {
		r.done(id, f) // the client has given up or asked again
		return deliverLate
	}
	if !answers(msg, id, f.question) {
		return deliverIgnored // not this query's answer: keep waiting
	}
	r.done(id, f)
	if !r.gw.AllowResolver(f.s) || f.s.State() != session.StateActive || !f.s.IsResolver(f.res) {
		return deliverRefused
	}
	binary.BigEndian.PutUint16(msg[0:2], f.id)
	r.reply(now, f.s, f.res, f.src, msg)
	return deliverSent
}

// answers reports whether msg is a reply, with the ID id, to question q:
// a response, with that ID, whose one question is q's.
func answers(msg []byte, id uint16, q dnsmessage.Question) bool {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response || h.ID != id {
		return false
	}
	qs, err := p.AllQuestions()
	return err == nil && len(qs) == 1 && strings.EqualFold(qs[0].Name.String(), q.Name.String()) &&
		qs[0].Type == q.Type && qs[0].Class == q.Class
}

func (r *resolver) done(id uint16, f *forward) {
	delete(r.forwards, id)
	if r.perSession[f.s]--; r.perSession[f.s] <= 0 {
		delete(r.perSession, f.s)
	}
	r.settle()
}

// sweep forgets forwarded queries past their wait.
func (r *resolver) sweep(now time.Time) {
	for id, f := range r.forwards {
		if now.After(f.expires) {
			r.done(id, f)
		}
	}
}

// closed forgets a session that ended: its state, its streams' work
// (canceled), and its queries, whose replies are then dropped.
func (r *resolver) closed(s *session.RelaySession) {
	r.mu.Lock()
	if st := r.sessions[s]; st != nil {
		st.closed = true
		st.cancel()
		delete(r.sessions, s)
	}
	r.mu.Unlock()
	for id, f := range r.forwards {
		if f.s == s {
			r.done(id, f)
		}
	}
}

// isResolverStream reports whether a stream of s to dst is for s's
// resolver.
func isResolverStream(s *session.RelaySession, dst netip.AddrPort) bool {
	return dst.Port() == 53 && s.IsResolver(dst.Addr())
}

// openStream takes a stream of s to its resolver, as DNS over TCP: a
// conn for the caller to bridge the stream to, or a code to reset it
// with: UNAUTHORIZED if s may not use its resolver now, CAPACITY if it
// has as many streams as it may (maxResolverStreams). release, called
// once the bridge is done, cancels the stream's work; its place is freed
// once that work has settled.
func (r *resolver) openStream(now time.Time, s *session.RelaySession) (conn halfCloser, release func(), refuse wire.ErrorCode) {
	if !r.gw.AllowResolver(s) {
		return nil, nil, wire.CodeUnauthorized
	}
	st := r.session(now, s)
	r.mu.Lock()
	if st.closed || st.streams >= maxResolverStreams {
		r.mu.Unlock()
		return nil, nil, wire.CodeCapacity
	}
	st.streams++
	r.mu.Unlock()
	ctx, cancel := context.WithCancel(st.ctx)
	bridged, served := halfPipe()
	go func() {
		defer func() {
			r.mu.Lock()
			st.streams--
			r.mu.Unlock()
		}()
		r.serveTCP(ctx, st, s, served)
	}()
	return bridged, func() {
		cancel()
		served.Close()
	}, 0
}

// serveTCP answers DNS over TCP on conn for s: each query a two-byte
// length and a message, each answer likewise, in turn, until the client
// ends the stream, falls idle, sends something malformed or has sent
// resolverStreamQueries queries, or ctx ends.
func (r *resolver) serveTCP(ctx context.Context, st *resolverSession, s *session.RelaySession, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	idle := time.AfterFunc(resolverIdle, func() { conn.Close() })
	defer idle.Stop()
	var size [2]byte
	for range resolverStreamQueries {
		idle.Reset(resolverIdle)
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 12 || n > maxResolverQuery {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(conn, q); err != nil || ctx.Err() != nil || !r.gw.AllowResolver(s) || !r.allow(time.Now(), st) {
			return
		}
		resp, fwd := r.answer(s, q)
		if fwd {
			resp = r.forwardTCP(ctx, q)
			if ctx.Err() != nil || !r.gw.AllowResolver(s) {
				return // the session lost its resolver meanwhile
			}
		}
		if resp == nil {
			return
		}
		idle.Reset(resolverIdle)
		out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(resp)), uint16(len(resp)))
		if _, err := conn.Write(append(out, resp...)); err != nil {
			return
		}
	}
}

// forwardTCP asks the upstream q over TCP, returning its answer, a
// SERVFAIL if the relay has no place for it upstream, or nil. Its place
// is held until it returns; ctx's end interrupts it at any step.
func (r *resolver) forwardTCP(ctx context.Context, q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	if !r.acquire() {
		return r.message(h, []dnsmessage.Question{question}, dnsmessage.RCodeServerFailure, false, nil, false)
	}
	defer r.settle()
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", r.upstream.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(q)), uint16(len(q)))
	if _, err := c.Write(append(out, q...)); err != nil {
		return nil
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 12 || n > maxResolverReply {
		return nil
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(c, resp); err != nil || !answers(resp, h.ID, question) {
		return nil
	}
	return resp
}

// udpPacket builds an IPv4 UDP packet from src to dst carrying payload.
func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	s4, d4 := src.Addr().As4(), dst.Addr().As4()
	copy(p[12:16], s4[:])
	copy(p[16:20], d4[:])
	binary.BigEndian.PutUint16(p[10:12], ^checksum(0, p[:20]))
	u := p[20:]
	binary.BigEndian.PutUint16(u[0:2], src.Port())
	binary.BigEndian.PutUint16(u[2:4], dst.Port())
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(u[8:], payload)
	var pseudo [12]byte
	copy(pseudo[0:4], s4[:])
	copy(pseudo[4:8], d4[:])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(u)))
	sum := ^checksum(uint32(checksum(0, pseudo[:])), u)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:8], sum)
	return p
}

// checksum adds b to the ones' complement sum, folded.
func checksum(sum uint32, b []byte) uint16 {
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// halfPipe is an in-memory connection whose ends each close their
// writing half alone (CloseWrite), as a TCP connection's do.
func halfPipe() (a, b *pipeEnd) {
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	return &pipeEnd{r: ar, w: aw}, &pipeEnd{r: br, w: bw}
}

type pipeEnd struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeEnd) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeEnd) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeEnd) CloseWrite() error           { return p.w.Close() }
func (p *pipeEnd) Close() error {
	p.w.Close()
	return p.r.Close()
}
func (p *pipeEnd) LocalAddr() net.Addr              { return pipeAddr{} }
func (p *pipeEnd) RemoteAddr() net.Addr             { return pipeAddr{} }
func (p *pipeEnd) SetDeadline(time.Time) error      { return nil }
func (p *pipeEnd) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeEnd) SetWriteDeadline(time.Time) error { return nil }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "resolver" }
