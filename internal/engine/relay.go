package engine

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/bufpool"
	"github.com/laneshetron/arc/internal/carrier/stream"
	"github.com/laneshetron/arc/internal/diag"
	"github.com/laneshetron/arc/internal/gateway"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/wire"
)

// RelayConfig configures a relay engine. Session.Authorize is set to
// Gateway.AuthorizeSession.
type RelayConfig struct {
	Session session.RelayConfig
	Conn    DatagramConn
	// Streams, if set, accepts TLS/TCP carrier connections (a
	// *stream.Listener). Packets for its synthetic addresses go to it,
	// everything else to Conn.
	Streams DatagramConn
	TUN     PacketDevice
	Gateway *gateway.Gateway
	Logger  *slog.Logger

	// StatusInterval, if nonzero, logs each session's paths that often.
	StatusInterval time.Duration

	// Dial connects a client's stream (spec §11.3) to its destination,
	// once Gateway.AllowDial permits it; nil uses a net.Dialer with
	// DialTimeout. Streams are declined with Session.NoStreams.
	Dial func(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
	// AllowDial overrides Gateway.AllowDial, for tests: it sees only the
	// destination, not the client's account.
	AllowDial func(dst netip.AddrPort) bool

	// ServicesOnly accepts only service streams (service-publication.md
	// §5.2): streams to the service subnet, admitted by the registry.
	// Other streams are reset with UNAUTHORIZED; raw IP is unaffected.
	// Diagnostics are negotiated independently.
	ServicesOnly bool
	// DialService connects a service stream to its upstream, a
	// tcp:IP:PORT or unix:PATH target; nil dials it with DialTimeout.
	DialService func(ctx context.Context, target string) (net.Conn, error)
	// MaxServiceStreams bounds each session's service streams,
	// MaxServiceConns each service's connections across the relay,
	// MaxServiceTotal all of the relay's service connections, and
	// MaxProviderConns the connections to each device's services; zero
	// uses the Default values.
	MaxServiceStreams, MaxServiceConns, MaxServiceTotal, MaxProviderConns int
	// ServiceRecheck is how often service connections are rechecked for
	// expiry; zero uses ServiceRecheck.
	ServiceRecheck time.Duration

	// PrivateDNS runs the private resolver (service-publication.md §5.3)
	// for sessions announced a service subnet, at its first host: names
	// under wire.PrivateZone for the session's device, others forwarded
	// to DNSUpstream, or refused without one.
	PrivateDNS  bool
	DNSUpstream netip.AddrPort

	// Diagnostics, if set, keeps clients' diagnostics uploads (spec
	// §11.4), and the relay advertises that it accepts them.
	Diagnostics *diag.Store

	// Attempts logs handshakes that never complete and TLS connections;
	// nil logs to Logger. Pass the same one as Streams' Report, so
	// sessions on TLS carriers are logged with their TCP peers.
	Attempts *AttemptLog
	// RefusalInterval is how often the relay logs the connections its
	// admission limits refused, if any were (default a minute).
	RefusalInterval time.Duration
}

// refuser is a Streams endpoint that counts the connections its
// admission limits refused.
type refuser interface{ Refusals() stream.Refusals }

var _, _ refuser = (*stream.Listener)(nil), (*stream.Front)(nil)

// DialTimeout bounds how long the relay tries to connect a stream.
const DialTimeout = 15 * time.Second

// streamKey names a stream on the relay.
type streamKey struct {
	s  *session.RelaySession
	id uint32
}

// dialResult is a finished connection attempt for a stream.
type dialResult struct {
	key  streamKey
	conn net.Conn
	err  error
	// service, if set, is the service the stream was admitted to; the
	// completion is admitted again before it is bridged.
	service *serviceBinding
}

// testHookProviderDial, if set, runs in each dial of a device's service
// before it starts: tests hold a dial there.
var testHookProviderDial atomic.Pointer[func()]

// testHookRelayIP, if set, sees each IP packet a session delivers,
// before the gateway's policy: tests use it to tell what the client
// sent from what the relay forwarded.
var testHookRelayIP func(pkt []byte)

// RunRelay runs the relay until ctx is canceled or an I/O error occurs. The
// caller owns Conn and TUN and must close them after RunRelay returns.
func RunRelay(ctx context.Context, cfg RelayConfig) error {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	udpCh, tunCh, errc := make(chan datagrams, 16), make(chan [][]byte, 16), make(chan error, 3)
	go readDatagrams(ctx, 0, cfg.Conn, udpCh, errc)
	if cfg.Streams != nil {
		go readDatagrams(ctx, 1, cfg.Streams, udpCh, errc)
	}
	go readPackets(ctx, cfg.TUN, tunCh, errc)

	attempts := cfg.Attempts
	if attempts == nil {
		attempts = NewAttemptLog(log)
	}
	cfg.Session.Authorize = cfg.Gateway.AuthorizeSession
	cfg.Session.Invites = cfg.Gateway.MintInvite
	cfg.Session.Devices, cfg.Session.Revoke = cfg.Gateway.ListDevices, cfg.Gateway.RevokeDevice
	cfg.Session.Diagnostics = cfg.Diagnostics != nil
	cfg.Session.PrivateDNS = cfg.PrivateDNS
	var res *resolver
	var replies <-chan []byte
	var resolverSweep <-chan time.Time
	if cfg.PrivateDNS {
		var err error
		if res, err = newResolver(ctx, cfg.Gateway, cfg.DNSUpstream, log); err != nil {
			return err
		}
		replies = res.replies
		t := time.NewTicker(resolverSweepInterval)
		defer t.Stop()
		resolverSweep = t.C
	}
	// The relay's connections to devices' services (service-publication.md
	// §6) come from stacks of its own at the gateway's ProviderSource, one
	// per device session, whose packets travel in that session alone,
	// never the TUN.
	var prov *providers
	var provOut <-chan providerOutput
	if src := cfg.Gateway.ProviderSource(); src.IsValid() {
		prov = newProviders(ctx, src, cfg.Gateway.TunMTU(), cfg.Gateway)
		defer prov.close()
		provOut = prov.out
	}
	r := session.NewRelay(cfg.Session, time.Now())
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var status <-chan time.Time
	if cfg.StatusInterval > 0 {
		t := time.NewTicker(cfg.StatusInterval)
		defer t.Stop()
		status = t.C
	}
	if cfg.RefusalInterval <= 0 {
		cfg.RefusalInterval = time.Minute
	}
	refusalTicker := time.NewTicker(cfg.RefusalInterval)
	defer refusalTicker.Stop()
	refusers, _ := cfg.Streams.(refuser)

	var out, sout, toTUN [][]byte
	var to, sto []netip.AddrPort

	dial := cfg.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: DialTimeout}
		dial = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", dst.String())
		}
	}
	allow := func(s *session.RelaySession, dst netip.AddrPort) bool {
		return cfg.Gateway.AllowDial(s, dst)
	}
	if cfg.AllowDial != nil {
		allow = func(_ *session.RelaySession, dst netip.AddrPort) bool { return cfg.AllowDial(dst) }
	}
	dialSvc := cfg.DialService
	if dialSvc == nil {
		dialSvc = dialService
	}
	bridges := map[streamKey]*bridge{}
	limits := serviceLimits{cfg.MaxServiceStreams, cfg.MaxServiceConns, cfg.MaxServiceTotal, cfg.MaxProviderConns}
	for _, l := range []struct {
		v *int
		d int
	}{{&limits.perSession, DefaultMaxServiceStreams}, {&limits.perService, DefaultMaxServiceConns}, {&limits.total, DefaultMaxServiceTotal},
		{&limits.perProvider, DefaultMaxProviderConns}} {
		if *l.v <= 0 {
			*l.v = l.d
		}
	}
	services := newServiceTable()
	// dials is unbuffered: a dialed connection changes hands only to a
	// running loop, which bridges or closes it. Once RunRelay returns
	// (ctx is canceled on every return), no send can proceed and the
	// dialing goroutine closes its connection itself.
	bridgeEvents, dials := make(chan bridgeEvent, 64), make(chan dialResult)
	if cfg.ServiceRecheck <= 0 {
		cfg.ServiceRecheck = ServiceRecheck
	}
	recheck := time.NewTicker(cfg.ServiceRecheck)
	defer recheck.Stop()
	// dropService ends a service stream, reset with code unless it is
	// zero: a dial is canceled, and its entry kept, counted, until its
	// result is back; a bridge is aborted.
	dropService := func(now time.Time, k streamKey, c *serviceConn, code wire.ErrorCode) {
		if code != 0 {
			k.s.StreamReset(now, k.id, code)
		}
		if c.dialing {
			if !c.canceled {
				c.canceled = true
				c.cancel()
			}
			return
		}
		services.remove(k)
		if br := bridges[k]; br != nil {
			br.finish(true)
		}
	}
	// revokeServices resets the service streams the gateway's applied
	// state no longer admits, dialing or bridged.
	revokeServices := func(now time.Time) {
		for k, c := range services.m {
			if c.canceled || serviceAdmits(cfg.Gateway, k.s, c.binding) {
				continue
			}
			lease := netip.AddrFrom4(k.s.Config().IPv4)
			log.Info("service connection closed: no longer admitted", "service", c.binding.id, "address", lease,
				"account", cfg.Gateway.AccountName(lease), "device", cfg.Gateway.DeviceName(lease))
			dropService(now, k, c, wire.CodeUnauthorized)
		}
	}
	// reannounce reconnects the active sessions announced another service
	// subnet than a session authenticating now would be (none included):
	// a session's subnet is fixed for its lifetime, so it learns the new
	// one, or that there is none, by authenticating afresh.
	reannounce := func(now time.Time) {
		announced := cfg.Gateway.AnnouncedServiceSubnet()
		if cfg.Session.NoStreams {
			announced = netip.Prefix{} // never announced: services are unreachable
		}
		for _, s := range r.Live() {
			if s.State() != session.StateActive || s.ServiceSubnet() == announced {
				continue
			}
			lease := netip.AddrFrom4(s.Config().IPv4)
			log.Info("session reconnected: the service subnet changed", "address", lease, "account", cfg.Gateway.AccountName(lease),
				"device", cfg.Gateway.DeviceName(lease), "announced", s.ServiceSubnet(), "now", announced)
			s.Close(now)
		}
	}
	defer func() {
		for _, b := range bridges {
			b.finish(true)
		}
		for _, c := range services.m {
			if c.dialing {
				c.cancel() // their dialers close what they still return
			}
		}
	}()

	for {
		out, to, sout, sto = out[:0], to[:0], sout[:0], sto[:0]
		for d, ok := r.PollTransmit(); ok; d, ok = r.PollTransmit() {
			if cfg.Streams != nil && stream.IsStreamAddr(d.Addr) {
				sout, sto = append(sout, d.Data), append(sto, d.Addr)
			} else {
				out, to = append(out, d.Data), append(to, d.Addr)
			}
		}
		for i, batch := range [][][]byte{out, sout} {
			if len(batch) == 0 {
				continue
			}
			conn, addrs := cfg.Conn, to
			if i == 1 {
				conn, addrs = cfg.Streams, sto
			}
			if err := conn.WriteBatch(batch, addrs); err != nil {
				log.Warn("send failed", "err", err)
			}
			for _, p := range batch {
				bufpool.Put(p)
			}
		}
		toTUN = toTUN[:0]
		for e, ok := r.PollEvent(); ok; e, ok = r.PollEvent() {
			switch e := e.(type) {
			case session.SessionEstablished:
				addr := netip.AddrFrom4(e.Session.Config().IPv4)
				if !cfg.Gateway.Bind(e.Session) {
					// Revoked between AUTH and now.
					r.Revoke(time.Now(), e.Session, wire.CodeAuthFailed, gateway.ErrRevoked)
					continue
				}
				attempts.established(e.Session, time.Now(), "address", addr, "account", cfg.Gateway.AccountName(addr),
					"device", cfg.Gateway.DeviceName(addr))
				if d := e.Session.Enrolled(); d != nil {
					log.Info("device enrolled", "account", cfg.Gateway.AccountName(addr), "device", d.Name,
						"id", hex.EncodeToString(d.DeviceID[:]))
				}
			case session.HandshakeFailed:
				attempts.failed(e)
			case session.SessionClosed:
				if e.Session.Handshake().Established.IsZero() {
					attempts.unestablished(e.Session, e.Err)
				} else {
					addr := netip.AddrFrom4(e.Session.Config().IPv4)
					log.Info("session closed", "address", addr, "account", cfg.Gateway.AccountName(addr),
						"device", cfg.Gateway.DeviceName(addr), "reason", e.Err)
				}
				cfg.Gateway.Release(e.Session)
				if res != nil {
					res.closed(e.Session)
				}
				for k, b := range bridges {
					if k.s == e.Session {
						b.finish(true)
					}
				}
				for k, c := range services.m {
					switch {
					case k.s == e.Session:
						dropService(time.Now(), k, c, 0)
					case c.provider != nil && c.provider.s == e.Session && !c.canceled:
						// Its device's services, if it provided any: their
						// connections end with the session they were made
						// through.
						dropService(time.Now(), k, c, wire.CodeConnectFailed)
					}
				}
				if prov != nil {
					prov.retire(e.Session)
				}
			case session.StreamOpened:
				k := streamKey{e.Session, e.ID}
				if e.Diagnostics {
					startDiagnostics(ctx, cfg, e, bridges, bridgeEvents, log)
					continue
				}
				if res != nil && isResolverStream(e.Session, e.Dst) {
					if e.Session.StreamInfo(e.ID).Done {
						continue // reset already: nothing to bridge
					}
					conn, release, refuse := res.openStream(time.Now(), e.Session)
					if refuse != 0 {
						e.Session.StreamReset(time.Now(), e.ID, refuse)
						continue
					}
					b := newBridge(e.ID, e.Session, conn, func() { conn.Close() })
					bridges[k] = b
					b.forget = func() { delete(bridges, k); release() }
					b.start(ctx, bridgeEvents)
					b.service(time.Now())
					continue
				}
				if cfg.Gateway.IsServiceFor(e.Session, e.Dst.Addr()) {
					openService(ctx, cfg, e, services, limits, dialSvc, prov, dials, log)
					continue
				}
				if cfg.Session.NoStreams || cfg.ServicesOnly || !allow(e.Session, e.Dst) {
					e.Session.StreamReset(time.Now(), e.ID, wire.CodeUnauthorized)
					continue
				}
				go func(dst netip.AddrPort) {
					conn, err := dial(ctx, dst)
					select {
					case dials <- dialResult{key: k, conn: conn, err: err}:
					case <-ctx.Done():
						if conn != nil {
							conn.Close()
						}
					}
				}(e.Dst)
			case session.RelayStreamUpdate:
				k := streamKey{e.Session, e.ID}
				if b := bridges[k]; b != nil {
					b.service(time.Now())
				} else if c := services.m[k]; c != nil && c.dialing && !c.canceled {
					// A stream ends before its bridge only by a reset: the
					// relay has not finished its side. A FIN alone is not
					// Done, and its data waits for the bridge.
					if e.Session.StreamInfo(e.ID).Done {
						dropService(time.Now(), k, c, 0)
					}
				}
			}
		}
		answered := false
		for s, p, ok := r.PollIP(); ok; s, p, ok = r.PollIP() {
			if testHookRelayIP != nil {
				testHookRelayIP(p)
			}
			if prov != nil && prov.inject(s, p) {
				bufpool.Put(p) // a device answering the relay's connection to its service, or dropped
				continue
			}
			if res != nil && res.handleUDP(time.Now(), s, p) {
				bufpool.Put(p) // the resolver's, answered or dropped
				answered = true
				continue
			}
			if !cfg.Gateway.AllowForward(s, p) {
				bufpool.Put(p) // for another account, the relay host without RelayAccess, or denied
				continue
			}
			toTUN = append(toTUN, p)
		}
		if len(toTUN) > 0 {
			if err := cfg.TUN.Write(toTUN); err != nil {
				log.Warn("tun write failed", "err", err)
			}
			for _, p := range toTUN {
				bufpool.Put(p)
			}
		}
		if answered {
			continue // send the resolver's replies before waiting
		}
		resetTimer(timer, r.NextDeadline())

		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errc:
			return err
		case d := <-udpCh:
			now := time.Now()
			for i, p := range d.pkts {
				r.HandlePacket(now, d.from[i], p)
				bufpool.Put(p) // the session keeps no reference to its input
			}
		case pkts := <-tunCh:
			now := time.Now()
			for _, p := range pkts {
				if s := cfg.Gateway.Lookup(p); s != nil {
					s.SendIP(now, p)
				}
				bufpool.Put(p) // SendIP copied what it needed
			}
		case o := <-provOut:
			prov.deliver(time.Now(), o)
		case d := <-dials:
			now := time.Now()
			if d.service != nil {
				c := services.m[d.key]
				if c == nil || !c.dialing {
					if d.conn != nil {
						d.conn.Close()
					}
					continue
				}
				c.dialing = false
				c.cancel()
				// The full admission again, gate included: the policy may
				// have changed during the dial, or be unknown (§4).
				var refuse string
				refuseCode := wire.CodeUnauthorized
				if d.err == nil {
					if x, err := cfg.Gateway.AuthorizeService(d.key.s, c.binding.dst); err != nil {
						refuse = err.Error()
					} else if x.ID != c.binding.id || x.Gen != c.binding.gen {
						refuse = "the service changed during the dial"
					} else if c.provider != nil && !prov.live(c.provider) {
						// Its device's session ended, or lost its lease: the
						// connection was made through it, and goes with it.
						refuse, refuseCode = "its device's session ended during the dial", wire.CodeConnectFailed
					}
				}
				switch {
				case c.canceled:
					// Canceled while dialing: reset then, settled now.
					services.remove(d.key)
					if d.conn != nil {
						d.conn.Close()
					}
					continue
				case d.err != nil:
					services.remove(d.key)
					log.Warn("service upstream unreachable", "service", c.binding.id, "err", d.err)
				case d.key.s.StreamInfo(d.key.id).Done:
					services.remove(d.key) // the client reset it, or the session ended
					d.conn.Close()
					continue
				case refuse != "":
					services.remove(d.key)
					d.conn.Close()
					log.Debug("service connection refused after its dial", "service", c.binding.id, "reason", refuse)
					d.key.s.StreamReset(now, d.key.id, refuseCode)
					continue
				}
			}
			switch {
			case d.err != nil:
				d.key.s.StreamReset(now, d.key.id, wire.CodeConnectFailed)
			case d.key.s.State() != session.StateActive:
				d.conn.Close()
			default:
				conn, ok := d.conn.(halfCloser)
				if !ok {
					d.conn.Close()
					d.key.s.StreamReset(now, d.key.id, wire.CodeConnectFailed)
					break
				}
				abort := conn.Close
				switch c := d.conn.(type) {
				case *net.TCPConn:
					abort = func() error { abortTCP(c)(); return nil }
				case interface{ Abort() }:
					abort = func() error { c.Abort(); return nil }
				}
				b := newBridge(d.key.id, d.key.s, conn, func() { abort() })
				bridges[d.key] = b
				b.forget = func() { delete(bridges, d.key); services.remove(d.key) }
				b.start(ctx, bridgeEvents)
				b.service(now)
			}
			if bridges[d.key] == nil {
				services.remove(d.key) // not bridged: nothing left to recheck
			}
		case e := <-bridgeEvents:
			e.b.handle(time.Now(), e)
		case msg := <-replies:
			res.deliver(time.Now(), msg)
		case <-cfg.Gateway.Revocations():
			now := time.Now()
			for _, rv := range cfg.Gateway.TakeRevocations() {
				addr := netip.AddrFrom4(rv.Session.Config().IPv4)
				log.Warn("session revoked", "address", addr, "account", cfg.Gateway.AccountName(addr),
					"device", cfg.Gateway.DeviceName(addr), "reason", rv.Err)
				r.Revoke(now, rv.Session, rv.Code, rv.Err)
			}
		case <-cfg.Gateway.ServicesChanged():
			now := time.Now()
			revokeServices(now)
			reannounce(now)
		case <-recheck.C:
			if len(services.m) > 0 {
				revokeServices(time.Now())
			}
			if prov != nil {
				prov.sweep()
			}
		case <-resolverSweep:
			res.sweep(time.Now())
		case <-refusalTicker.C:
			var tls stream.Refusals
			if refusers != nil {
				tls = refusers.Refusals()
			}
			attempts.refusals(r.Stats(), tls)
		case <-status:
			now := time.Now()
			for _, s := range r.LiveSessions() {
				lease := netip.AddrFrom4(s.Config().IPv4)
				account := cfg.Gateway.AccountName(lease)
				for _, p := range s.Paths(now) {
					log.Info("path", "session", lease, "account", account, "id", p.ID, "downlink", p.Primary, "healthy", p.Healthy,
						"flows", p.Flows, "srtt", p.SRTT.Round(100*time.Microsecond), "loss", fmt.Sprintf("%.3f", p.Loss),
						"stream_mbit", fmt.Sprintf("%.2f", p.StreamRate*8/1e6), "stream_inflight", p.StreamInflight,
						"stream_backoffs", fmt.Sprintf("delay=%d loss=%d idle=%d", p.StreamBackoffsDelay, p.StreamBackoffsLoss, p.StreamBackoffsIdle),
						"stalls", p.StreamStalls)
				}
			}
		case <-timer.C:
			r.Tick(time.Now())
		}
	}
}

// openService admits a client's stream to the service subnet against
// the registry and dials the service's upstream, or resets it. Every
// refusal of admission is UNAUTHORIZED, so unknown and unauthorized
// endpoints look alike to the client (§4); the reason is logged. Every
// dial has its own context, canceled when the stream is dropped; its
// result always comes back on dials, to settle its entry.
func openService(ctx context.Context, cfg RelayConfig, e session.StreamOpened, services *serviceTable, limits serviceLimits,
	dial func(context.Context, string) (net.Conn, error), prov *providers, dials chan<- dialResult, log *slog.Logger) {
	now := time.Now()
	lease := netip.AddrFrom4(e.Session.Config().IPv4)
	if e.Session.StreamInfo(e.ID).Done {
		return // reset before it was processed
	}
	x, err := cfg.Gateway.AuthorizeService(e.Session, e.Dst)
	if err != nil {
		log.Debug("service connection refused", "dst", e.Dst, "address", lease, "account", cfg.Gateway.AccountName(lease),
			"device", cfg.Gateway.DeviceName(lease), "reason", err)
		e.Session.StreamReset(now, e.ID, wire.CodeUnauthorized)
		return
	}
	capacity := func(limit string) {
		log.Warn("service connection refused: at capacity", "limit", limit, "service", x.ID, "address", lease,
			"account", cfg.Gateway.AccountName(lease), "device", cfg.Gateway.DeviceName(lease))
		e.Session.StreamReset(now, e.ID, wire.CodeCapacity)
	}
	connect := func(ctx context.Context) (net.Conn, error) { return dial(ctx, x.Target) }
	var provider netip.AddrPort
	var st *providerStack
	if x.Provider != accounts.ProviderRelay {
		// A device's service (§6): its port at the tunnel address of the
		// device's live session, connected from the relay's stack for that
		// session. Offline without one, without a provider (detached), or
		// with a label from before phase 4.
		var offline string
		port, err := devicePort(x)
		ps := cfg.Gateway.ProviderSession(x.Device)
		switch {
		case x.Provider != accounts.ProviderDevice:
			offline = "no provider"
		case err != nil:
			offline = err.Error()
		case prov == nil:
			offline = "the tunnel network has no provider source address (smaller than /29)"
		case ps == nil:
			offline = "its device has no session"
		}
		if offline != "" {
			log.Debug("service connection refused: the service is offline", "service", x.ID, "name", x.Name, "reason", offline,
				"address", lease, "account", cfg.Gateway.AccountName(lease), "device", cfg.Gateway.DeviceName(lease))
			e.Session.StreamReset(now, e.ID, wire.CodeConnectFailed)
			return
		}
		if limit := services.full(e.Session, x.ID, x.Device, limits); limit != "" {
			capacity(limit)
			return
		}
		if st, err = prov.get(ps, netip.AddrFrom4(ps.Config().IPv4)); err != nil {
			log.Warn("service connection refused: no provider stack", "service", x.ID, "err", err)
			e.Session.StreamReset(now, e.ID, wire.CodeConnectFailed)
			return
		}
		provider = netip.AddrPortFrom(st.lease, port)
		connect = func(ctx context.Context) (net.Conn, error) {
			if hook := testHookProviderDial.Load(); hook != nil {
				(*hook)()
			}
			ctx, cancel := context.WithTimeout(ctx, DialTimeout)
			defer cancel()
			// Once the session's stack is retired, this sends nothing.
			c, err := st.d.Dial(ctx, provider)
			if err != nil {
				return nil, err // not a nil *Conn in an interface
			}
			return c, nil
		}
	} else if limit := services.full(e.Session, x.ID, accounts.ID{}, limits); limit != "" {
		capacity(limit)
		return
	}
	k := streamKey{e.Session, e.ID}
	b := serviceBinding{dst: e.Dst, id: x.ID, gen: x.Gen}
	dctx, cancel := context.WithCancel(ctx)
	c := &serviceConn{binding: b, dialing: true, cancel: cancel, provider: st}
	if st != nil {
		c.device = x.Device
	}
	services.add(k, c)
	attrs := []any{"service", x.ID, "name", x.Name, "dst", e.Dst, "address", lease,
		"account", cfg.Gateway.AccountName(lease), "device", cfg.Gateway.DeviceName(lease)}
	if provider.IsValid() {
		attrs = append(attrs, "provider", provider)
	}
	log.Info("service connection", attrs...)
	go func() {
		conn, err := connect(dctx)
		select {
		case dials <- dialResult{key: k, conn: conn, err: err, service: &b}:
		case <-ctx.Done():
			if conn != nil {
				conn.Close()
			}
		}
	}()
}

// startDiagnostics stores a client's diagnostics upload, or refuses it.
func startDiagnostics(ctx context.Context, cfg RelayConfig, e session.StreamOpened, bridges map[streamKey]*bridge,
	events chan bridgeEvent, log *slog.Logger) {
	now := time.Now()
	lease := netip.AddrFrom4(e.Session.Config().IPv4)
	account := cfg.Gateway.AccountName(lease)
	if cfg.Diagnostics == nil {
		e.Session.StreamReset(now, e.ID, wire.CodeUnsupported)
		return
	}
	conn, err := cfg.Diagnostics.Create(account, lease.String(), now)
	if err != nil {
		log.Warn("diagnostics refused", "account", account, "address", lease, "err", err)
		e.Session.StreamReset(now, e.ID, wire.CodeCapacity)
		return
	}
	k := streamKey{e.Session, e.ID}
	b := newBridge(e.ID, e.Session, conn, func() { conn.Close() })
	bridges[k] = b
	b.forget = func() {
		delete(bridges, k)
		switch {
		case conn.Kept():
			log.Info("diagnostics received", "account", account, "address", lease, "bytes", conn.Size(), "file", conn.Name())
		case conn.Expired():
			log.Warn("diagnostics abandoned: the upload stalled or ran too long", "account", account, "address", lease,
				"bytes", conn.Size())
		}
	}
	b.start(ctx, events)
	b.service(now)
}
