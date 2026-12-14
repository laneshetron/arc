package engine

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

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

	// PrivateDNS runs the private resolver (service-publication.md §5.3)
	// at wire.TunnelResolver of the tunnel network: names under
	// wire.PrivateZone for the session's account's devices, others
	// forwarded to DNSUpstream, or refused without one.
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
}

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
	bridges := map[streamKey]*bridge{}
	// dials is unbuffered: a dialed connection changes hands only to a
	// running loop, which bridges or closes it. Once RunRelay returns
	// (ctx is canceled on every return), no send can proceed and the
	// dialing goroutine closes its connection itself.
	bridgeEvents, dials := make(chan bridgeEvent, 64), make(chan dialResult)
	defer func() {
		for _, b := range bridges {
			b.finish(true)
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
				if cfg.Session.NoStreams || !allow(e.Session, e.Dst) {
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
				}
			}
		}
		answered := false
		for s, p, ok := r.PollIP(); ok; s, p, ok = r.PollIP() {
			if testHookRelayIP != nil {
				testHookRelayIP(p)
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
		case d := <-dials:
			now := time.Now()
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
				if tc, ok := d.conn.(*net.TCPConn); ok {
					abort = func() error { abortTCP(tc)(); return nil }
				}
				b := newBridge(d.key.id, d.key.s, conn, func() { abort() })
				bridges[d.key] = b
				b.forget = func() { delete(bridges, d.key) }
				b.start(ctx, bridgeEvents)
				b.service(now)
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
