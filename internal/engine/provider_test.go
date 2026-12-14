package engine

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/session"
)

// fakeProviderGW holds the sessions in held.
type fakeProviderGW struct {
	mu   sync.Mutex
	held map[*session.RelaySession]bool
}

func (g *fakeProviderGW) Holds(s *session.RelaySession) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.held[s]
}

func (g *fakeProviderGW) set(s *session.RelaySession, held bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held[s] = held
}

// sent records what providers sent, by session.
type sent struct {
	mu sync.Mutex
	n  map[*session.RelaySession]int
}

func (r *sent) send(_ time.Time, s *session.RelaySession, _ []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n[s]++
}

func (r *sent) count(s *session.RelaySession) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n[s]
}

// TestProviderOutputOwnership: a provider stack's packets reach its own
// session, only while it holds its lease. Once the session is gone and
// its address is another's, nothing of the old stack reaches the new
// holder: not packets read from it but not yet dispatched, not packets
// still in it, and no dial after its retirement.
func TestProviderOutputOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	gw := &fakeProviderGW{held: map[*session.RelaySession]bool{}}
	rec := &sent{n: map[*session.RelaySession]int{}}
	src, lease := netip.MustParseAddr("10.77.0.254"), netip.MustParseAddr("10.77.0.9")
	p := newProviders(ctx, src, 1280, gw)
	p.send = rec.send
	defer p.close()

	old, next := &session.RelaySession{}, &session.RelaySession{}
	gw.set(old, true)
	st, err := p.get(old, lease)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := p.get(old, lease); again != st {
		t.Fatal("a session got a second stack")
	}
	dial := func(st *providerStack) chan error {
		done := make(chan error, 1)
		go func() {
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			_, err := st.d.Dial(dctx, netip.AddrPortFrom(lease, 22))
			done <- err
		}()
		return done
	}
	// A live stack's SYN goes to its session.
	dial(st)
	o := <-p.out
	p.deliver(time.Now(), o)
	if rec.count(old) == 0 {
		t.Fatal("a live stack's packets were not sent")
	}

	// A packet read from the stack, then the session is gone and the
	// address another's before it is dispatched: dropped.
	pending := <-p.out // the SYN's retransmission
	gw.set(old, false)
	p.retire(old)
	gw.set(next, true)
	if _, err := p.get(next, lease); err != nil {
		t.Fatal(err)
	}
	before := rec.count(old)
	p.deliver(time.Now(), pending)
	// And whatever the retired stack still had queued.
	for drained := false; !drained; {
		select {
		case o := <-p.out:
			if o.st == st {
				p.deliver(time.Now(), o)
			}
		case <-time.After(200 * time.Millisecond):
			drained = true
		}
	}
	if rec.count(next) != 0 || rec.count(old) != before {
		t.Errorf("a retired stack's packets were sent: %d to the new holder, %d more to the old", rec.count(next), rec.count(old)-before)
	}
	// A dial after retirement starts nothing.
	if err := <-dial(st); err == nil {
		t.Error("a retired stack dialed")
	}

	// A stack whose session lost its lease, not yet retired: its output
	// is held back too.
	cur := p.m[next]
	dial(cur)
	o = <-p.out
	gw.set(next, false)
	p.deliver(time.Now(), o)
	if rec.count(next) != 0 {
		t.Error("a stack whose session lost its lease sent")
	}
	// And a packet for another address than the stack's session never
	// goes to it.
	gw.set(next, true)
	other := append([]byte(nil), o.pkts[0]...)
	copy(other[16:20], []byte{10, 77, 0, 10})
	p.deliver(time.Now(), providerOutput{cur, [][]byte{other}})
	if rec.count(next) != 0 {
		t.Error("a packet for another address was sent")
	}

	// Idle stacks retire after a sweep with nothing on them, and one
	// more.
	p.sweep()
	if p.m[next] == nil {
		t.Fatal("retired at the first idle sweep")
	}
	p.sweep()
	if p.m[next] != nil {
		t.Error("an idle stack was kept")
	}
}

// tcpSegment builds an IPv4 TCP segment from src to dst with flags.
func tcpSegment(src, dst netip.Addr, flags byte) []byte {
	pkt := make([]byte, 40)
	pkt[0], pkt[8], pkt[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(pkt[20:22], 22)
	binary.BigEndian.PutUint16(pkt[22:24], 40000)
	pkt[32], pkt[33] = 5<<4, flags
	return pkt
}

// TestProviderIngress: what reaches a provider stack is TCP from its own
// session, while it holds its lease, answering the relay.
func TestProviderIngress(t *testing.T) {
	src, lease := netip.MustParseAddr("10.77.0.254"), netip.MustParseAddr("10.77.0.9")
	ack := tcpSegment(lease, src, 0x10)
	for name, tc := range map[string]struct {
		pkt  []byte
		want bool
	}{
		"ack":            {ack, true},
		"rst":            {tcpSegment(lease, src, 0x04), true},
		"synack":         {tcpSegment(lease, src, 0x12), true},
		"syn":            {tcpSegment(lease, src, 0x02), false},
		"another source": {tcpSegment(netip.MustParseAddr("10.77.0.10"), src, 0x10), false},
		"udp":            {func() []byte { p := append([]byte(nil), ack...); p[9] = 17; return p }(), false},
		"fragment":       {func() []byte { p := append([]byte(nil), ack...); p[6] = 0x20; return p }(), false},
		"later fragment": {func() []byte { p := append([]byte(nil), ack...); p[7] = 1; return p }(), false},
		"df":             {func() []byte { p := append([]byte(nil), ack...); p[6] = 0x40; return p }(), true},
		"short length":   {func() []byte { p := append([]byte(nil), ack...); p[3] = 39; return p }(), false},
		"truncated tcp": {func() []byte {
			p := append([]byte(nil), ack[:30]...)
			binary.BigEndian.PutUint16(p[2:4], 30)
			return p
		}(), false},
		"bad data offset":  {func() []byte { p := append([]byte(nil), ack...); p[32] = 4 << 4; return p }(), false},
		"long data offset": {func() []byte { p := append([]byte(nil), ack...); p[32] = 6 << 4; return p }(), false},
		"bad ihl":          {func() []byte { p := append([]byte(nil), ack...); p[0] = 0x44; return p }(), false},
	} {
		if got := providerTCP(tc.pkt, lease); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gw := &fakeProviderGW{held: map[*session.RelaySession]bool{}}
	p := newProviders(ctx, src, 1280, gw)
	defer p.close()
	s := &session.RelaySession{}
	if p.inject(s, tcpSegment(lease, netip.MustParseAddr("198.51.100.1"), 0x10)) {
		t.Error("took a packet for another address")
	}
	if !p.inject(s, ack) {
		t.Error("a packet to the provider source, for a session with no stack, was not consumed")
	}
	if len(p.m) != 0 {
		t.Error("a device's packet created a stack")
	}
}
