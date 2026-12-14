package gateway

import (
	"net/netip"
	"testing"

	"github.com/laneshetron/arc/internal/session"
)

// TestAllowResolver: a session uses its resolver only while its lease is
// live and bound to it: not before Bind (or after a refused one), not
// for another session at the address, not once revoked or released, and
// regardless of the gate.
func TestAllowResolver(t *testing.T) {
	closed := false
	g, err := New(Config{Network: netip.MustParsePrefix("10.77.0.1/16"), TunMTU: 1280, Gate: func() bool { return !closed }})
	if err != nil {
		t.Fatal(err)
	}
	s := &session.RelaySession{} // its lease is the zero address
	addr := netip.AddrFrom4(s.Config().IPv4)
	g.leased[addr] = lease{}
	if g.AllowResolver(s) {
		t.Error("admitted before Bind")
	}
	if !g.Bind(s) || !g.AllowResolver(s) {
		t.Fatal("bound session refused")
	}
	if g.AllowResolver(&session.RelaySession{}) {
		t.Error("admitted a session the lease is not bound to")
	}
	closed = true
	if !g.AllowResolver(s) {
		t.Error("a closed gate refused an admitted session's resolver")
	}
	l := g.leased[addr]
	l.revoked = true
	g.leased[addr] = l
	if g.AllowResolver(s) {
		t.Error("admitted on a revoked lease")
	}
	if g.Bind(s) {
		t.Error("bound a revoked lease")
	}
	l.revoked = false
	g.leased[addr] = l
	g.Release(s)
	if g.AllowResolver(s) {
		t.Error("admitted after release")
	}
}
