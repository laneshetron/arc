package accounts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// seedV2 writes a version-2 store with account alexei and devices named
// names, created a second apart, and returns it.
func seedV2(t *testing.T, names ...string) FileStore {
	t.Helper()
	st := &State{}
	AddAccount(st, "alexei", false, MaxDevicesLimit)
	for i, n := range names {
		if _, _, err := AddToken(st, "alexei", n, t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	store := FileStore{Path: filepath.Join(t.TempDir(), "accounts")}
	if _, err := store.Put(context.Background(), st.Marshal(), ""); err != nil {
		t.Fatal(err)
	}
	return store
}

// TestAcquireUpgrades: a relay's writer binds a version-2 store to its
// network in the acquisition's own write, and applies the bound state
// before it serves; the next acquisition, by any relay of that network,
// finds the same addresses.
func TestAcquireUpgrades(t *testing.T) {
	ctx := context.Background()
	store := seedV2(t, "laptop", "desktop")
	c := &clock{t: t0}
	w := newWriter(t, store, "a", c)
	w.Network = net24
	var applied *State
	w.OnState = func(st *State) {
		if w.Serving() {
			t.Error("serving before the upgraded state was applied")
		}
		applied = st
	}
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	if applied == nil || applied.Network != net24 || !w.Serving() {
		t.Fatalf("applied %v, serving %v", applied, w.Serving())
	}
	data := mustGet(t, store)
	if !bytes.HasPrefix(data, []byte("# arc-accounts 4 ")) || !bytes.Contains(data, []byte("addr=10.77.0.2")) || !bytes.Contains(data, []byte("addr=10.77.0.3")) {
		t.Fatalf("store after acquiring:\n%s", data)
	}
	if err := w.Release(ctx); err != nil {
		t.Fatal(err)
	}
	w2 := newWriter(t, store, "b", c)
	w2.Network = net24
	if err := w2.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	for _, d := range w.State().Devices {
		if got := w2.State().DeviceByID(d.ID); got == nil || got.Addr != d.Addr {
			t.Errorf("%s: %v after failover, was %v", d.Name, got, d.Addr)
		}
	}
	// Operator commands, which know no network, keep the binding.
	w2.Release(ctx)
	cli := newWriter(t, store, "cli-host", c)
	if err := cli.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cli.Commit(ctx, func(s *State) error { _, _, err := AddToken(s, "alexei", "phone", t0); return err }); err != nil {
		t.Fatal(err)
	}
	if d := cli.State().device(cli.State().AccountByName("alexei").ID, "phone"); d == nil || d.Addr != ip("10.77.0.4") {
		t.Errorf("phone %+v", d)
	}
}

// TestAcquireRefusesNetwork: a store bound to another network, or one
// the network can't hold, is refused before the lease is taken, and the
// store is unchanged.
func TestAcquireRefusesNetwork(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		network netip.Prefix
		bound   bool
		want    error
	}{
		"mismatch": {netip.MustParsePrefix("10.88.0.1/24"), true, ErrNetworkMismatch},
		"capacity": {netip.MustParsePrefix("10.77.0.1/30"), false, ErrNetworkFull},
	} {
		store := seedV2(t, "laptop", "desktop")
		if tc.bound {
			w := newWriter(t, store, "a", &clock{t: t0})
			w.Network = net24
			if err := w.Acquire(ctx); err != nil {
				t.Fatal(err)
			}
			w.Release(ctx)
		}
		before := mustGet(t, store)
		w := newWriter(t, store, "b", &clock{t: t0})
		w.Network = tc.network
		if err := w.Acquire(ctx); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if w.Serving() || !bytes.Equal(mustGet(t, store), before) {
			t.Errorf("%s: serving %v, store changed", name, w.Serving())
		}
	}
}

// blindAfterStore fails its reads once gets have been made, and may lose
// its writes.
type blindAfterStore struct {
	Store
	gets  int
	drop  bool // writes are lost
	reset bool // writes are made but report failure
}

func (s *blindAfterStore) Get(ctx context.Context) ([]byte, string, error) {
	if s.gets == 0 {
		return nil, "", errors.New("store unreachable")
	}
	s.gets--
	return s.Store.Get(ctx)
}

func (s *blindAfterStore) Put(ctx context.Context, data []byte, ifMatch string) (string, error) {
	if s.drop {
		return "", errors.New("connection reset")
	}
	v, err := s.Store.Put(ctx, data, ifMatch)
	if err == nil && s.reset {
		return "", errors.New("connection reset")
	}
	return v, err
}

// TestIndeterminateUpgrade: an acquisition whose upgrading write is not
// confirmed admits no one until it is known; then it is adopted if made,
// or the next acquisition upgrades afresh to the same addresses.
func TestIndeterminateUpgrade(t *testing.T) {
	ctx := context.Background()
	for _, made := range []bool{true, false} {
		file := seedV2(t, "laptop", "desktop")
		store := &blindAfterStore{Store: file, gets: 1, reset: made, drop: !made}
		w := newWriter(t, store, "a", &clock{t: t0})
		w.Network = net24
		applied := 0
		w.OnState = func(st *State) {
			if st.Network != net24 {
				t.Error("applied an unbound state")
			}
			applied++
		}
		if err := w.Acquire(ctx); !errors.Is(err, ErrIndeterminate) && !errors.Is(err, ErrUnavailable) {
			t.Fatalf("made %v: %v", made, err)
		}
		if w.Serving() || applied != 0 {
			t.Fatalf("made %v: serving %v, applied %d before the write was known", made, w.Serving(), applied)
		}
		store.gets, store.reset, store.drop = 100, false, false
		if err := w.Acquire(ctx); err != nil {
			t.Fatalf("made %v: %v", made, err)
		}
		if !w.Serving() || applied != 1 {
			t.Fatalf("made %v: serving %v, applied %d", made, w.Serving(), applied)
		}
		laptop := w.State().device(w.State().AccountByName("alexei").ID, "laptop")
		if laptop.Addr != ip("10.77.0.2") {
			t.Errorf("made %v: laptop at %v", made, laptop.Addr)
		}
	}
}

// TestHolderBounded: a holder the header can't carry is refused.
func TestHolderBounded(t *testing.T) {
	store := seedV2(t)
	for _, h := range []string{strings.Repeat("h", MaxHolderLen+1), "a b", "a,b"} {
		w := newWriter(t, store, h, &clock{t: t0})
		if err := w.Acquire(context.Background()); err == nil {
			t.Errorf("acquired as %q", h)
		}
	}
	w := newWriter(t, store, strings.Repeat("h", MaxHolderLen), &clock{t: t0})
	if err := w.Acquire(context.Background()); err != nil {
		t.Error(err)
	}
}

// TestCentralRoom: the writer keeps room to revoke whatever change makes
// the store grow, operation or not, but lets a revocation or reclamation
// spend it, even in a store already short of room.
func TestCentralRoom(t *testing.T) {
	defer func(old int) { maxStateSize = old }(maxStateSize)
	ctx := context.Background()
	store := seedV2(t, "laptop", "desktop", "phone")
	c := &clock{t: t0}
	w := newWriter(t, store, "a", c)
	w.Network = net24
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	setRoom(t, w.State(), 100)
	// A change that adds a device without going through an operation.
	raw := func(s *State) error {
		a := s.AccountByName("alexei")
		d := &Device{ID: NewID(), Account: a.ID, Name: "raw", TokenHash: [32]byte{9}, Created: t0}
		if err := s.assign(d); err != nil {
			return err
		}
		s.Devices = append(s.Devices, d)
		return nil
	}
	if err := w.Commit(ctx, raw); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("direct addition: %v", err)
	}
	// Short of room already, as a store from before this check may be:
	// revocation and reclamation go ahead, additions don't.
	setRoom(t, w.State(), -2000)
	if err := w.Commit(ctx, func(s *State) error { _, _, err := AddToken(s, "alexei", "tablet", t0); return err }); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("add-token in a short store: %v", err)
	}
	if err := w.Commit(ctx, func(s *State) error { _, err := Revoke(s, "alexei/laptop", t0, false); return err }); err != nil {
		t.Fatalf("revoke in a short store: %v", err)
	}
	addr := w.State().Reserved[0].Addr
	if err := w.Commit(ctx, func(s *State) error { _, err := Reclaim(s, "address", addr.String(), "a", true, t0); return err }); err != nil {
		t.Fatalf("reclaim in a short store: %v", err)
	}
	// Renewals go ahead whatever the room: they change nothing else.
	w.mu.Lock()
	err := w.renewLocked(ctx)
	w.mu.Unlock()
	if err != nil {
		t.Fatalf("renewal in a short store: %v", err)
	}
}

// TestReclaimRecoversCapacity: once reservations fill the store, reclaiming
// some makes room to admit devices again, while the room to revoke every
// enrolled device is kept throughout.
func TestReclaimRecoversCapacity(t *testing.T) {
	defer func(old int) { maxStateSize = old }(maxStateSize)
	maxStateSize = 72 << 10
	st := &State{Network: netip.MustParsePrefix("10.77.0.1/16")} // more addresses than room
	AddAccount(st, "alexei", false, MaxDevicesLimit)
	now := t0
	n := 0
	for ; ; n++ {
		// As a transaction: a refused change is dropped.
		try := st.Clone()
		_, _, err := AddToken(try, "alexei", fmt.Sprintf("device-%d", n), now)
		if errors.Is(err, ErrStoreFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		st = try
		// Enroll and revoke, as churn does: the tombstones expire, the
		// reservations stay.
		cur := st.Clone()
		if _, err := Revoke(st, fmt.Sprintf("alexei/device-%d", n), now, false); err != nil {
			t.Fatal(err)
		}
		if err := CheckGrowth(cur, st); err != nil {
			t.Fatalf("revocation refused: %v", err)
		}
		now = now.Add(2 * TombstoneLife)
		st.Prune(now)
	}
	if n < 10 || len(st.Revoked) != 0 || len(st.Reserved) != n {
		t.Fatalf("%d admitted, %d tombstones, %d reservations", n, len(st.Revoked), len(st.Reserved))
	}
	// Reclaim a few endpoints, each in full.
	for _, r := range append([]*Reservation(nil), st.Reserved[:3]...) {
		cur := st.Clone()
		if _, err := Reclaim(st, "address", r.Addr.String(), "op", true, now); err != nil {
			t.Fatal(err)
		}
		if _, err := Reclaim(st, "name", r.Host, "op", true, now); err != nil {
			t.Fatal(err)
		}
		if err := CheckGrowth(cur, st); err != nil {
			t.Fatalf("reclamation refused: %v", err)
		}
	}
	if _, _, err := AddToken(st, "alexei", "after", now); err != nil {
		t.Fatalf("after reclaiming: %v", err)
	}
	if err := st.CheckRoom(); err != nil {
		t.Fatal(err)
	}
	// The room kept for revocation holds: revoking it fits the limit.
	if _, err := Revoke(st, "alexei/after", now, false); err != nil || len(st.Marshal()) > maxStateSize {
		t.Fatalf("revoking: %v, %d bytes", err, len(st.Marshal()))
	}
}
