package accounts

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var net24 = netip.MustParsePrefix("10.77.0.1/24")

// v4 returns a store bound to net24 with account alexei.
func v4(t *testing.T) *State {
	t.Helper()
	st := &State{Network: net24}
	if _, err := AddAccount(st, "alexei", false, MaxDevicesLimit); err != nil {
		t.Fatal(err)
	}
	return st
}

var tokens int

// enroll redeems a fresh invite of account as a device proposing name.
func enroll(t *testing.T, st *State, account, name string, now time.Time) (*Device, error) {
	t.Helper()
	i, secret, err := AddInvite(st, account, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	tokens++
	tok := []byte(fmt.Sprintf("token-%040d", tokens))
	return Redeem(st, i.ID, secret[:], tok, bytes.Repeat([]byte{byte(tokens)}, 32), name, now)
}

func mustEnroll(t *testing.T, st *State, account, name string, now time.Time) *Device {
	t.Helper()
	d, err := enroll(t, st, account, name, now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestAddressRecordsRoundTrip(t *testing.T) {
	st := v4(t)
	laptop := mustEnroll(t, st, "alexei", "laptop", t0)
	mustEnroll(t, st, "alexei", "desktop", t0)
	st.Reserved = []*Reservation{
		{ID: NewID(), Account: NewID(), Addr: ip("10.77.0.9"), Host: "old.alexei", Since: t0, Why: ReservedRevoked},
		{ID: NewID(), Account: NewID(), Addr: ip("10.77.0.10"), Since: t0, Why: ReservedRotated},
		{ID: NewID(), Account: NewID(), Host: "gone.bob", Since: t0, Why: ReservedRemoved},
	}
	st.Reclaimed = []*Reclamation{{ID: NewID(), Addr: ip("10.77.0.11"), By: "relay-1", At: t0}, {ID: NewID(), Host: "x.y", By: "cli-h", At: t0}}
	data := st.Marshal()
	if !bytes.HasPrefix(data, []byte("# arc-accounts 4 generation=0 network=10.77.0.1/24 lease=-\n")) {
		t.Fatalf("header:\n%s", data)
	}
	got, err := Parse(data, t0)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if again := got.Marshal(); !bytes.Equal(again, data) {
		t.Errorf("round trip changed it:\n%s\n---\n%s", data, again)
	}
	if got.Network != net24 || got.DeviceByID(laptop.ID).Addr != ip("10.77.0.2") || len(got.Reserved) != 3 || len(got.Reclaimed) != 2 {
		t.Errorf("parsed %+v", got)
	}
	// A store without a network stays version 2.
	if data := (&State{}).Marshal(); !bytes.HasPrefix(data, []byte("# arc-accounts 2 ")) {
		t.Errorf("v2 header: %s", data)
	}
}

func TestFormatVersions(t *testing.T) {
	for _, bad := range []string{
		"# arc-accounts 3 generation=1 lease=-\n",                        // the unreleased registry
		"# arc-accounts 5 generation=1 lease=-\n",                        // later
		"# arc-accounts 4 generation=1 lease=-\n",                        // no network
		"# arc-accounts 2 generation=1 network=10.77.0.1/24 lease=-\n",   // a network in version 2
		"# arc-accounts 4 generation=1 network=10.77.0.1/30 lease=-\n",   // too small
		"# arc-accounts 4 generation=1 network=10.77.0.255/24 lease=-\n", // the relay is the broadcast address
		"# arc-accounts 4 generation=1 network=fd00::1/64 lease=-\n",     // IPv6
		"# arc-accounts 4 generation=1 network=10.77.0.1/24 lease=-\nreserved 0102030405060708 account=0102030405060709 since=2026-11-15T12:00:00Z why=revoked\n", // reserves nothing
	} {
		if _, err := Parse([]byte(bad), t0); err == nil {
			t.Errorf("parsed %q", bad)
		}
	}
	if _, err := Parse([]byte("# arc-accounts 4 generation=1 network=10.77.0.1/24 lease=-\n"), t0); err != nil {
		t.Error(err)
	}
}

func TestValidateAddresses(t *testing.T) {
	base := func() *State {
		st := &State{Network: net24}
		a := &Account{ID: NewID(), Name: "a", MaxDevices: 4}
		st.Accounts = []*Account{a}
		st.Devices = []*Device{{ID: NewID(), Account: a.ID, Name: "d", TokenHash: [32]byte{1}, Addr: ip("10.77.0.2"), Created: t0}}
		st.Reserved = []*Reservation{{ID: NewID(), Account: a.ID, Addr: ip("10.77.0.3"), Host: "e.a", Since: t0, Why: ReservedRevoked}}
		return st
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*State){
		"no address":           func(s *State) { s.Devices[0].Addr = netip.Addr{} },
		"outside":              func(s *State) { s.Devices[0].Addr = ip("10.78.0.2") },
		"the relay's":          func(s *State) { s.Devices[0].Addr = ip("10.77.0.1") },
		"the network address":  func(s *State) { s.Devices[0].Addr = ip("10.77.0.0") },
		"the resolver's":       func(s *State) { s.Devices[0].Addr = ip("10.77.0.254") },
		"the broadcast":        func(s *State) { s.Devices[0].Addr = ip("10.77.0.255") },
		"reserved and held":    func(s *State) { s.Reserved[0].Addr = s.Devices[0].Addr },
		"reservation enrolled": func(s *State) { s.Reserved[0].ID = s.Devices[0].ID },
		"reserves nothing":     func(s *State) { s.Reserved[0].Addr, s.Reserved[0].Host = netip.Addr{}, "" },
		"unknown reason":       func(s *State) { s.Reserved[0].Why = "bored" },
		"two reservations": func(s *State) {
			s.Reserved = append(s.Reserved, &Reservation{ID: s.Reserved[0].ID, Host: "f.a", Since: t0, Why: ReservedRevoked})
		},
		"held twice": func(s *State) {
			s.Devices = append(s.Devices, &Device{ID: NewID(), Account: s.Accounts[0].ID, Name: "e", TokenHash: [32]byte{2}, Addr: ip("10.77.0.2")})
		},
		"no network, an address":    func(s *State) { s.Network, s.Reserved = netip.Prefix{}, nil },
		"no network, a reservation": func(s *State) { s.Network, s.Devices[0].Addr = netip.Prefix{}, netip.Addr{} },
	} {
		s := base()
		f(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: valid", name)
		}
	}
}

// TestUpgrade: a version-2 store's devices get addresses in order of
// creation, then ID, the same every time; a network too small changes
// nothing.
func TestUpgrade(t *testing.T) {
	st := &State{}
	AddAccount(st, "alexei", false, MaxDevicesLimit)
	a := st.Accounts[0]
	mk := func(name string, created time.Time, id byte) *Device {
		d := &Device{ID: ID{id, 1}, Account: a.ID, Name: name, TokenHash: [32]byte{id}, Created: created}
		st.Devices = append(st.Devices, d)
		return d
	}
	late := mk("late", t0.Add(time.Hour), 1)
	tieB := mk("tie-b", t0, 3)
	tieA := mk("tie-a", t0, 2)
	early := mk("early", t0.Add(-time.Hour), 9)
	v2 := st.Marshal()

	other := st.Clone()
	changed, err := Upgrade(st, net24)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	want := map[*Device]string{early: "10.77.0.2", tieA: "10.77.0.3", tieB: "10.77.0.4", late: "10.77.0.5"}
	for d, w := range want {
		if d.Addr != ip(w) {
			t.Errorf("%s: %v, want %s", d.Name, d.Addr, w)
		}
	}
	if _, err := Upgrade(other, net24); err != nil || !bytes.Equal(other.Marshal(), st.Marshal()) {
		t.Errorf("not deterministic: %v\n%s\n---\n%s", err, other.Marshal(), st.Marshal())
	}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	// Bound, it stays as it is for its own network and refuses another.
	if changed, err := Upgrade(st, net24); changed || err != nil {
		t.Errorf("again: %v %v", changed, err)
	}
	if _, err := Upgrade(st, netip.MustParsePrefix("10.88.0.1/24")); !errors.Is(err, ErrNetworkMismatch) {
		t.Errorf("mismatch: %v", err)
	}

	// A /29 holds four devices: a fifth fails the upgrade, changing nothing.
	small := netip.MustParsePrefix("10.77.0.1/29")
	full, _ := Parse(v2, t0)
	mk2 := &Device{ID: NewID(), Account: a.ID, Name: "fifth", TokenHash: [32]byte{42}, Created: t0}
	full.Devices = append(full.Devices, mk2)
	before := full.Marshal()
	if _, err := Upgrade(full, small); !errors.Is(err, ErrNetworkFull) {
		t.Errorf("capacity: %v", err)
	}
	if !bytes.Equal(full.Marshal(), before) {
		t.Error("a failed upgrade changed the store")
	}
	four, _ := Parse(v2, t0)
	if _, err := Upgrade(four, small); err != nil {
		t.Errorf("four on a /29: %v", err)
	}
}

// TestReservations walks the transitions of persistent-addressing.md
// §6.3.
func TestReservations(t *testing.T) {
	st := v4(t)
	laptop := mustEnroll(t, st, "alexei", "laptop", t0)
	desktop := mustEnroll(t, st, "alexei", "desktop", t0)
	if laptop.Addr != ip("10.77.0.2") || desktop.Addr != ip("10.77.0.3") {
		t.Fatalf("assigned %v %v", laptop.Addr, desktop.Addr)
	}

	// Revoked by the operator: the endpoint stays reserved, and neither
	// half is given to the next device.
	if _, err := Revoke(st, "alexei/laptop", t0, false); err != nil {
		t.Fatal(err)
	}
	r := st.reservation(laptop.ID)
	if r == nil || r.Addr != laptop.Addr || r.Host != "laptop.alexei" || r.Why != ReservedRevoked {
		t.Fatalf("reservation %+v", r)
	}
	next := mustEnroll(t, st, "alexei", "laptop", t0)
	if next.Name != "laptop-2" || next.Addr != ip("10.77.0.4") {
		t.Errorf("next device: %s %v", next.Name, next.Addr)
	}
	if _, _, err := AddToken(st, "alexei", "Laptop", t0); err == nil {
		t.Error("add-token took a reserved name")
	}
	// Pruning the credential tombstone leaves the reservation.
	st.Prune(t0.Add(2 * TombstoneLife))
	if len(st.Revoked) != 0 || st.reservation(laptop.ID) == nil {
		t.Errorf("after pruning: %d tombstones, reservation %v", len(st.Revoked), st.reservation(laptop.ID))
	}

	// Rotation reserves every device.
	if _, err := Rotate(st, "alexei", t0); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*Device{desktop, next} {
		if r := st.reservation(d.ID); r == nil || r.Why != ReservedRotated || r.Addr != d.Addr {
			t.Errorf("%s after rotation: %+v", d.Name, r)
		}
	}
	if d := mustEnroll(t, st, "alexei", "desktop", t0); d.Name != "desktop-2" || d.Addr != ip("10.77.0.5") {
		t.Errorf("after rotation: %s %v", d.Name, d.Addr)
	}

	// Removing the account reserves its devices' names under its name, so
	// a new account of that name doesn't get them.
	if _, err := RemoveAccount(st, "alexei", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := AddAccount(st, "alexei", false, MaxDevicesLimit); err != nil {
		t.Fatal(err)
	}
	if d := mustEnroll(t, st, "alexei", "desktop", t0); d.Name != "desktop-3" || d.Addr != ip("10.77.0.6") {
		t.Errorf("recreated account: %s %v", d.Name, d.Addr)
	}
	if n := len(st.Reserved); n != 4 {
		t.Errorf("%d reservations, want 4", n)
	}
	active, reserved, available := st.AddressUse()
	if active != 1 || reserved != 4 || available != 252-5 {
		t.Errorf("use %d %d %d", active, reserved, available)
	}
	if back, err := Parse(st.Marshal(), t0); err != nil || len(back.Reserved) != 4 {
		t.Errorf("reparsed: %v", err)
	}
}

// TestRestoreEndpoint: a device revoked by a device and restored gets its
// own address and name back, unless the operator reclaimed either.
func TestRestoreEndpoint(t *testing.T) {
	later := t0.Add(2 * CoolingOff)
	setup := func() (*State, *Device) {
		st := v4(t)
		admin := mustEnroll(t, st, "alexei", "admin", t0)
		phone := mustEnroll(t, st, "alexei", "phone", t0)
		if _, err := RevokeByDevice(st, admin.ID, NewID(), phone.ID, false, later); err != nil {
			t.Fatal(err)
		}
		return st, phone
	}

	st, phone := setup()
	mustEnroll(t, st, "alexei", "tablet", later) // takes the next address, not phone's
	if _, err := Restore(st, "alexei/phone", later); err != nil {
		t.Fatal(err)
	}
	back := st.DeviceByID(phone.ID)
	if back == nil || back.Addr != phone.Addr || back.Name != "phone" || st.reservation(phone.ID) != nil {
		t.Errorf("restored %+v, reservation %v", back, st.reservation(phone.ID))
	}

	for _, what := range []string{"address", "name"} {
		st, phone := setup()
		value := map[string]string{"address": phone.Addr.String(), "name": "phone.alexei"}[what]
		out, err := Reclaim(st, what, value, "cli-test", false, later)
		if err != nil || !strings.Contains(out, "would reclaim") || st.reservation(phone.ID) == nil || len(st.Reclaimed) != 0 {
			t.Fatalf("%s dry run: %q %v", what, out, err)
		}
		if _, err := Reclaim(st, what, value, "cli-test", true, later); err != nil {
			t.Fatal(err)
		}
		if len(st.Reclaimed) != 1 || st.Reclaimed[0].By != "cli-test" || st.Reclaimed[0].ID != phone.ID {
			t.Errorf("%s audit %+v", what, st.Reclaimed)
		}
		if _, err := Restore(st, "alexei/phone", later); err == nil || !strings.Contains(err.Error(), "reclaimed") {
			t.Errorf("restore after reclaiming the %s: %v", what, err)
		}
	}

	// Reclaiming both halves drops the reservation, and the address goes
	// to the next device that needs one.
	st, phone = setup()
	Reclaim(st, "address", phone.Addr.String(), "op", true, later)
	Reclaim(st, "name", "Phone.Alexei", "op", true, later)
	if st.reservation(phone.ID) != nil || len(st.Reclaimed) != 2 {
		t.Fatalf("reservations %v, reclaimed %d", st.Reserved, len(st.Reclaimed))
	}
	if d := mustEnroll(t, st, "alexei", "phone", later); d.Name != "phone" || d.Addr != phone.Addr {
		t.Errorf("after reclaiming: %s %v", d.Name, d.Addr)
	}
	if _, err := Reclaim(st, "address", phone.Addr.String(), "op", true, later); err == nil {
		t.Error("reclaimed an assigned address")
	}
	if _, err := Reclaim(st, "address", "10.77.0.200", "op", true, later); err == nil {
		t.Error("reclaimed an address nobody reserved")
	}
}

// TestRestoreRevokedBeforeUpgrade: a device revoked while the store had
// no network has no reservation; restored, it gets a fresh address.
func TestRestoreRevokedBeforeUpgrade(t *testing.T) {
	later := t0.Add(2 * CoolingOff)
	st := &State{}
	AddAccount(st, "alexei", false, MaxDevicesLimit)
	admin := mustEnroll(t, st, "alexei", "admin", t0)
	phone := mustEnroll(t, st, "alexei", "phone", t0)
	if _, err := RevokeByDevice(st, admin.ID, NewID(), phone.ID, false, later); err != nil {
		t.Fatal(err)
	}
	if _, err := Upgrade(st, net24); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(st, "alexei/phone", later); err != nil {
		t.Fatal(err)
	}
	if d := st.DeviceByID(phone.ID); d == nil || d.Addr != ip("10.77.0.3") {
		t.Errorf("restored %+v", d)
	}
}

// TestCanonicalNames: names that differ only in case are one host name,
// with or without a network.
func TestCanonicalNames(t *testing.T) {
	for _, network := range []netip.Prefix{{}, net24} {
		st := &State{Network: network}
		AddAccount(st, "alexei", false, MaxDevicesLimit)
		mustEnroll(t, st, "alexei", "desktop", t0)
		if d := mustEnroll(t, st, "alexei", "Desktop", t0); d.Name != "Desktop-2" {
			t.Errorf("network %v: %s", network, d.Name)
		}
		// A name that isn't a host name only clashes exactly.
		mustEnroll(t, st, "alexei", "my_box", t0)
		if d := mustEnroll(t, st, "alexei", "My_box", t0); d.Name != "My_box" {
			t.Errorf("network %v: %s", network, d.Name)
		}
	}
}

// TestNetworkFull: a device the network has no address for is refused.
func TestNetworkFull(t *testing.T) {
	st := &State{Network: netip.MustParsePrefix("10.77.0.1/29")}
	AddAccount(st, "alexei", false, MaxDevicesLimit)
	for i := range 4 {
		mustEnroll(t, st, "alexei", fmt.Sprintf("d%d", i), t0)
	}
	if _, err := enroll(t, st, "alexei", "d4", t0); !errors.Is(err, ErrNetworkFull) {
		t.Errorf("enroll: %v", err)
	}
	if _, _, err := AddToken(st, "alexei", "d5", t0); !errors.Is(err, ErrNetworkFull) {
		t.Errorf("add-token: %v", err)
	}
}
