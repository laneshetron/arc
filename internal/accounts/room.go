package accounts

// Room in the serialized store (persistent-addressing.md §6.5). The
// writer refuses a state over maxStateSize, so a revocation that grew the
// store past it would fail, and a credential could not be revoked. Every
// revocation grows the store by a bounded amount: a tombstone and, with a
// network, a reservation, against the device record it removes. So
// every change that adds to the store (a device, an invite, an account,
// a reclamation) must leave room to revoke every device then enrolled;
// revocations, rotations and account removals may use that room.

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// ErrStoreFull refuses a change that would leave too little room in the
// store to revoke every device.
var ErrStoreFull = errors.New("accounts: the store is too full to admit more")

// slack covers the header's growth: its generation and lease.
const slack = 256

var (
	maxID    = ID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	maxStamp = time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC)
	maxHost  = strings.Repeat("a", MaxNameLen) + "." + strings.Repeat("a", MaxNameLen)
	maxAddr  = netip.MustParseAddr("255.255.255.255")
)

// tombstoneGrowth bounds how much a revocation's tombstone adds beyond
// the record it keeps, which the device's own line already held.
var tombstoneGrowth = func() int {
	t := &Tombstone{ID: maxID, Until: maxStamp, TokenHash: [32]byte{1}, By: maxID, Request: maxID, Restored: maxStamp, Rest: "x"}
	return len(t.line()) - len("x") + 1
}()

// reservationGrowth bounds a reservation's line.
var reservationGrowth = func() int {
	r := &Reservation{ID: maxID, Account: maxID, Addr: maxAddr, Host: maxHost, Since: maxStamp, Why: ReservedRemoved}
	return len(r.line()) + 1
}()

// deviceLine bounds a device's line.
var deviceLine = func() int {
	d := &Device{ID: maxID, Account: maxID, Name: strings.Repeat("a", MaxNameLen), Key: make([]byte, 32),
		Lineage: make([]ID, MaxLineage), Via: maxID, Addr: maxAddr, Created: maxStamp}
	for i := range d.Lineage {
		d.Lineage[i] = maxID
	}
	return len(d.record()) + 1
}()

// revokeGrowth bounds how much revoking one device grows the store.
func (s *State) revokeGrowth() int {
	if s.Network.IsValid() {
		return tombstoneGrowth + reservationGrowth
	}
	return tombstoneGrowth
}

// Room reports how many bytes the store can still grow by while keeping
// room to revoke every device, and so about how many more devices it can
// admit; negative if it is already short.
func (s *State) Room() (bytes, devices int) {
	bytes = maxStateSize - slack - len(s.Marshal()) - len(s.Devices)*s.revokeGrowth()
	return bytes, max(bytes, 0) / (deviceLine + s.revokeGrowth())
}

// CheckRoom refuses a state with too little room to revoke every device.
func (s *State) CheckRoom() error {
	if b, _ := s.Room(); b < 0 {
		return fmt.Errorf("%w: revoking its %d devices needs %d bytes the %d-byte limit leaves no room for; revoke devices, or reclaim reservations",
			ErrStoreFull, len(s.Devices), -b, maxStateSize)
	}
	return nil
}

// validateGrowth checks a state that a change added to.
func (s *State) validateGrowth() error {
	if err := s.Validate(); err != nil {
		return err
	}
	return s.CheckRoom()
}
