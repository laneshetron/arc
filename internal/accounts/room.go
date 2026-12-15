package accounts

// Room in the serialized store (persistent-addressing.md §6.5). The
// writer refuses a state over maxStateSize, so a revocation that grew the
// store past it would fail, and a credential could not be revoked. Every
// revocation grows the store by a bounded amount: a tombstone and, with a
// network, a reservation, against the device record it removes. So the
// store keeps room to revoke every device enrolled, and room for its
// reclamation history, which a reclamation (that otherwise only shrinks
// the store) adds to: changes that add to the store must leave that
// room, and revocation and reclamation spend it. The writer enforces it
// on every commit (CheckGrowth); the operations that add check it too,
// to refuse early.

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

// MaxHolderLen bounds a writer's holder name, which the header and
// reclamation records carry.
const MaxHolderLen = 96

// MaxReclaimed is how many reclamation records the store keeps, the
// newest; the writer's log has every one.
const MaxReclaimed = 256

var (
	maxID    = ID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	maxStamp = time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC)
	maxHost  = strings.Repeat("a", MaxNameLen) + "." + strings.Repeat("a", MaxNameLen)
	maxAddr  = netip.MustParseAddr("255.255.255.255")
)

// headerRoom bounds the header line: generation, network and lease.
var headerRoom = func() int {
	s := &State{Generation: ^uint64(0), Network: netip.MustParsePrefix("255.255.255.254/32"),
		Lease: Lease{Holder: strings.Repeat("h", MaxHolderLen), Token: strings.Repeat("t", 32), Expires: maxStamp}}
	return len(s.headerLine()) + 1
}()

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

// reclaimedRoom bounds the reclamation history.
var reclaimedRoom = func() int {
	r := &Reclamation{ID: maxID, Host: maxHost, By: strings.Repeat("h", MaxHolderLen), At: maxStamp}
	return MaxReclaimed * (len(r.line()) + 1)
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
// room for its header, its reclamation history and the revocation of
// every device, and so about how many more devices it can admit;
// negative if it is already short.
func (s *State) Room() (bytes, devices int) {
	head := s.headerLine()
	body := len(s.Marshal()) - len(head) - 1
	for _, r := range s.Reclaimed {
		body -= len(r.line()) + 1
	}
	bytes = maxStateSize - max(headerRoom, len(head)+1) - reclaimedRoom - body - len(s.Devices)*s.revokeGrowth()
	return bytes, max(bytes, 0) / (deviceLine + s.revokeGrowth())
}

// CheckRoom refuses a state with too little room.
func (s *State) CheckRoom() error {
	if b, _ := s.Room(); b < 0 {
		return fmt.Errorf("%w: it needs %d bytes more than the %d-byte limit allows to keep room to revoke its %d devices; revoke devices, or reclaim reservations",
			ErrStoreFull, -b, maxStateSize, len(s.Devices))
	}
	return nil
}

// CheckGrowth refuses next, the state a commit would make from cur, if
// it leaves too little room and has less than cur had. So additions are
// refused near the limit, while a revocation, rotation, account removal
// or reclamation, which never reduce the room, are not, even in a store
// already short of it.
func CheckGrowth(cur, next *State) error {
	if b, _ := next.Room(); b < 0 {
		if c, _ := cur.Room(); b < c {
			return next.CheckRoom()
		}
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
