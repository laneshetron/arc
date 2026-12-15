package accounts

// Persistent device addresses and endpoint reservations
// (persistent-addressing.md §3–§6). A store bound to a tunnel network
// (format version 4) gives each device one address for its enrolled
// life, and keeps the address and host name of every device that leaves
// reserved to its ID until the operator reclaims them. A store with no
// network (version 2) has neither: its relay leases addresses
// dynamically, as before.

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/laneshetron/arc/internal/wire"
)

var (
	// ErrNetworkFull refuses a device when every address of the
	// store's network is assigned or reserved.
	ErrNetworkFull = errors.New("accounts: the tunnel network has no free address")
	// ErrNetworkMismatch refuses a relay whose tunnel network is not the
	// store's.
	ErrNetworkMismatch = errors.New("accounts: the store's tunnel network is not this relay's")
)

// Why a device's endpoint is reserved.
const (
	ReservedRevoked = "revoked"
	ReservedRotated = "rotated"
	ReservedRemoved = "account-removed"
)

// A Reservation keeps the address and host name of a device that left
// the store for that device (its ID) alone, until the operator reclaims
// them (§6). It authorizes nothing.
type Reservation struct {
	ID      ID         // the device's
	Account ID         // the device's account, which may be gone
	Addr    netip.Addr // invalid once reclaimed
	Host    string     // DEVICE.ACCOUNT (DeviceHostName); "" once reclaimed, or if it had none
	Since   time.Time
	Why     string
}

// A Reclamation records an operator's reclamation of a reserved address
// or host name, for audit. It is kept.
type Reclamation struct {
	ID   ID // the device whose reservation it was
	Addr netip.Addr
	Host string // one of Addr and Host is set
	By   string // the lease holder that committed it
	At   time.Time
}

// ValidNetwork reports whether p can be a store's tunnel network: an
// IPv4 relay address and prefix with room for the relay and a device. A
// /30 has no resolver address (private-dns.md), and so one device
// address.
func ValidNetwork(p netip.Prefix) error {
	switch {
	case !p.IsValid() || !p.Addr().Is4():
		return fmt.Errorf("network %v is not an IPv4 prefix", p)
	case p.Bits() > 30:
		return fmt.Errorf("network %v is smaller than a /30", p)
	case p.Addr() == p.Masked().Addr() || p.Addr() == broadcast(p) || p.Addr() == resolver(p):
		return fmt.Errorf("network %v: the relay's address is the network, broadcast or resolver address", p)
	}
	return nil
}

// resolver is the network's resolver address, which no device is given
// whether or not private DNS is on; invalid for a /30, which has none.
func resolver(p netip.Prefix) netip.Addr {
	return wire.TunnelResolver(p.Addr().As4(), uint8(p.Bits()))
}

func broadcast(p netip.Prefix) netip.Addr {
	v := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	for i := range v {
		v[i] |= byte(host >> (8 * (3 - i)))
	}
	return netip.AddrFrom4(v)
}

// Assignable reports whether a may be a device's address in the store's
// network: in it, and not its network, broadcast, relay or resolver
// address (§4).
func (s *State) Assignable(a netip.Addr) bool {
	p := s.Network
	return p.IsValid() && p.Contains(a) && a != p.Masked().Addr() && a != p.Addr() &&
		a != resolver(p) && a != broadcast(p)
}

// capacity is how many device addresses the store's network has: all
// but the network, broadcast and relay addresses and, but in a /30, the
// resolver's.
func (s *State) capacity() int {
	p := s.Network
	if !p.IsValid() {
		return 0
	}
	n := 1<<(32-p.Bits()) - 3
	if resolver(p).IsValid() {
		n--
	}
	return n
}

// AddressUse counts the store's network: addresses assigned to devices,
// reserved, and available.
func (s *State) AddressUse() (active, reserved, available int) {
	for _, d := range s.Devices {
		if d.Addr.IsValid() {
			active++
		}
	}
	for _, r := range s.Reserved {
		if r.Addr.IsValid() {
			reserved++
		}
	}
	return active, reserved, s.capacity() - active - reserved
}

// used returns every address assigned or reserved.
func (s *State) used() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, d := range s.Devices {
		if d.Addr.IsValid() {
			m[d.Addr] = true
		}
	}
	for _, r := range s.Reserved {
		if r.Addr.IsValid() {
			m[r.Addr] = true
		}
	}
	return m
}

// freeAddr returns the lowest address that is assignable and neither
// assigned nor reserved, or ErrNetworkFull.
func (s *State) freeAddr(used map[netip.Addr]bool) (netip.Addr, error) {
	p := s.Network.Masked()
	for a := p.Addr().Next(); p.Contains(a); a = a.Next() {
		if s.Assignable(a) && !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, s.fullError()
}

func (s *State) fullError() error {
	active, reserved, _ := s.AddressUse()
	return fmt.Errorf("%w (%v: %d assigned, %d reserved, of %d)", ErrNetworkFull, s.Network, active, reserved, s.capacity())
}

// assign gives d the lowest free address, if the store has a network.
func (s *State) assign(d *Device) error {
	d.Addr = netip.Addr{}
	if !s.Network.IsValid() {
		return nil
	}
	a, err := s.freeAddr(s.used())
	d.Addr = a
	return err
}

// Upgrade binds a store to the tunnel network of the relay that serves
// it (§5.2). A store already bound must be bound to network. Otherwise
// every device gets an address, in order of creation and then ID, the
// lowest free first, and the store becomes version 4. If the network
// cannot hold every device, or the store would leave too little room to
// revoke them (CheckRoom), Upgrade changes nothing. It reports whether
// it changed s.
func Upgrade(s *State, network netip.Prefix) (bool, error) {
	if err := ValidNetwork(network); err != nil {
		return false, err
	}
	if s.Network.IsValid() {
		if s.Network != network {
			return false, fmt.Errorf("%w: the store's is %v, this relay's %v", ErrNetworkMismatch, s.Network, network)
		}
		return false, nil
	}
	next := &State{Network: network}
	if n, c := len(s.Devices), next.capacity(); n > c {
		return false, fmt.Errorf("%w: %v holds %d devices, and the store has %d", ErrNetworkFull, network, c, n)
	}
	order := slices.Clone(s.Devices)
	slices.SortStableFunc(order, func(a, b *Device) int {
		return cmp.Or(a.Created.Compare(b.Created), slices.Compare(a.ID[:], b.ID[:]))
	})
	addrs := map[*Device]netip.Addr{}
	used := map[netip.Addr]bool{}
	for _, d := range order {
		a, err := next.freeAddr(used)
		if err != nil {
			return false, err
		}
		addrs[d], used[a] = a, true
	}
	s.Network = network
	for _, d := range s.Devices {
		d.Addr = addrs[d]
	}
	// Reservations make revoking cost more: there must be room for it.
	if err := s.CheckRoom(); err != nil {
		s.Network = netip.Prefix{}
		for _, d := range s.Devices {
			d.Addr = netip.Addr{}
		}
		return false, err
	}
	return true, nil
}

// reserve keeps the endpoint of d, which is leaving the store, for it
// (§6.3), if the store has a network.
func (s *State) reserve(d *Device, why string, now time.Time) {
	if !s.Network.IsValid() {
		return
	}
	r := &Reservation{ID: d.ID, Account: d.Account, Addr: d.Addr, Since: now.UTC().Truncate(time.Second), Why: why}
	if a := s.AccountByID(d.Account); a != nil {
		r.Host, _ = DeviceHostName(a.Name, d.Name)
	}
	s.Reserved = slices.DeleteFunc(s.Reserved, func(x *Reservation) bool { return x.ID == d.ID })
	if r.Addr.IsValid() || r.Host != "" {
		s.Reserved = append(s.Reserved, r)
	}
}

// reservation returns the reservation of device id, or nil.
func (s *State) reservation(id ID) *Reservation {
	for _, r := range s.Reserved {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// nameTaken reports whether name is unavailable to a device (other than
// self) of account a: another device has it, or its host name, or a
// reservation, whichever account made it, holds the host name it would
// have in a's name (§8).
func (s *State) nameTaken(a *Account, name string, self ID) bool {
	host, isHost := DeviceHostName(a.Name, name)
	for _, d := range s.DevicesOf(a.ID) {
		if d.ID == self {
			continue
		}
		if d.Name == name {
			return true
		}
		if h, ok := DeviceHostName(a.Name, d.Name); isHost && ok && h == host {
			return true
		}
	}
	return isHost && slices.ContainsFunc(s.Reserved, func(r *Reservation) bool { return r.ID != self && r.Host == host })
}

// restoreEndpoint gives d, being restored, its reserved address back, or
// a fresh one if it has no reservation (it was revoked before the store
// had a network). It refuses if the operator reclaimed either half.
func (s *State) restoreEndpoint(a *Account, d *Device) error {
	d.Addr = netip.Addr{}
	if !s.Network.IsValid() {
		return nil
	}
	r := s.reservation(d.ID)
	if r == nil {
		return s.assign(d)
	}
	host, isHost := DeviceHostName(a.Name, d.Name)
	switch {
	case !r.Addr.IsValid():
		return fmt.Errorf("the address of %s/%s was reclaimed", a.Name, d.Name)
	case isHost && r.Host != host:
		return fmt.Errorf("the host name of %s/%s was reclaimed", a.Name, d.Name)
	}
	d.Addr = r.Addr
	s.Reserved = slices.DeleteFunc(s.Reserved, func(x *Reservation) bool { return x == r })
	return nil
}

// Reclaim makes a reserved address, or every reservation of a host name
// (DEVICE.ACCOUNT), available again (§6.4): what is "address" or "name".
// Without confirm it only describes the reservations it would reclaim.
// Each reclamation is recorded, by holder, and keeps at most
// MaxReclaimed records. Reclaiming either half of a device's endpoint
// makes its revocation final, as an operator's is: a device whose
// endpoint was released is never restored (§6.3).
func Reclaim(s *State, what, value, holder string, confirm bool, now time.Time) (string, error) {
	if !s.Network.IsValid() {
		return "", errors.New("the store has no tunnel network, so nothing is reserved")
	}
	var match func(*Reservation) bool
	var clear func(*Reservation) *Reclamation
	switch what {
	case "address":
		a, err := netip.ParseAddr(value)
		if err != nil {
			return "", fmt.Errorf("bad address %q", value)
		}
		if d := s.deviceAt(a); d != nil {
			return "", fmt.Errorf("%v is assigned to a device, not reserved", a)
		}
		match = func(r *Reservation) bool { return r.Addr == a }
		clear = func(r *Reservation) *Reclamation { r.Addr = netip.Addr{}; return &Reclamation{ID: r.ID, Addr: a} }
	case "name":
		h := strings.ToLower(value)
		match = func(r *Reservation) bool { return r.Host != "" && r.Host == h }
		clear = func(r *Reservation) *Reclamation { r.Host = ""; return &Reclamation{ID: r.ID, Host: h} }
	default:
		return "", fmt.Errorf("reclaim an address or a name, not %q", what)
	}
	var b strings.Builder
	n := 0
	for _, r := range s.Reserved {
		if !match(r) {
			continue
		}
		n++
		fmt.Fprintf(&b, "%s %s: device %v of account %v, %s since %s", verb(confirm), value, r.ID, r.Account, r.Why, stamp(r.Since))
		if other := r.otherHalf(what); other != "" {
			fmt.Fprintf(&b, "; its %s stays reserved", other)
		}
		b.WriteByte('\n')
		if confirm {
			c := clear(r)
			c.By, c.At = holder, now.UTC().Truncate(time.Second)
			s.Reclaimed = append(s.Reclaimed, c)
			s.finalize(r.ID)
		}
	}
	if n == 0 {
		return "", fmt.Errorf("%s %s is not reserved", what, value)
	}
	if !confirm {
		b.WriteString("nothing changed; repeat with -confirm to reclaim\n")
		return b.String(), nil
	}
	s.Reserved = slices.DeleteFunc(s.Reserved, func(r *Reservation) bool { return !r.Addr.IsValid() && r.Host == "" })
	if n := len(s.Reclaimed) - MaxReclaimed; n > 0 {
		s.Reclaimed = slices.Delete(s.Reclaimed, 0, n)
	}
	// Reclaiming only shrinks the store but for its history, which has
	// room of its own (room.go): it is never refused for room, so an
	// operator can always free reservations, even in a full store.
	return b.String(), s.Validate()
}

// finalize makes device id's revocation final: its tombstone no longer
// holds the record Restore needs. The tombstone stays, with the request
// that revoked it, to answer that request's repeats.
func (s *State) finalize(id ID) {
	for _, t := range s.Revoked {
		if t.ID == id {
			t.Rest = ""
		}
	}
}

func verb(confirm bool) string {
	if confirm {
		return "reclaimed"
	}
	return "would reclaim"
}

// otherHalf names what r still reserves besides what is being reclaimed.
func (r *Reservation) otherHalf(what string) string {
	switch {
	case what == "address" && r.Host != "":
		return "name " + r.Host
	case what == "name" && r.Addr.IsValid():
		return "address " + r.Addr.String()
	}
	return ""
}

// deviceAt returns the device assigned a, or nil.
func (s *State) deviceAt(a netip.Addr) *Device {
	for _, d := range s.Devices {
		if d.Addr == a {
			return d
		}
	}
	return nil
}

// validateAddresses checks the network's invariants (§3.1): without a
// network, nothing has an address or a reservation; with one, every
// device has an assignable address, and no address is held twice.
func (s *State) validateAddresses(ids map[ID]bool) error {
	if !s.Network.IsValid() {
		for _, d := range s.Devices {
			if d.Addr.IsValid() {
				return fmt.Errorf("device %v has an address, but the store has no network", d.ID)
			}
		}
		if len(s.Reserved) > 0 || len(s.Reclaimed) > 0 {
			return errors.New("reservations, but the store has no network")
		}
		return nil
	}
	if err := ValidNetwork(s.Network); err != nil {
		return err
	}
	held := map[netip.Addr]bool{}
	for _, d := range s.Devices {
		switch {
		case !s.Assignable(d.Addr):
			return fmt.Errorf("device %v: address %v is not assignable in %v", d.ID, d.Addr, s.Network)
		case held[d.Addr]:
			return fmt.Errorf("address %v held twice", d.Addr)
		}
		held[d.Addr] = true
	}
	reserved := map[ID]bool{}
	for _, r := range s.Reserved {
		switch {
		case r.ID.IsZero() || r.Account.IsZero() || r.Since.IsZero():
			return fmt.Errorf("reservation %v: no ID, account or time", r.ID)
		case r.Host != "" && !validHost(r.Host):
			return fmt.Errorf("reservation %v: %q is not a canonical host name", r.ID, r.Host)
		case ids[r.ID]:
			return fmt.Errorf("reservation %v: the device is enrolled", r.ID)
		case reserved[r.ID]:
			return fmt.Errorf("reservation %v repeated", r.ID)
		case !r.Addr.IsValid() && r.Host == "":
			return fmt.Errorf("reservation %v reserves nothing", r.ID)
		case r.Addr.IsValid() && !s.Assignable(r.Addr):
			return fmt.Errorf("reservation %v: address %v is not assignable in %v", r.ID, r.Addr, s.Network)
		case r.Addr.IsValid() && held[r.Addr]:
			return fmt.Errorf("address %v held twice", r.Addr)
		case r.Why != ReservedRevoked && r.Why != ReservedRotated && r.Why != ReservedRemoved:
			return fmt.Errorf("reservation %v: unknown reason %q", r.ID, r.Why)
		}
		reserved[r.ID] = true
		if r.Addr.IsValid() {
			held[r.Addr] = true
		}
	}
	for _, r := range s.Reclaimed {
		switch {
		case r.ID.IsZero() || r.At.IsZero():
			return fmt.Errorf("reclamation %v: no ID or time", r.ID)
		case r.Addr.IsValid() == (r.Host != ""):
			return fmt.Errorf("reclamation %v: want an address or a host name", r.ID)
		case r.Addr.IsValid() && !r.Addr.Is4():
			// An address reclaimed before a renumbering need not be in
			// today's network.
			return fmt.Errorf("reclamation %v: address %v is not IPv4", r.ID, r.Addr)
		case r.Host != "" && !validHost(r.Host):
			return fmt.Errorf("reclamation %v: %q is not a canonical host name", r.ID, r.Host)
		case !ValidHolder(r.By):
			return fmt.Errorf("reclamation %v: bad holder %q", r.ID, r.By)
		}
	}
	return nil
}

// validHost reports whether h is a canonical host name, as
// DeviceHostName makes them.
func validHost(h string) bool {
	device, account, ok := strings.Cut(h, ".")
	got, isHost := DeviceHostName(account, device)
	return ok && isHost && got == h
}

// ValidHolder reports whether h can name a lease holder in a record:
// printable, with no spaces or commas, at most MaxHolderLen bytes.
func ValidHolder(h string) bool {
	return h != "" && len(h) <= MaxHolderLen && !strings.ContainsFunc(h, func(c rune) bool { return c <= ' ' || c > '~' || c == ',' })
}
