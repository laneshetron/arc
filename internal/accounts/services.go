package accounts

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// Service registry (service-publication.md §3, phase 1). Services, their
// grants and retired names are records in the accounts state, committed
// by the same writer: a revocation drops a device's grants and provider
// registrations in the same transaction, so restoring the device cannot
// revive them (§3.4), and the registry follows the writer lease from
// relay to relay.

// Registry limits. The serialized state must stay under MaxStateSize, so
// the registry is bounded in records and bytes, not only by its subnet.
const (
	MaxServices = 1024 // live registrations
	// MaxServiceLifetime bounds live registrations plus retired names:
	// a retired name is never reused (§3.3), so this is the number of
	// services a relay can ever register, whatever its subnet's size.
	MaxServiceLifetime = 4096
	MaxGrants          = 4096
	MaxServiceTTL      = 365 * 24 * time.Hour
	// MaxUnixPath is the longest Unix socket path a target may name: the
	// Linux sun_path, less its terminating NUL.
	MaxUnixPath = 107
	// RegistryHeadroom is the room a registry change must leave under the
	// store's size limit, for the account changes that must never fail
	// for lack of it: revocations, whose tombstones may keep the revoked
	// record, and account removals, which retire service names.
	RegistryHeadroom = 64 << 10
)

// ErrNoService is every refusal of a service connection: unknown and
// unauthorized endpoints are indistinguishable to the caller (§4). The
// refusal's text, for the relay's own logs, says which it was.
var ErrNoService = errors.New("accounts: no such service")

// A ServiceDenied is a refusal and its reason, for audit. It is
// ErrNoService to errors.Is.
type ServiceDenied struct{ Reason string }

func (e *ServiceDenied) Error() string        { return "accounts: service refused: " + e.Reason }
func (e *ServiceDenied) Is(target error) bool { return target == ErrNoService }

func denied(format string, args ...any) error {
	return &ServiceDenied{Reason: fmt.Sprintf(format, args...)}
}

// A ServiceID is a service's immutable random identifier. It is 128 bits
// (§3.2), wider than other records' IDs: it is never reused, and later
// wire formats name services by it.
type ServiceID [16]byte

func (id ServiceID) String() string { return hex.EncodeToString(id[:]) }
func (id ServiceID) IsZero() bool   { return id == ServiceID{} }

// NewServiceID returns a random service ID.
func NewServiceID() ServiceID {
	var id ServiceID
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	return id
}

func parseServiceID(s string) (ServiceID, error) {
	var id ServiceID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, fmt.Errorf("bad service ID %q", s)
	}
	copy(id[:], b)
	if id.IsZero() {
		return id, errors.New("zero service ID")
	}
	return id, nil
}

// Provider kinds.
const (
	ProviderNone   = iota // detached: its device was revoked or removed
	ProviderRelay         // an operator-configured upstream on the relay
	ProviderDevice        // a key-bound device, over its own session
)

// A Service is a registered resource (§3.2): a stable virtual endpoint
// in the service subnet, owned by an account, provided by the relay or a
// device. Gen advances with every change to it or its grants.
type Service struct {
	ID       ServiceID
	Account  ID
	Name     string // a DNS label: see ValidServiceName
	Addr     netip.Addr
	Port     uint16
	Provider int
	Device   ID // the providing device, with ProviderDevice
	// Target is tcp:IP:PORT or unix:PATH for the relay, and port:PORT,
	// a port at its tunnel address, for a device. A device's label:NAME,
	// from before phase 4, is kept but reaches nothing (§6).
	Target  string
	Gen     uint64
	Created time.Time
	Expires time.Time // zero: no expiry
}

// A Grant lets one device, or every key-bound device of one account,
// connect to a service through private ingress (§4).
type Grant struct {
	ID      ID
	Service ServiceID
	Device  ID // exactly one of Device and Account is set
	Account ID
	Created time.Time
	Expires time.Time // zero: no expiry
}

// A Retired service's canonical name (CanonicalName) is never registered
// again, so stale names cannot reach another resource (§3.3). Its
// address needs no record: addresses are allocated in order and never
// reused, so every address below the subnet's next one that no live
// service holds is retired.
type Retired struct {
	Name string
	At   time.Time
}

// Names. A service's canonical name is SERVICE.ACCOUNT, lowercase: the
// private DNS name (§5.3) less the operator's zone. It must be a valid
// hostname and map to one service only, under DNS's case-insensitivity,
// so a service name is one DNS label, and an account takes services only
// if its name, lowercased, is one or more DNS labels. The service name
// being a single label makes the mapping injective: the canonical name's
// first label is the service, the rest the account. Account and device
// names keep their own, wider, rules.

// ValidServiceName reports whether s may name a service: a DNS label of
// lowercase letters, digits and inner hyphens, at most MaxNameLen bytes.
func ValidServiceName(s string) bool { return len(s) <= MaxNameLen && dnsLabel(s) }

func dnsLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range []byte(s) {
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// dnsAccount returns an account name's DNS form, lowercased, and whether
// it is one: dot-separated DNS labels.
func dnsAccount(name string) (string, bool) {
	l := strings.ToLower(name)
	for _, label := range strings.Split(l, ".") {
		if !dnsLabel(label) {
			return "", false
		}
	}
	return l, true
}

// DeviceHostName is the name a device's tunnel address has under the
// private zone (§5.3): DEVICE.ACCOUNT, lowercased, like a service's
// canonical name. It reports false for a device or account name that is
// not in DNS form: a device name must lowercase to one DNS label.
func DeviceHostName(account, device string) (string, bool) {
	d := strings.ToLower(device)
	a, ok := dnsAccount(account)
	if !ok || !ValidServiceName(d) {
		return "", false
	}
	return d + "." + a, true
}

// validCanonical reports whether s is a canonical service name.
func validCanonical(s string) bool {
	svc, account, ok := strings.Cut(s, ".")
	if !ok || !ValidServiceName(svc) {
		return false
	}
	a, ok := dnsAccount(account)
	return ok && a == account
}

// CanonicalName is the service's canonical name (SERVICE.ACCOUNT), or ""
// if its account is gone.
func (s *State) CanonicalName(x *Service) string {
	a := s.AccountByID(x.Account)
	if a == nil {
		return ""
	}
	acct, _ := dnsAccount(a.Name)
	return x.Name + "." + acct
}

// ServiceSubnet is the relay-owned service address space (§3.3).
type ServiceSubnet struct {
	Prefix netip.Prefix // zero: no subnet configured
	Next   netip.Addr   // the next address to allocate
}

// firstServiceAddr is the first allocatable address of p: the network
// address and the first host are reserved (the latter for the private
// resolver, §5.3).
func firstServiceAddr(p netip.Prefix) netip.Addr { return p.Addr().Next().Next() }

// lastServiceAddr is the last allocatable address of p: below the
// broadcast address.
func lastServiceAddr(p netip.Prefix) netip.Addr {
	v := addrInt(p.Addr()) | (uint32(1)<<(32-p.Bits()) - 1)
	v--
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func addrInt(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// ServiceResolver is the subnet's reserved resolver address (§5.3).
func (n ServiceSubnet) ServiceResolver() netip.Addr { return n.Prefix.Addr().Next() }

// addresses is how many addresses the subnet allocates in all.
func (n ServiceSubnet) addresses() int {
	if !n.Prefix.IsValid() {
		return 0
	}
	return int(addrInt(lastServiceAddr(n.Prefix))-addrInt(firstServiceAddr(n.Prefix))) + 1
}

// addressesLeft is how many addresses remain to allocate.
func (n ServiceSubnet) addressesLeft() int {
	if !n.Prefix.IsValid() || !n.Prefix.Contains(n.Next) {
		return 0
	}
	return max(0, int(addrInt(lastServiceAddr(n.Prefix)))-int(addrInt(n.Next))+1)
}

func validServiceSubnet(p netip.Prefix) error {
	switch {
	case !p.IsValid() || !p.Addr().Is4():
		return errors.New("the service subnet must be an IPv4 prefix")
	case p != p.Masked():
		return fmt.Errorf("the service subnet %v has host bits set (want %v)", p, p.Masked())
	case p.Bits() < 8 || p.Bits() > 29:
		return fmt.Errorf("the service subnet %v must be /8 to /29", p)
	case p.Addr().IsLoopback(), p.Addr().IsMulticast(), p.Addr().IsLinkLocalUnicast(), p.Addr().IsUnspecified():
		return fmt.Errorf("the service subnet %v is in a reserved range", p)
	}
	return nil
}

// privateRanges are the ranges a service subnet must lie within, wholly:
// RFC 1918 private space and RFC 6598 shared (CGNAT) space. Clients route
// the subnet the relay announces into the tunnel (§5.1), so it must never
// claim public addresses.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// PrivateServiceSubnet reports whether p lies wholly within one of the
// private ranges a service subnet may use: nil if it does.
func PrivateServiceSubnet(p netip.Prefix) error {
	for _, r := range privateRanges {
		if p.Bits() >= r.Bits() && r.Contains(p.Addr()) {
			return nil
		}
	}
	return fmt.Errorf("the service subnet %v is not within 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10", p)
}

// CheckServiceSubnet reports whether the state's service subnet overlaps
// the relay's tunnel network or another prefix it must stay apart from
// (§3.3). A state without a subnet passes.
func (s *State) CheckServiceSubnet(avoid ...netip.Prefix) error {
	p := s.ServiceNet.Prefix
	if !p.IsValid() {
		return nil
	}
	for _, x := range avoid {
		if x.IsValid() && x.Overlaps(p) {
			return fmt.Errorf("service subnet %v overlaps %v", p, x)
		}
	}
	return nil
}

// ServiceStatus reports whether a relay apart from avoid may admit
// service connections by this state: nil if it may, else why not. A
// registry that fails it is kept, and admits nothing.
func (s *State) ServiceStatus(avoid ...netip.Prefix) error {
	if !s.ServiceNet.Prefix.IsValid() {
		return errors.New("no service subnet")
	}
	if err := PrivateServiceSubnet(s.ServiceNet.Prefix); err != nil {
		return fmt.Errorf("%w; services are disabled until the subnet changes", err)
	}
	if err := s.CheckServiceSubnet(avoid...); err != nil {
		return fmt.Errorf("%w; services are disabled until the relay's networks or the subnet change", err)
	}
	return nil
}

// ServiceByID returns the service, or nil.
func (s *State) ServiceByID(id ServiceID) *Service {
	for _, x := range s.Services {
		if x.ID == id {
			return x
		}
	}
	return nil
}

// serviceByName returns the account's service named name, or nil.
func (s *State) serviceByName(account ID, name string) *Service {
	for _, x := range s.Services {
		if x.Account == account && x.Name == name {
			return x
		}
	}
	return nil
}

// ServiceAt returns the live service registered at dst, or nil.
func (s *State) ServiceAt(dst netip.AddrPort) *Service {
	for _, x := range s.Services {
		if x.Addr == dst.Addr() && x.Port == dst.Port() {
			return x
		}
	}
	return nil
}

// QualifiedName is the service's ACCOUNT/NAME, as operators name it, or
// "" if its account is gone.
func (s *State) QualifiedName(x *Service) string {
	a := s.AccountByID(x.Account)
	if a == nil {
		return ""
	}
	return a.Name + "/" + x.Name
}

// NameTaken reports whether a canonical name is a service's, live or
// retired: such a name is never a device's (DeviceHostName).
func (s *State) NameTaken(canonical string) bool {
	return slices.ContainsFunc(s.RetiredServices, func(r *Retired) bool { return r.Name == canonical }) ||
		slices.ContainsFunc(s.Services, func(x *Service) bool { return s.CanonicalName(x) == canonical })
}

// HasServices reports whether the state holds any registry records, and
// so must be written in format version 3.
func (s *State) HasServices() bool {
	return s.ServiceNet.Prefix.IsValid() || len(s.Services) > 0 || len(s.Grants) > 0 || len(s.RetiredServices) > 0
}

// AuthorizeService decides whether device may open a private connection
// to dst at now (§4): dst must be a live, unexpired registration with a
// provider and an unexpired grant naming device, or device's account,
// and device must be key-bound. Every refusal is ErrNoService. It does
// not check the subnet against the relay's networks: see ServiceStatus.
func (s *State) AuthorizeService(device ID, dst netip.AddrPort, now time.Time) (*Service, error) {
	if !s.ServiceNet.Prefix.Contains(dst.Addr()) {
		return nil, denied("%v is outside the service subnet", dst)
	}
	d := s.DeviceByID(device)
	switch {
	case d == nil:
		return nil, denied("device %v is not enrolled", device)
	case !d.Bound():
		return nil, denied("device %v is not bound to a key", device)
	}
	x := s.ServiceAt(dst)
	switch {
	case x == nil:
		return nil, denied("no service at %v", dst)
	case !x.Expires.IsZero() && !now.Before(x.Expires):
		return nil, denied("service %v expired", x.ID)
	case x.Provider == ProviderNone:
		return nil, denied("service %v has no provider", x.ID)
	}
	for _, g := range s.Grants {
		if g.Service != x.ID || (!g.Expires.IsZero() && !now.Before(g.Expires)) {
			continue
		}
		if g.Device == device || (!g.Account.IsZero() && g.Account == d.Account) {
			return x, nil
		}
	}
	return nil, denied("device %v has no grant for service %v", device, x.ID)
}

// ResolveService resolves a canonical service name (SERVICE.ACCOUNT, in
// any case) for device, for the private resolver (§5.3): the service if
// device may connect to it now (AuthorizeService), else an error, the
// same for a name that does not exist and one the device may not use.
func (s *State) ResolveService(device ID, canonical string, now time.Time) (*Service, error) {
	canonical = strings.ToLower(canonical)
	for _, x := range s.Services {
		if s.CanonicalName(x) == canonical {
			return s.AuthorizeService(device, netip.AddrPortFrom(x.Addr, x.Port), now)
		}
	}
	return nil, denied("no service named %q", canonical)
}

// dropDeviceServices removes what a device's removal invalidates: its
// grants, and its provider registrations, which are detached (§3.4).
// Restoring the device revives neither.
func (s *State) dropDeviceServices(device ID) {
	touched := map[ServiceID]bool{}
	s.Grants = slices.DeleteFunc(s.Grants, func(g *Grant) bool {
		if g.Device == device {
			touched[g.Service] = true
			return true
		}
		return false
	})
	for _, x := range s.Services {
		if x.Provider == ProviderDevice && x.Device == device {
			x.Provider, x.Device = ProviderNone, ID{}
			touched[x.ID] = true
		}
	}
	for _, x := range s.Services {
		if touched[x.ID] {
			x.Gen++
		}
	}
}

// dropAccountServices removes what an account's removal invalidates,
// after its devices' (dropDeviceServices): its account-wide grants, and
// its services, whose names are retired. It runs while the account is
// still in s, for the names.
func (s *State) dropAccountServices(a *Account, now time.Time) {
	touched := map[ServiceID]bool{}
	s.Grants = slices.DeleteFunc(s.Grants, func(g *Grant) bool {
		if g.Account == a.ID {
			touched[g.Service] = true
			return true
		}
		return false
	})
	for _, x := range s.Services {
		if touched[x.ID] {
			x.Gen++
		}
	}
	for _, x := range slices.Clone(s.Services) {
		if x.Account == a.ID {
			s.retireService(x, now)
		}
	}
}

// retireService deletes a service and its grants, and retires its name.
// Its account must still be in s.
func (s *State) retireService(x *Service, now time.Time) {
	name := s.CanonicalName(x)
	s.Grants = slices.DeleteFunc(s.Grants, func(g *Grant) bool { return g.Service == x.ID })
	s.Services = slices.DeleteFunc(s.Services, func(y *Service) bool { return y == x })
	s.RetiredServices = append(s.RetiredServices, &Retired{Name: name, At: now.UTC().Truncate(time.Second)})
}

// pruneServices retires expired services and drops expired grants, and
// reports whether it changed anything.
func (s *State) pruneServices(now time.Time) bool {
	changed := false
	touched := map[ServiceID]bool{}
	s.Grants = slices.DeleteFunc(s.Grants, func(g *Grant) bool {
		if !g.Expires.IsZero() && !now.Before(g.Expires) {
			touched[g.Service] = true
			changed = true
			return true
		}
		return false
	})
	for _, x := range slices.Clone(s.Services) {
		if !x.Expires.IsZero() && !now.Before(x.Expires) {
			s.retireService(x, now)
			changed = true
		} else if touched[x.ID] {
			x.Gen++
		}
	}
	return changed
}

// A Capacity is what the registry can still take, by resource. Live
// slots and bytes come back as services and grants are removed;
// addresses and lifetime registrations never do.
type Capacity struct {
	Live      int // more live services, of MaxServices
	Addresses int // more addresses in the subnet, never reused
	Lifetime  int // more registrations ever, of MaxServiceLifetime
	Grants    int // more grants, of MaxGrants
	Bytes     int // more serialized bytes before RegistryHeadroom
}

// Services is how many more services the relay can register.
func (c Capacity) Services() int { return min(c.Live, c.Addresses, c.Lifetime) }

// limit names the resource that bounds Services, and whether it is
// permanent.
func (c Capacity) limit() (string, bool) {
	switch c.Services() {
	case c.Addresses:
		return "subnet addresses (never reused)", true
	case c.Lifetime:
		return "lifetime registrations (retired names are never reused)", true
	}
	return "live services (removing services frees them)", false
}

// ServiceCapacity reports what the registry can still take.
func (s *State) ServiceCapacity() Capacity {
	return Capacity{
		Live:      MaxServices - len(s.Services),
		Addresses: s.ServiceNet.addressesLeft(),
		Lifetime:  MaxServiceLifetime - len(s.Services) - len(s.RetiredServices),
		Grants:    MaxGrants - len(s.Grants),
		Bytes:     maxStateSize - RegistryHeadroom - len(s.Marshal()),
	}
}

// checkRegistryRoom refuses a registry change that leaves less than
// RegistryHeadroom under the store's size limit. Only changes that grow
// the registry call it; removals and revocations never do.
func (s *State) checkRegistryRoom() error {
	if n := len(s.Marshal()); n > maxStateSize-RegistryHeadroom {
		return fmt.Errorf("the accounts would be %d bytes, leaving less than %d bytes of the %d-byte limit for revocations; remove services or grants first",
			n, RegistryHeadroom, maxStateSize)
	}
	return nil
}

// validateServices checks the registry's invariants; ids holds every
// other record's ID.
func (s *State) validateServices(ids map[ID]bool) error {
	if !s.ServiceNet.Prefix.IsValid() {
		if len(s.Services)+len(s.Grants) > 0 || s.ServiceNet.Next.IsValid() {
			return errors.New("services without a service subnet")
		}
	} else {
		if err := validServiceSubnet(s.ServiceNet.Prefix); err != nil {
			return err
		}
		first, last := firstServiceAddr(s.ServiceNet.Prefix), lastServiceAddr(s.ServiceNet.Prefix)
		// Next may be one past the last address: the subnet is exhausted.
		if s.ServiceNet.Next.Less(first) || last.Next().Less(s.ServiceNet.Next) {
			return fmt.Errorf("service subnet's next address %v outside %v..%v", s.ServiceNet.Next, first, last.Next())
		}
	}
	switch {
	case len(s.Services) > MaxServices:
		return fmt.Errorf("%d services, at most %d", len(s.Services), MaxServices)
	case len(s.Services)+len(s.RetiredServices) > MaxServiceLifetime:
		return fmt.Errorf("%d services and retired names, at most %d", len(s.Services)+len(s.RetiredServices), MaxServiceLifetime)
	case len(s.Grants) > MaxGrants:
		return fmt.Errorf("%d grants, at most %d", len(s.Grants), MaxGrants)
	}
	addrs := map[netip.Addr]bool{}
	names := map[string]bool{}
	for _, r := range s.RetiredServices {
		if !validCanonical(r.Name) {
			return fmt.Errorf("retired service name %q is not canonical", r.Name)
		}
		if names[r.Name] {
			return fmt.Errorf("retired service %s repeated", r.Name)
		}
		names[r.Name] = true
	}
	sids := map[ServiceID]bool{}
	for _, x := range s.Services {
		if sids[x.ID] {
			return fmt.Errorf("service ID %v repeated", x.ID)
		}
		sids[x.ID] = true
		a := s.AccountByID(x.Account)
		if a == nil {
			return fmt.Errorf("service %v: no account %v", x.ID, x.Account)
		}
		if !ValidServiceName(x.Name) {
			return fmt.Errorf("service %v: invalid name %q", x.ID, x.Name)
		}
		if _, ok := dnsAccount(a.Name); !ok {
			return fmt.Errorf("service %v: account name %q is not a DNS name", x.ID, a.Name)
		}
		if c := s.CanonicalName(x); names[c] {
			return fmt.Errorf("service name %s repeated or retired", c)
		} else {
			names[c] = true
		}
		if !s.ServiceNet.Prefix.Contains(x.Addr) || x.Addr.Less(firstServiceAddr(s.ServiceNet.Prefix)) || !x.Addr.Less(s.ServiceNet.Next) {
			return fmt.Errorf("service %v: address %v not allocated in %v", x.ID, x.Addr, s.ServiceNet.Prefix)
		}
		if addrs[x.Addr] {
			return fmt.Errorf("service %v: address %v repeated", x.ID, x.Addr)
		}
		addrs[x.Addr] = true
		if x.Port == 0 {
			return fmt.Errorf("service %v: port 0", x.ID)
		}
		if err := checkTarget(x.Provider, x.Target); err != nil {
			return fmt.Errorf("service %v: %w", x.ID, err)
		}
		switch x.Provider {
		case ProviderDevice:
			d := s.DeviceByID(x.Device)
			if d == nil {
				return fmt.Errorf("service %v: no provider device %v", x.ID, x.Device)
			}
			if !d.Bound() {
				return fmt.Errorf("service %v: provider device %v is not bound to a key", x.ID, x.Device)
			}
		case ProviderRelay, ProviderNone:
			if !x.Device.IsZero() {
				return fmt.Errorf("service %v: a device without a device provider", x.ID)
			}
		default:
			return fmt.Errorf("service %v: unknown provider %d", x.ID, x.Provider)
		}
	}
	for _, g := range s.Grants {
		if ids[g.ID] {
			return fmt.Errorf("ID %v repeated", g.ID)
		}
		ids[g.ID] = true
		if s.ServiceByID(g.Service) == nil {
			return fmt.Errorf("grant %v: no service %v", g.ID, g.Service)
		}
		switch {
		case g.Device.IsZero() == g.Account.IsZero():
			return fmt.Errorf("grant %v: want exactly one of a device and an account", g.ID)
		case !g.Device.IsZero():
			d := s.DeviceByID(g.Device)
			if d == nil {
				return fmt.Errorf("grant %v: no device %v", g.ID, g.Device)
			}
			if !d.Bound() {
				return fmt.Errorf("grant %v: device %v is not bound to a key", g.ID, g.Device)
			}
		case s.AccountByID(g.Account) == nil:
			return fmt.Errorf("grant %v: no account %v", g.ID, g.Account)
		}
	}
	return nil
}

// checkTarget checks a service's target against its provider: an exact
// upstream for the relay, a port at its tunnel address for a device, or
// a legacy label (§6), which reaches nothing. A target is
// printable ASCII without spaces, so the record format, which splits on
// any whitespace, reads back exactly what it wrote.
func checkTarget(provider int, target string) error {
	if len(target) > len("unix:")+MaxUnixPath {
		return fmt.Errorf("target of %d bytes, at most %d", len(target), len("unix:")+MaxUnixPath)
	}
	for _, c := range []byte(target) {
		if c <= ' ' || c > '~' {
			return fmt.Errorf("target %q: only printable ASCII without spaces", target)
		}
	}
	kind, v, _ := strings.Cut(target, ":")
	switch kind {
	case "tcp":
		ap, err := netip.ParseAddrPort(v)
		if err != nil || ap.Port() == 0 || !ap.Addr().IsValid() || ap.Addr().IsUnspecified() || ap.Addr().Zone() != "" {
			return fmt.Errorf("bad upstream %q (want tcp:IP:PORT)", target)
		}
	case "unix":
		if !filepath.IsAbs(v) || filepath.Clean(v) != v {
			return fmt.Errorf("bad upstream %q (want unix:/ABSOLUTE/PATH)", target)
		}
	case "port":
		if p, err := strconv.ParseUint(v, 10, 16); err != nil || p == 0 || strconv.FormatUint(p, 10) != v {
			return fmt.Errorf("bad device port %q (want port:1-65535)", target)
		}
	case "label":
		if !ValidName(v) {
			return fmt.Errorf("bad label %q", target)
		}
	default:
		return fmt.Errorf("bad target %q", target)
	}
	switch {
	case provider == ProviderRelay && (kind == "label" || kind == "port"):
		return errors.New("a relay service needs an upstream (tcp:IP:PORT or unix:PATH), not a device port")
	case provider == ProviderDevice && kind != "label" && kind != "port":
		return errors.New("a device service needs a port at the device (port:PORT), not an upstream")
	}
	return nil
}

// Service records in the format (version 3).

func (x *Service) record() string {
	var b strings.Builder
	fmt.Fprintf(&b, "service %v %v %s addr=%v port=%d provider=", x.ID, x.Account, x.Name, x.Addr, x.Port)
	switch x.Provider {
	case ProviderRelay:
		b.WriteString("relay")
	case ProviderDevice:
		b.WriteString(x.Device.String())
	default:
		b.WriteString("none")
	}
	fmt.Fprintf(&b, " target=%s gen=%d created=%s", x.Target, x.Gen, stamp(x.Created))
	if !x.Expires.IsZero() {
		fmt.Fprintf(&b, " expires=%s", stamp(x.Expires))
	}
	return b.String()
}

func (g *Grant) record() string {
	var b strings.Builder
	fmt.Fprintf(&b, "grant %v %v ", g.ID, g.Service)
	if !g.Device.IsZero() {
		fmt.Fprintf(&b, "device=%v", g.Device)
	} else {
		fmt.Fprintf(&b, "account=%v", g.Account)
	}
	fmt.Fprintf(&b, " created=%s", stamp(g.Created))
	if !g.Expires.IsZero() {
		fmt.Fprintf(&b, " expires=%s", stamp(g.Expires))
	}
	return b.String()
}

// parseServiceRecord decodes a service, grant or retired record, given
// its positional fields and options; ok is false for any other kind.
func (s *State) parseServiceRecord(kind string, pos []string, opts map[string]string) (ok bool, err error) {
	id := func(v string) ID {
		if err != nil {
			return ID{}
		}
		var x ID
		x, err = parseID(v)
		return x
	}
	sid := func(v string) ServiceID {
		if err != nil {
			return ServiceID{}
		}
		var x ServiceID
		x, err = parseServiceID(v)
		return x
	}
	optTime := func(k string) time.Time {
		v, present := opts[k]
		if !present || err != nil {
			return time.Time{}
		}
		var t time.Time
		t, err = parseStamp(v)
		return t
	}
	switch kind {
	case "service":
		if len(pos) != 3 {
			return true, errors.New("want service ID ACCOUNT_ID NAME addr=... port=... provider=... target=... gen=... created=...")
		}
		x := &Service{ID: sid(pos[0]), Account: id(pos[1]), Name: pos[2], Target: opts["target"]}
		if err == nil {
			if x.Addr, err = netip.ParseAddr(opts["addr"]); err != nil || !x.Addr.Is4() {
				err = fmt.Errorf("bad addr %q", opts["addr"])
			}
		}
		if err == nil {
			var p uint64
			if p, err = strconv.ParseUint(opts["port"], 10, 16); err != nil {
				err = fmt.Errorf("bad port %q", opts["port"])
			}
			x.Port = uint16(p)
		}
		if err == nil {
			switch v := opts["provider"]; v {
			case "relay":
				x.Provider = ProviderRelay
			case "none":
				x.Provider = ProviderNone
			default:
				x.Provider, x.Device = ProviderDevice, id(v)
			}
		}
		if err == nil {
			if x.Gen, err = strconv.ParseUint(opts["gen"], 10, 64); err != nil {
				err = fmt.Errorf("bad gen %q", opts["gen"])
			}
		}
		if err == nil {
			x.Created, err = parseStamp(opts["created"])
		}
		x.Expires = optTime("expires")
		s.Services = append(s.Services, x)
	case "grant":
		if len(pos) != 2 {
			return true, errors.New("want grant ID SERVICE_ID device=ID|account=ID created=...")
		}
		g := &Grant{ID: id(pos[0]), Service: sid(pos[1])}
		_, dev := opts["device"]
		_, acct := opts["account"]
		switch {
		case dev == acct:
			if err == nil {
				err = errors.New("want exactly one of device= and account=")
			}
		case dev:
			g.Device = id(opts["device"])
		default:
			g.Account = id(opts["account"])
		}
		if err == nil {
			g.Created, err = parseStamp(opts["created"])
		}
		g.Expires = optTime("expires")
		s.Grants = append(s.Grants, g)
	case "retired":
		if len(pos) != 1 || !validCanonical(pos[0]) {
			return true, errors.New("want retired SERVICE.ACCOUNT at=...")
		}
		r := &Retired{Name: pos[0]}
		r.At, err = parseStamp(opts["at"])
		s.RetiredServices = append(s.RetiredServices, r)
	default:
		return false, nil
	}
	return true, err
}

// Operator operations on the registry (§3.2: in v1 the operator creates
// registrations, assigns providers and grants access).

// A ServiceRequest carries a registry operation's flags.
type ServiceRequest struct {
	Port     uint16        `json:"port,omitempty"`
	Provider string        `json:"provider,omitempty"` // relay, or ACCOUNT/DEVICE
	Target   string        `json:"target,omitempty"`   // the relay's upstream, or port:PORT at a device
	TTL      time.Duration `json:"ttl,omitempty"`
}

// SetServiceSubnet configures the service subnet, apart from avoid. It
// may be changed only before any service was allocated in it: moving
// services to another subnet is an explicit migration (§3.3), not yet
// provided.
func SetServiceSubnet(st *State, prefix string, avoid ...netip.Prefix) (string, error) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return "", fmt.Errorf("service subnet: %w", err)
	}
	if err := validServiceSubnet(p); err != nil {
		return "", err
	}
	if err := PrivateServiceSubnet(p); err != nil {
		return "", err
	}
	if err := (&State{ServiceNet: ServiceSubnet{Prefix: p}}).CheckServiceSubnet(avoid...); err != nil {
		return "", err
	}
	if st.ServiceNet.Prefix.IsValid() && st.ServiceNet.Next != firstServiceAddr(st.ServiceNet.Prefix) {
		return "", fmt.Errorf("the service subnet %v has allocated addresses; it cannot be changed", st.ServiceNet.Prefix)
	}
	if len(st.RetiredServices) > 0 {
		return "", errors.New("services were registered before; the service subnet cannot be changed")
	}
	st.ServiceNet = ServiceSubnet{Prefix: p, Next: firstServiceAddr(p)}
	if err := st.checkRegistryRoom(); err != nil {
		return "", err
	}
	return fmt.Sprintf("service subnet %v: %d addresses (%v reserved for the resolver)\n", p, st.ServiceNet.addresses(), st.ServiceNet.ServiceResolver()), st.Validate()
}

// resolveQualified splits ACCOUNT/NAME and finds the account.
func (st *State) resolveQualified(qname, what string) (*Account, string, error) {
	account, name, ok := strings.Cut(qname, "/")
	if !ok {
		return nil, "", fmt.Errorf("want ACCOUNT/%s, not %q", what, qname)
	}
	a := st.AccountByName(account)
	if a == nil {
		return nil, "", fmt.Errorf("no account %s", account)
	}
	return a, name, nil
}

// serviceNamed finds ACCOUNT/NAME's live service.
func (st *State) serviceNamed(qname string) (*Service, error) {
	a, name, err := st.resolveQualified(qname, "SERVICE")
	if err != nil {
		return nil, err
	}
	x := st.serviceByName(a.ID, name)
	if x == nil {
		return nil, fmt.Errorf("account %s has no service %s", a.Name, name)
	}
	return x, nil
}

// provider resolves a ServiceRequest's provider and target: the relay
// with an upstream, or ACCOUNT/DEVICE with a port at its tunnel address,
// by default the service's port.
func (st *State) provider(req *ServiceRequest, port uint16) (kind int, device ID, target string, err error) {
	if req.Provider == "relay" {
		if req.Target == "" {
			return 0, ID{}, "", errors.New("a relay service needs -upstream tcp:IP:PORT or unix:PATH")
		}
		return ProviderRelay, ID{}, req.Target, checkTarget(ProviderRelay, req.Target)
	}
	if req.Provider == "" {
		return 0, ID{}, "", errors.New("give a provider: relay, or ACCOUNT/DEVICE")
	}
	a, dname, err := st.resolveQualified(req.Provider, "DEVICE")
	if err != nil {
		return 0, ID{}, "", err
	}
	d := st.device(a.ID, dname)
	switch {
	case d == nil:
		return 0, ID{}, "", fmt.Errorf("account %s has no device %s", a.Name, dname)
	case !d.Bound():
		return 0, ID{}, "", fmt.Errorf("device %s/%s is not bound to a key (enroll it with an invite)", a.Name, dname)
	}
	target = req.Target
	if target == "" {
		target = "port:" + strconv.Itoa(int(port))
	}
	if !strings.HasPrefix(target, "port:") {
		return 0, ID{}, "", errors.New("a device service needs a port at the device (port:PORT), not an upstream or label")
	}
	return ProviderDevice, d.ID, target, checkTarget(ProviderDevice, target)
}

func expiry(now time.Time, ttl time.Duration) (time.Time, error) {
	switch {
	case ttl < 0 || ttl > MaxServiceTTL:
		return time.Time{}, fmt.Errorf("ttl %v: want at most %v", ttl, MaxServiceTTL)
	case ttl == 0:
		return time.Time{}, nil
	}
	return now.Add(ttl).UTC().Truncate(time.Second), nil
}

// AddService registers ACCOUNT/NAME at the next address of the service
// subnet, with a provider and no grants.
func AddService(st *State, qname string, req *ServiceRequest, now time.Time) (string, error) {
	if req == nil {
		req = &ServiceRequest{}
	}
	a, name, err := st.resolveQualified(qname, "SERVICE")
	if err != nil {
		return "", err
	}
	acct, dnsOK := dnsAccount(a.Name)
	switch {
	case !st.ServiceNet.Prefix.IsValid():
		return "", errors.New("no service subnet: set one with services subnet PREFIX")
	case !ValidServiceName(name):
		return "", fmt.Errorf("invalid service name %q (a DNS label: lowercase letters, digits and inner '-'; at most %d)", name, MaxNameLen)
	case !dnsOK:
		return "", fmt.Errorf("account %s cannot hold services: its name is not a DNS name (letters, digits, inner '-', and '.' between labels)", a.Name)
	case st.serviceByName(a.ID, name) != nil:
		return "", fmt.Errorf("account %s already has a service %s", a.Name, name)
	case st.NameTaken(name + "." + acct):
		return "", fmt.Errorf("service name %s.%s is taken or was registered before; a retired name is never reused", name, acct)
	case req.Port == 0:
		return "", errors.New("give the service's port (-port)")
	}
	if c := st.ServiceCapacity(); c.Services() <= 0 {
		what, _ := c.limit()
		return "", fmt.Errorf("no service capacity left: out of %s", what)
	}
	kind, dev, target, err := st.provider(req, req.Port)
	if err != nil {
		return "", err
	}
	exp, err := expiry(now, req.TTL)
	if err != nil {
		return "", err
	}
	x := &Service{ID: NewServiceID(), Account: a.ID, Name: name, Addr: st.ServiceNet.Next, Port: req.Port,
		Provider: kind, Device: dev, Target: target, Gen: 1, Created: now.UTC().Truncate(time.Second), Expires: exp}
	st.ServiceNet.Next = st.ServiceNet.Next.Next()
	st.Services = append(st.Services, x)
	if err := st.checkRegistryRoom(); err != nil {
		return "", err
	}
	out := fmt.Sprintf("added service %s (%s) at %v:%d (%v)\n", qname, name+"."+acct, x.Addr, x.Port, x.ID)
	out += capacityWarning(st.ServiceCapacity(), st.ServiceNet.addresses())
	return out, st.Validate()
}

// capacityWarning warns when a resource is below a tenth of its total
// (addresses, of the subnet's), or bytes run low, naming which.
func capacityWarning(c Capacity, addresses int) string {
	var w []string
	if c.Addresses < addresses/10 {
		w = append(w, fmt.Sprintf("%d subnet addresses left, never reused", c.Addresses))
	}
	if c.Lifetime < MaxServiceLifetime/10 {
		w = append(w, fmt.Sprintf("%d lifetime registrations left, never reused", c.Lifetime))
	}
	if c.Live < MaxServices/10 {
		w = append(w, fmt.Sprintf("%d live service slots left", c.Live))
	}
	if c.Bytes < RegistryHeadroom {
		w = append(w, fmt.Sprintf("%d bytes left for registry records", c.Bytes))
	}
	if len(w) == 0 {
		return ""
	}
	return "warning: " + strings.Join(w, "; ") + "\n"
}

// RemoveService deletes a service and its grants, and retires its name
// and address.
func RemoveService(st *State, qname string, now time.Time) (string, error) {
	x, err := st.serviceNamed(qname)
	if err != nil {
		return "", err
	}
	name := st.CanonicalName(x)
	st.retireService(x, now)
	return fmt.Sprintf("removed service %s; its name %s and address %v are retired\n", qname, name, x.Addr), st.Validate()
}

// SetServiceProvider assigns a service's provider and target, keeping
// its ID, address and name, and advances its generation, which closes
// its connections (§3.2). It is how the operator re-approves a service
// whose device was revoked.
func SetServiceProvider(st *State, qname string, req *ServiceRequest) (string, error) {
	x, err := st.serviceNamed(qname)
	if err != nil {
		return "", err
	}
	if req == nil {
		req = &ServiceRequest{}
	}
	kind, dev, target, err := st.provider(req, x.Port)
	if err != nil {
		return "", err
	}
	x.Provider, x.Device, x.Target = kind, dev, target
	x.Gen++
	if err := st.checkRegistryRoom(); err != nil {
		return "", err
	}
	return fmt.Sprintf("service %s is provided by %s (%s), generation %d\n", qname, req.Provider, target, x.Gen), st.Validate()
}

// principal resolves a grant's ACCOUNT/DEVICE, or ACCOUNT for every
// key-bound device of the account.
func (st *State) principal(p string) (device, account ID, err error) {
	if name, dname, ok := strings.Cut(p, "/"); ok {
		a := st.AccountByName(name)
		if a == nil {
			return ID{}, ID{}, fmt.Errorf("no account %s", name)
		}
		d := st.device(a.ID, dname)
		switch {
		case d == nil:
			return ID{}, ID{}, fmt.Errorf("account %s has no device %s", name, dname)
		case !d.Bound():
			return ID{}, ID{}, fmt.Errorf("device %s is not bound to a key (enroll it with an invite)", p)
		}
		return d.ID, ID{}, nil
	}
	a := st.AccountByName(p)
	if a == nil {
		return ID{}, ID{}, fmt.Errorf("no account %s", p)
	}
	return ID{}, a.ID, nil
}

// GrantService lets a device, or every key-bound device of an account,
// connect to a service.
func GrantService(st *State, qname, principal string, req *ServiceRequest, now time.Time) (string, error) {
	x, err := st.serviceNamed(qname)
	if err != nil {
		return "", err
	}
	dev, acct, err := st.principal(principal)
	if err != nil {
		return "", err
	}
	if slices.ContainsFunc(st.Grants, func(g *Grant) bool { return g.Service == x.ID && g.Device == dev && g.Account == acct }) {
		return "", fmt.Errorf("%s already has a grant for %s (ungrant it to change its expiry)", principal, qname)
	}
	if len(st.Grants) >= MaxGrants {
		return "", fmt.Errorf("no grant capacity left (%d grants)", MaxGrants)
	}
	var ttl time.Duration
	if req != nil {
		ttl = req.TTL
	}
	exp, err := expiry(now, ttl)
	if err != nil {
		return "", err
	}
	st.Grants = append(st.Grants, &Grant{ID: NewID(), Service: x.ID, Device: dev, Account: acct,
		Created: now.UTC().Truncate(time.Second), Expires: exp})
	x.Gen++
	if err := st.checkRegistryRoom(); err != nil {
		return "", err
	}
	return fmt.Sprintf("granted %s access to %s\n", principal, qname), st.Validate()
}

// UngrantService removes a principal's grant for a service.
func UngrantService(st *State, qname, principal string) (string, error) {
	x, err := st.serviceNamed(qname)
	if err != nil {
		return "", err
	}
	dev, acct, err := st.principal(principal)
	if err != nil {
		// A device that is gone has no grant left to remove.
		return "", err
	}
	n := len(st.Grants)
	st.Grants = slices.DeleteFunc(st.Grants, func(g *Grant) bool { return g.Service == x.ID && g.Device == dev && g.Account == acct })
	if len(st.Grants) == n {
		return "", fmt.Errorf("%s has no grant for %s", principal, qname)
	}
	x.Gen++
	return fmt.Sprintf("removed %s's grant for %s\n", principal, qname), st.Validate()
}

// ListServices describes the registry: its subnet, its status for a
// relay apart from avoid (when known), its capacity by resource, each
// service with its provider and grants, and the retired names.
func ListServices(st *State, avoid ...netip.Prefix) string {
	var b strings.Builder
	if !st.ServiceNet.Prefix.IsValid() {
		return "no service subnet\n"
	}
	fmt.Fprintf(&b, "service subnet %v, resolver %v\n", st.ServiceNet.Prefix, st.ServiceNet.ServiceResolver())
	switch {
	case avoid == nil:
		b.WriteString("status: not checked against a running relay's networks\n")
	case st.ServiceStatus(avoid...) != nil:
		fmt.Fprintf(&b, "status: DISABLED: %v\n", st.ServiceStatus(avoid...))
	default:
		b.WriteString("status: active\n")
	}
	c := st.ServiceCapacity()
	what, _ := c.limit()
	fmt.Fprintf(&b, "capacity: %d more services, limited by %s\n", c.Services(), what)
	fmt.Fprintf(&b, "  live services %d of %d; subnet addresses %d left of %d; lifetime registrations %d of %d; grants %d of %d; %d bytes before the revocation headroom\n",
		len(st.Services), MaxServices, c.Addresses, st.ServiceNet.addresses(), len(st.Services)+len(st.RetiredServices), MaxServiceLifetime,
		len(st.Grants), MaxGrants, c.Bytes)
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	devName := func(id ID) string {
		d := st.DeviceByID(id)
		if d == nil {
			return id.String()
		}
		if a := st.AccountByID(d.Account); a != nil {
			return a.Name + "/" + d.Name
		}
		return d.Name
	}
	for _, x := range st.Services {
		prov := "none (re-approve with services provider)"
		switch x.Provider {
		case ProviderRelay:
			prov = "relay " + x.Target
		case ProviderDevice:
			prov = devName(x.Device) + " " + x.Target
		}
		exp := ""
		if !x.Expires.IsZero() {
			exp = ", expires " + stamp(x.Expires)
		}
		fmt.Fprintf(tw, "%s\t%s\t%v:%d\t%v\tprovider %s, generation %d%s\n", st.QualifiedName(x), st.CanonicalName(x), x.Addr, x.Port, x.ID, prov, x.Gen, exp)
		for _, g := range st.Grants {
			if g.Service != x.ID {
				continue
			}
			who := devName(g.Device)
			if !g.Account.IsZero() {
				who = "account "
				if a := st.AccountByID(g.Account); a != nil {
					who += a.Name
				} else {
					who += g.Account.String()
				}
			}
			gexp := ""
			if !g.Expires.IsZero() {
				gexp = ", expires " + stamp(g.Expires)
			}
			fmt.Fprintf(tw, "  grant\t%s\t\t%v\tcreated %s%s\n", who, g.ID, stamp(g.Created), gexp)
		}
	}
	tw.Flush()
	if n := len(st.RetiredServices); n > 0 {
		fmt.Fprintf(&b, "%d retired service names\n", n)
	}
	return b.String()
}
