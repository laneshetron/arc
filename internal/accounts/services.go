package accounts

import (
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
// the registry is bounded in records, not only by its subnet.
const (
	MaxServices = 1024 // live registrations
	// MaxServiceLifetime bounds live registrations plus retired names:
	// a retired name is never reused (§3.3), so this is the number of
	// services a relay can ever register, whatever its subnet's size.
	MaxServiceLifetime = 4096
	MaxGrants          = 4096
	MaxServiceTTL      = 365 * 24 * time.Hour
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
	ID       ID
	Account  ID
	Name     string
	Addr     netip.Addr
	Port     uint16
	Provider int
	Device   ID     // the providing device, with ProviderDevice
	Target   string // tcp:IP:PORT or unix:PATH for the relay; label:NAME for a device
	Gen      uint64
	Created  time.Time
	Expires  time.Time // zero: no expiry
}

// A Grant lets one device, or every key-bound device of one account,
// connect to a service through private ingress (§4).
type Grant struct {
	ID      ID
	Service ID
	Device  ID // exactly one of Device and Account is set
	Account ID
	Created time.Time
	Expires time.Time // zero: no expiry
}

// A Retired service's qualified name (ACCOUNT/NAME) is never registered
// again, so stale names cannot reach another resource (§3.3). Its
// address needs no record: addresses are allocated in order and never
// reused, so every address below the subnet's next one that no live
// service holds is retired.
type Retired struct {
	Name string
	At   time.Time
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
	a := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v |= host
	v--
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// ServiceResolver is the subnet's reserved resolver address (§5.3).
func (n ServiceSubnet) ServiceResolver() netip.Addr { return n.Prefix.Addr().Next() }

// addressesLeft is how many addresses remain to allocate.
func (n ServiceSubnet) addressesLeft() int {
	if !n.Prefix.IsValid() || !n.Prefix.Contains(n.Next) {
		return 0
	}
	last := lastServiceAddr(n.Prefix).As4()
	next := n.Next.As4()
	l := int(last[0])<<24 | int(last[1])<<16 | int(last[2])<<8 | int(last[3])
	x := int(next[0])<<24 | int(next[1])<<16 | int(next[2])<<8 | int(next[3])
	return max(0, l-x+1)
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

// ServiceByID returns the service, or nil.
func (s *State) ServiceByID(id ID) *Service {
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

// QualifiedName is the service's ACCOUNT/NAME, or "" if its account is
// gone.
func (s *State) QualifiedName(x *Service) string {
	a := s.AccountByID(x.Account)
	if a == nil {
		return ""
	}
	return a.Name + "/" + x.Name
}

func (s *State) retired(qname string) bool {
	return slices.ContainsFunc(s.RetiredServices, func(r *Retired) bool { return r.Name == qname })
}

// HasServices reports whether the state holds any registry records, and
// so must be written in format version 3.
func (s *State) HasServices() bool {
	return s.ServiceNet.Prefix.IsValid() || len(s.Services) > 0 || len(s.Grants) > 0 || len(s.RetiredServices) > 0
}

// AuthorizeService decides whether device may open a private connection
// to dst at now (§4): dst must be a live, unexpired registration with a
// provider and an unexpired grant naming device, or device's account,
// and device must be key-bound. Every refusal is ErrNoService.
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

// dropDeviceServices removes what a device's removal invalidates: its
// grants, and its provider registrations, which are detached (§3.4).
// Restoring the device revives neither.
func (s *State) dropDeviceServices(device ID) {
	touched := map[ID]bool{}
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
// its services, whose names are retired.
func (s *State) dropAccountServices(a *Account, now time.Time) {
	touched := map[ID]bool{}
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
			s.retireService(x, a.Name+"/"+x.Name, now)
		}
	}
}

// retireService deletes a service and its grants, and retires its name.
func (s *State) retireService(x *Service, qname string, now time.Time) {
	s.Grants = slices.DeleteFunc(s.Grants, func(g *Grant) bool { return g.Service == x.ID })
	s.Services = slices.DeleteFunc(s.Services, func(y *Service) bool { return y == x })
	s.RetiredServices = append(s.RetiredServices, &Retired{Name: qname, At: now.UTC().Truncate(time.Second)})
}

// pruneServices retires expired services and drops expired grants.
func (s *State) pruneServices(now time.Time) {
	touched := map[ID]bool{}
	s.Grants = slices.DeleteFunc(s.Grants, func(g *Grant) bool {
		if !g.Expires.IsZero() && !now.Before(g.Expires) {
			touched[g.Service] = true
			return true
		}
		return false
	})
	for _, x := range slices.Clone(s.Services) {
		if !x.Expires.IsZero() && !now.Before(x.Expires) {
			qname := s.QualifiedName(x)
			if qname == "" {
				qname = x.Account.String() + "/" + x.Name
			}
			s.retireService(x, qname, now)
		} else if touched[x.ID] {
			x.Gen++
		}
	}
}

// ServiceCapacity is how many more services the relay can register: the
// least of its addresses left, its live cap and its lifetime budget.
func (s *State) ServiceCapacity() int {
	return min(s.ServiceNet.addressesLeft(), MaxServices-len(s.Services),
		MaxServiceLifetime-len(s.Services)-len(s.RetiredServices))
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
		if names[r.Name] {
			return fmt.Errorf("retired service %s repeated", r.Name)
		}
		names[r.Name] = true
	}
	for _, x := range s.Services {
		if ids[x.ID] {
			return fmt.Errorf("ID %v repeated", x.ID)
		}
		ids[x.ID] = true
		a := s.AccountByID(x.Account)
		if a == nil {
			return fmt.Errorf("service %v: no account %v", x.ID, x.Account)
		}
		if !ValidName(x.Name) {
			return fmt.Errorf("service %v: invalid name %q", x.ID, x.Name)
		}
		if q := a.Name + "/" + x.Name; names[q] {
			return fmt.Errorf("service %s repeated or retired", q)
		} else {
			names[q] = true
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
// upstream for the relay, a local label for a device (§6).
func checkTarget(provider int, target string) error {
	kind, v, _ := strings.Cut(target, ":")
	switch kind {
	case "tcp":
		ap, err := netip.ParseAddrPort(v)
		if err != nil || ap.Port() == 0 || !ap.Addr().IsValid() || ap.Addr().IsUnspecified() || ap.Addr().Zone() != "" {
			return fmt.Errorf("bad upstream %q (want tcp:IP:PORT)", target)
		}
	case "unix":
		if !filepath.IsAbs(v) || filepath.Clean(v) != v || strings.ContainsAny(v, " \t\n") {
			return fmt.Errorf("bad upstream %q (want unix:/ABSOLUTE/PATH)", target)
		}
	case "label":
		if !ValidName(v) {
			return fmt.Errorf("bad label %q", target)
		}
	default:
		return fmt.Errorf("bad target %q", target)
	}
	switch {
	case provider == ProviderRelay && kind == "label":
		return errors.New("a relay service needs an upstream (tcp:IP:PORT or unix:PATH), not a label")
	case provider == ProviderDevice && kind != "label":
		return errors.New("a device service needs a local label, not an upstream")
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
		x := &Service{ID: id(pos[0]), Account: id(pos[1]), Name: pos[2], Target: opts["target"]}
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
		g := &Grant{ID: id(pos[0]), Service: id(pos[1])}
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
		account, name, cut := strings.Cut(strings.Join(pos, " "), "/")
		if len(pos) != 1 || !cut || !ValidName(account) || !ValidName(name) {
			return true, errors.New("want retired ACCOUNT/NAME at=...")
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
	Target   string        `json:"target,omitempty"`   // the relay's upstream, or a device's label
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
	return fmt.Sprintf("service subnet %v: %d addresses (%v reserved for the resolver)\n", p, st.ServiceCapacity(), st.ServiceNet.ServiceResolver()), st.Validate()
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
// with an upstream, or ACCOUNT/DEVICE with a label, by default name.
func (st *State) provider(req *ServiceRequest, name string) (kind int, device ID, target string, err error) {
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
		target = "label:" + name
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
	switch {
	case !st.ServiceNet.Prefix.IsValid():
		return "", errors.New("no service subnet: set one with services subnet PREFIX")
	case !ValidName(name):
		return "", fmt.Errorf("invalid service name %q (letters, digits, '.', '_', '-'; at most %d)", name, MaxNameLen)
	case st.serviceByName(a.ID, name) != nil:
		return "", fmt.Errorf("account %s already has a service %s", a.Name, name)
	case st.retired(a.Name + "/" + name):
		return "", fmt.Errorf("service %s was registered before; a retired name is never reused", qname)
	case req.Port == 0:
		return "", errors.New("give the service's port (-port)")
	case st.ServiceCapacity() <= 0:
		return "", fmt.Errorf("no service capacity left (%d addresses left in %v, %d of %d services, %d of %d lifetime registrations)",
			st.ServiceNet.addressesLeft(), st.ServiceNet.Prefix, len(st.Services), MaxServices,
			len(st.Services)+len(st.RetiredServices), MaxServiceLifetime)
	}
	kind, dev, target, err := st.provider(req, name)
	if err != nil {
		return "", err
	}
	exp, err := expiry(now, req.TTL)
	if err != nil {
		return "", err
	}
	x := &Service{ID: NewID(), Account: a.ID, Name: name, Addr: st.ServiceNet.Next, Port: req.Port,
		Provider: kind, Device: dev, Target: target, Gen: 1, Created: now.UTC().Truncate(time.Second), Expires: exp}
	st.ServiceNet.Next = st.ServiceNet.Next.Next()
	st.Services = append(st.Services, x)
	out := fmt.Sprintf("added service %s at %v:%d (%v)\n", qname, x.Addr, x.Port, x.ID)
	if left := st.ServiceCapacity(); left < MaxServiceLifetime/10 {
		out += fmt.Sprintf("warning: capacity for %d more services\n", left)
	}
	return out, st.Validate()
}

// RemoveService deletes a service and its grants, and retires its name
// and address.
func RemoveService(st *State, qname string, now time.Time) (string, error) {
	x, err := st.serviceNamed(qname)
	if err != nil {
		return "", err
	}
	st.retireService(x, qname, now)
	return fmt.Sprintf("removed service %s; its name and address %v are retired\n", qname, x.Addr), st.Validate()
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
	kind, dev, target, err := st.provider(req, x.Name)
	if err != nil {
		return "", err
	}
	x.Provider, x.Device, x.Target = kind, dev, target
	x.Gen++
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

// ListServices describes the registry: its subnet and capacity, each
// service with its provider and grants, and the retired names.
func ListServices(st *State) string {
	var b strings.Builder
	if !st.ServiceNet.Prefix.IsValid() {
		return "no service subnet\n"
	}
	fmt.Fprintf(&b, "service subnet %v, resolver %v; capacity for %d more services (%d live of %d, %d of %d lifetime registrations)\n",
		st.ServiceNet.Prefix, st.ServiceNet.ServiceResolver(), st.ServiceCapacity(), len(st.Services), MaxServices,
		len(st.Services)+len(st.RetiredServices), MaxServiceLifetime)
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
		fmt.Fprintf(tw, "%s\t%v:%d\t%v\tprovider %s, generation %d%s\n", st.QualifiedName(x), x.Addr, x.Port, x.ID, prov, x.Gen, exp)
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
			fmt.Fprintf(tw, "  grant\t%s\t%v\tcreated %s%s\n", who, g.ID, stamp(g.Created), gexp)
		}
	}
	tw.Flush()
	if n := len(st.RetiredServices); n > 0 {
		fmt.Fprintf(&b, "%d retired service names\n", n)
	}
	return b.String()
}
