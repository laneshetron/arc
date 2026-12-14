package accounts

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// registry builds a state with a service subnet and two accounts: ops,
// with a key-bound device ops/laptop, and alexei, with a key-bound
// device alexei/desktop and an unbound (legacy) one alexei/old.
func registry(t *testing.T) *State {
	t.Helper()
	st := &State{}
	for _, a := range []string{"ops", "alexei"} {
		if _, err := AddAccount(st, a, false, 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"ops/laptop", "alexei/desktop", "alexei/old"} {
		a, name, _ := strings.Cut(d, "/")
		if _, _, err := AddToken(st, a, name, t0); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range st.Devices {
		if d.Name != "old" {
			d.Key = make([]byte, 32)
			d.Key[0] = byte(len(d.Name))
		}
	}
	if _, err := SetServiceSubnet(st, "10.78.0.0/16"); err != nil {
		t.Fatal(err)
	}
	return st
}

func dev(t *testing.T, st *State, qname string) *Device {
	t.Helper()
	a, name, _ := strings.Cut(qname, "/")
	d := st.device(st.AccountByName(a).ID, name)
	if d == nil {
		t.Fatalf("no device %s", qname)
	}
	return d
}

func mustService(t *testing.T, st *State, qname string, req *ServiceRequest) *Service {
	t.Helper()
	if _, err := AddService(st, qname, req, t0); err != nil {
		t.Fatalf("add %s: %v", qname, err)
	}
	x, err := st.serviceNamed(qname)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestServiceRecordsRoundTrip(t *testing.T) {
	st := registry(t)
	if data := (&State{}).Marshal(); !strings.HasPrefix(string(data), header+" ") {
		t.Errorf("a state without a registry is not version 2: %q", data)
	}
	mustService(t, st, "ops/mailbox", &ServiceRequest{Port: 443, Provider: "relay", Target: "unix:/run/mailbox.sock", TTL: time.Hour})
	mustService(t, st, "alexei/ssh", &ServiceRequest{Port: 22, Provider: "alexei/desktop"})
	if _, err := GrantService(st, "alexei/ssh", "ops/laptop", &ServiceRequest{TTL: 24 * time.Hour}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantService(st, "ops/mailbox", "alexei", nil, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := AddService(st, "ops/gone", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:8080"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveService(st, "ops/gone", t0); err != nil {
		t.Fatal(err)
	}
	data := st.Marshal()
	if !strings.HasPrefix(string(data), headerV3+" ") || !strings.Contains(string(data), "service_net=10.78.0.0/16 service_next=10.78.0.5") {
		t.Errorf("header:\n%s", data)
	}
	got, err := Parse(data, t0)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if again := got.Marshal(); string(again) != string(data) {
		t.Errorf("round trip changed it:\n%s\n---\n%s", data, again)
	}
	ssh, _ := got.serviceNamed("alexei/ssh")
	if ssh.Addr != netip.MustParseAddr("10.78.0.3") || ssh.Target != "port:22" || ssh.Provider != ProviderDevice ||
		len(got.Grants) != 2 || len(got.RetiredServices) != 1 || got.RetiredServices[0].Name != "gone.ops" {
		t.Errorf("parsed %+v", got)
	}
	// A device's label target, from before phase 4, still loads: it
	// reaches nothing until the service is given a port.
	legacy, err := Parse([]byte(strings.Replace(string(data), "target=port:22 ", "target=label:ssh ", 1)), t0)
	if err != nil {
		t.Fatalf("legacy label target: %v", err)
	}
	if x, _ := legacy.serviceNamed("alexei/ssh"); x.Target != "label:ssh" {
		t.Errorf("legacy target %q", x.Target)
	}

	// Registry records need version 3, and a later version is refused
	// rather than read as a tokens file.
	v2 := strings.Replace(string(data), headerV3, header, 1)
	v2 = strings.Replace(v2, " service_net=10.78.0.0/16 service_next=10.78.0.5", "", 1)
	if _, err := Parse([]byte(v2), t0); err == nil {
		t.Error("parsed service records in a version-2 file")
	}
	if _, err := Parse([]byte("# arc-accounts 4 generation=1 lease=-\n"), t0); err == nil {
		t.Error("parsed a version-4 file")
	}
	// Clone is deep.
	c := got.Clone()
	c.Services[0].Gen = 99
	c.Grants[0].Expires = time.Time{}
	if got.Services[0].Gen == 99 || got.Grants[0].Expires.IsZero() {
		t.Error("Clone shares registry records")
	}
}

func TestServiceSubnet(t *testing.T) {
	for _, bad := range []string{"10.78.0.1/16", "fd00::/64", "10.0.0.0/30", "127.0.0.0/8", "224.0.0.0/8", "nope"} {
		if _, err := SetServiceSubnet(&State{}, bad); err == nil {
			t.Errorf("accepted subnet %s", bad)
		}
	}
	st := registry(t)
	if _, err := SetServiceSubnet(st, "10.79.0.0/24"); err != nil {
		t.Errorf("change before any allocation: %v", err)
	}
	x := mustService(t, st, "ops/web", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:8080"})
	if x.Addr != netip.MustParseAddr("10.79.0.2") || st.ServiceNet.ServiceResolver() != netip.MustParseAddr("10.79.0.1") {
		t.Errorf("first service at %v, resolver %v", x.Addr, st.ServiceNet.ServiceResolver())
	}
	if _, err := SetServiceSubnet(st, "10.80.0.0/24"); err == nil {
		t.Error("changed the subnet with a service in it")
	}
	if _, err := RemoveService(st, "ops/web", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := SetServiceSubnet(st, "10.80.0.0/24"); err == nil {
		t.Error("changed the subnet after a service was retired from it")
	}
	if err := st.CheckServiceSubnet(netip.MustParsePrefix("10.77.0.1/16"), netip.MustParsePrefix("10.79.0.128/25")); err == nil {
		t.Error("overlap not reported")
	}
	if err := st.CheckServiceSubnet(netip.MustParsePrefix("10.77.0.1/16")); err != nil {
		t.Error(err)
	}
	if _, err := SetServiceSubnet(&State{}, "10.77.128.0/24", netip.MustParsePrefix("10.77.0.0/16")); err == nil {
		t.Error("set a subnet inside the tunnel network")
	}
	if _, err := SetServiceSubnet(&State{}, "192.168.0.0/16", netip.MustParsePrefix("192.168.1.10/32")); err == nil {
		t.Error("set a subnet holding a host address")
	}
}

// TestServiceCapacity: addresses are never reused, so a removed service
// does not return its address, and the capacity counts the subnet, the
// live cap and the lifetime budget.
func TestServiceCapacity(t *testing.T) {
	st := registry(t)
	if _, err := SetServiceSubnet(st, "10.78.0.0/29"); err != nil {
		t.Fatal(err)
	}
	// .0 is the network, .1 the resolver, .7 broadcast: .2 to .6 remain.
	if n := st.ServiceCapacity().Services(); n != 5 {
		t.Fatalf("capacity %d, want 5", n)
	}
	for i := range 5 {
		if _, err := AddService(st, "ops/s"+string(rune('a'+i)), &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80"}, t0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := AddService(st, "ops/sf", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80"}, t0); err == nil {
		t.Error("allocated past the subnet")
	}
	if _, err := RemoveService(st, "ops/sa", t0); err != nil {
		t.Fatal(err)
	}
	if n := st.ServiceCapacity().Services(); n != 0 {
		t.Errorf("capacity %d after a removal, want 0: addresses are not reused", n)
	}
	if _, err := AddService(st, "ops/sa", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80"}, t0); err == nil {
		t.Error("reused a retired name")
	}
	if err := st.Validate(); err != nil {
		t.Error(err)
	}

	big := registry(t)
	big.RetiredServices = make([]*Retired, MaxServiceLifetime-1)
	for i := range big.RetiredServices {
		big.RetiredServices[i] = &Retired{Name: "r" + strings.Repeat("x", i%20) + string(rune('a'+i/20%26)) + string(rune('a'+i/520)) + ".ops", At: t0}
	}
	if n := big.ServiceCapacity().Services(); n != 1 {
		t.Fatalf("capacity %d with one lifetime registration left", n)
	}
	out, err := AddService(big, "ops/last", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80"}, t0)
	if err != nil || !strings.Contains(out, "warning") {
		t.Errorf("last registration: %q %v", out, err)
	}
	if _, err := AddService(big, "ops/over", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80"}, t0); err == nil {
		t.Error("registered past the lifetime budget")
	}
}

func TestAddServiceChecks(t *testing.T) {
	relay := func(target string) *ServiceRequest {
		return &ServiceRequest{Port: 80, Provider: "relay", Target: target}
	}
	for name, c := range map[string]struct {
		qname string
		req   *ServiceRequest
	}{
		"no port":              {"ops/a", &ServiceRequest{Provider: "relay", Target: "tcp:127.0.0.1:80"}},
		"no provider":          {"ops/a", &ServiceRequest{Port: 80}},
		"no upstream":          {"ops/a", relay("")},
		"hostname upstream":    {"ops/a", relay("tcp:example.com:80")},
		"zero port upstream":   {"ops/a", relay("tcp:127.0.0.1:0")},
		"any-address":          {"ops/a", relay("tcp:0.0.0.0:80")},
		"relative socket":      {"ops/a", relay("unix:run/x.sock")},
		"relay with label":     {"ops/a", relay("label:x")},
		"device with upstream": {"ops/a", &ServiceRequest{Port: 22, Provider: "alexei/desktop", Target: "tcp:127.0.0.1:22"}},
		"device with label":    {"ops/a", &ServiceRequest{Port: 22, Provider: "alexei/desktop", Target: "label:ssh"}},
		"device port zero":     {"ops/a", &ServiceRequest{Port: 22, Provider: "alexei/desktop", Target: "port:0"}},
		"device port padded":   {"ops/a", &ServiceRequest{Port: 22, Provider: "alexei/desktop", Target: "port:022"}},
		"device port too big":  {"ops/a", &ServiceRequest{Port: 22, Provider: "alexei/desktop", Target: "port:65536"}},
		"relay with port":      {"ops/a", relay("port:22")},
		"legacy provider":      {"ops/a", &ServiceRequest{Port: 22, Provider: "alexei/old"}},
		"unknown provider":     {"ops/a", &ServiceRequest{Port: 22, Provider: "alexei/nope"}},
		"bad name":             {"ops/a b", relay("tcp:127.0.0.1:80")},
		"no account":           {"nobody/a", relay("tcp:127.0.0.1:80")},
		"unqualified":          {"a", relay("tcp:127.0.0.1:80")},
		"ttl too long":         {"ops/a", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80", TTL: 2 * MaxServiceTTL}},
	} {
		st := registry(t)
		if _, err := AddService(st, c.qname, c.req, t0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	st := &State{}
	AddAccount(st, "ops", false, 0)
	if _, err := AddService(st, "ops/a", relay("tcp:127.0.0.1:80"), t0); err == nil {
		t.Error("registered without a service subnet")
	}
	st = registry(t)
	mustService(t, st, "ops/a", relay("tcp:127.0.0.1:80"))
	if _, err := AddService(st, "ops/a", relay("tcp:127.0.0.1:80"), t0); err == nil {
		t.Error("registered a name twice")
	}
	// The same name in another account is another service.
	if x := mustService(t, st, "alexei/a", &ServiceRequest{Port: 22, Provider: "alexei/desktop", Target: "port:2222"}); x.Target != "port:2222" {
		t.Errorf("device target %q", x.Target)
	}
	// By default, the device's port is the service's.
	if x := mustService(t, st, "alexei/b", &ServiceRequest{Port: 8080, Provider: "alexei/desktop"}); x.Target != "port:8080" {
		t.Errorf("default device target %q", x.Target)
	}
}

func TestAuthorizeService(t *testing.T) {
	st := registry(t)
	ssh := mustService(t, st, "alexei/ssh", &ServiceRequest{Port: 22, Provider: "alexei/desktop"})
	web := mustService(t, st, "ops/web", &ServiceRequest{Port: 443, Provider: "relay", Target: "tcp:127.0.0.1:8443"})
	laptop, desktop, old := dev(t, st, "ops/laptop"), dev(t, st, "alexei/desktop"), dev(t, st, "alexei/old")
	if _, err := GrantService(st, "alexei/ssh", "ops/laptop", nil, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantService(st, "ops/web", "alexei", nil, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantService(st, "ops/web", "alexei/old", nil, t0); err == nil {
		t.Error("granted a legacy device")
	}
	sshAt := netip.AddrPortFrom(ssh.Addr, 22)
	webAt := netip.AddrPortFrom(web.Addr, 443)

	if x, err := st.AuthorizeService(laptop.ID, sshAt, t0); err != nil || x != ssh {
		t.Errorf("granted device: %v %v", x, err)
	}
	if x, err := st.AuthorizeService(desktop.ID, webAt, t0); err != nil || x != web {
		t.Errorf("account-wide grant: %v %v", x, err)
	}
	for name, c := range map[string]struct {
		device ID
		dst    netip.AddrPort
	}{
		"ungranted":           {desktop.ID, sshAt},
		"owner without grant": {laptop.ID, webAt},
		"legacy member":       {old.ID, webAt},
		"wrong port":          {laptop.ID, netip.AddrPortFrom(ssh.Addr, 23)},
		"unallocated":         {laptop.ID, ap("10.78.0.200:22")},
		"resolver":            {laptop.ID, ap("10.78.0.1:53")},
		"outside the subnet":  {laptop.ID, ap("10.77.0.1:22")},
		"unknown device":      {NewID(), sshAt},
	} {
		x, err := st.AuthorizeService(c.device, c.dst, t0)
		var why *ServiceDenied
		if x != nil || !errors.Is(err, ErrNoService) || !errors.As(err, &why) || why.Reason == "" {
			t.Errorf("%s: %v %v", name, x, err)
		}
	}

	// Expiry, of a grant and of a registration.
	if _, err := UngrantService(st, "alexei/ssh", "ops/laptop"); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantService(st, "alexei/ssh", "ops/laptop", &ServiceRequest{TTL: time.Hour}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthorizeService(laptop.ID, sshAt, t0.Add(time.Hour)); !errors.Is(err, ErrNoService) {
		t.Errorf("expired grant: %v", err)
	}
	ssh.Expires = t0.Add(time.Minute)
	if _, err := st.AuthorizeService(laptop.ID, sshAt, t0.Add(time.Minute)); !errors.Is(err, ErrNoService) {
		t.Errorf("expired service: %v", err)
	}
	if _, err := UngrantService(st, "alexei/ssh", "ops/laptop"); err != nil {
		t.Fatal(err)
	}
	if _, err := UngrantService(st, "alexei/ssh", "ops/laptop"); err == nil {
		t.Error("ungranted twice")
	}
}

// TestResolveService: a canonical name resolves, in any case, only for a
// device that may connect to the service; an unknown name and one the
// device may not use are refused alike.
func TestResolveService(t *testing.T) {
	st := registry(t)
	web := mustService(t, st, "ops/web", &ServiceRequest{Port: 443, Provider: "relay", Target: "tcp:127.0.0.1:8443"})
	laptop, desktop := dev(t, st, "ops/laptop"), dev(t, st, "alexei/desktop")
	if _, err := GrantService(st, "ops/web", "alexei", nil, t0); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web.ops", "WEB.Ops"} {
		if x, err := st.ResolveService(desktop.ID, name, t0); err != nil || x != web {
			t.Errorf("%s: %v %v", name, x, err)
		}
	}
	for name, c := range map[string]struct {
		device ID
		name   string
	}{
		"ungranted":     {laptop.ID, "web.ops"},
		"unknown":       {desktop.ID, "mail.ops"},
		"account only":  {desktop.ID, "ops"},
		"other account": {desktop.ID, "web.alexei"},
	} {
		if x, err := st.ResolveService(c.device, c.name, t0); x != nil || !errors.Is(err, ErrNoService) {
			t.Errorf("%s: %v %v", name, x, err)
		}
	}
	web.Expires = t0.Add(time.Minute)
	if _, err := st.ResolveService(desktop.ID, "web.ops", t0.Add(time.Minute)); !errors.Is(err, ErrNoService) {
		t.Errorf("expired: %v", err)
	}
}

// TestRevocationDropsServices: revoking a device drops its grants and
// detaches the services it provides, in the same state change, and a
// restore revives neither (service-publication.md §3.4).
func TestRevocationDropsServices(t *testing.T) {
	st := registry(t)
	ssh := mustService(t, st, "alexei/ssh", &ServiceRequest{Port: 22, Provider: "alexei/desktop"})
	mustService(t, st, "ops/web", &ServiceRequest{Port: 443, Provider: "relay", Target: "tcp:127.0.0.1:8443"})
	if _, err := GrantService(st, "alexei/ssh", "ops/laptop", nil, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantService(st, "ops/web", "alexei/desktop", nil, t0); err != nil {
		t.Fatal(err)
	}
	gen := ssh.Gen
	desktop := dev(t, st, "alexei/desktop")
	desktop.Created = t0.Add(-2 * CoolingOff)
	st.AccountByName("alexei").MaxDevices = 3
	// alexei/desktop revokes itself, softly: the operator may restore it.
	if _, err := RevokeByDevice(st, desktop.ID, NewID(), desktop.ID, false, t0); err != nil {
		t.Fatal(err)
	}
	if ssh.Provider != ProviderNone || !ssh.Device.IsZero() || ssh.Gen <= gen || len(st.Grants) != 1 || st.Grants[0].Device != dev(t, st, "ops/laptop").ID {
		t.Fatalf("after revocation: %s", st.Marshal())
	}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthorizeService(dev(t, st, "ops/laptop").ID, netip.AddrPortFrom(ssh.Addr, 22), t0); !errors.Is(err, ErrNoService) {
		t.Errorf("a detached service admitted: %v", err)
	}
	if _, err := Restore(st, "alexei/desktop", t0); err != nil {
		t.Fatal(err)
	}
	if ssh.Provider != ProviderNone || len(st.Grants) != 1 {
		t.Errorf("restore revived registry records: %s", st.Marshal())
	}
	// The operator re-approves the provider explicitly.
	gen = ssh.Gen
	if _, err := SetServiceProvider(st, "alexei/ssh", &ServiceRequest{Provider: "alexei/desktop"}); err != nil {
		t.Fatal(err)
	}
	if ssh.Provider != ProviderDevice || ssh.Gen != gen+1 || ssh.Addr != netip.MustParseAddr("10.78.0.2") {
		t.Errorf("after re-approval: %+v", ssh)
	}
	// An operator revocation and a rotation take the same path.
	if _, err := Rotate(st, "alexei", t0); err != nil {
		t.Fatal(err)
	}
	if ssh.Provider != ProviderNone || st.Validate() != nil {
		t.Errorf("after rotation: %s", st.Marshal())
	}
}

func TestRemoveAccountRetiresServices(t *testing.T) {
	st := registry(t)
	mustService(t, st, "alexei/ssh", &ServiceRequest{Port: 22, Provider: "alexei/desktop"})
	web := mustService(t, st, "ops/web", &ServiceRequest{Port: 443, Provider: "alexei/desktop"})
	mustService(t, st, "ops/api", &ServiceRequest{Port: 443, Provider: "relay", Target: "tcp:127.0.0.1:8443"})
	for _, g := range [][2]string{{"alexei/ssh", "ops/laptop"}, {"ops/api", "alexei"}, {"ops/api", "alexei/desktop"}, {"ops/api", "ops/laptop"}} {
		if _, err := GrantService(st, g[0], g[1], nil, t0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := RemoveAccount(st, "alexei", t0); err != nil {
		t.Fatal(err)
	}
	if err := st.Validate(); err != nil {
		t.Fatalf("%v\n%s", err, st.Marshal())
	}
	if len(st.Services) != 2 || web.Provider != ProviderNone || len(st.Grants) != 1 ||
		len(st.RetiredServices) != 1 || st.RetiredServices[0].Name != "ssh.alexei" {
		t.Errorf("after removal: %s", st.Marshal())
	}
	// A new account of the same name cannot take the retired name.
	AddAccount(st, "alexei", false, 0)
	if _, err := AddService(st, "alexei/ssh", &ServiceRequest{Port: 22, Provider: "relay", Target: "tcp:127.0.0.1:22"}, t0); err == nil {
		t.Error("reused a retired name in a re-created account")
	}
}

func TestPruneServices(t *testing.T) {
	st := registry(t)
	x := mustService(t, st, "ops/tmp", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80", TTL: time.Hour})
	y := mustService(t, st, "ops/web", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:81"})
	GrantService(st, "ops/tmp", "alexei", nil, t0)
	GrantService(st, "ops/web", "alexei", &ServiceRequest{TTL: 30 * time.Minute}, t0)
	gen := y.Gen
	st.Prune(t0.Add(30 * time.Minute))
	if len(st.Grants) != 1 || y.Gen != gen+1 || st.ServiceByID(x.ID) == nil {
		t.Errorf("after the grant expired: %s", st.Marshal())
	}
	st.Prune(t0.Add(time.Hour))
	if st.ServiceByID(x.ID) != nil || len(st.Grants) != 0 || len(st.RetiredServices) != 1 || st.RetiredServices[0].Name != "tmp.ops" {
		t.Errorf("after the service expired: %s", st.Marshal())
	}
	if err := st.Validate(); err != nil {
		t.Error(err)
	}
}

func TestValidateServices(t *testing.T) {
	base := func() *State {
		st := registry(t)
		mustService(t, st, "alexei/ssh", &ServiceRequest{Port: 22, Provider: "alexei/desktop"})
		GrantService(st, "alexei/ssh", "ops/laptop", nil, t0)
		return st
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*State){
		"dangling grant device": func(s *State) { s.Grants[0].Device = NewID() },
		"grant to both":         func(s *State) { s.Grants[0].Account = s.Accounts[0].ID },
		"grant to neither":      func(s *State) { s.Grants[0].Device = ID{} },
		"grant without service": func(s *State) { s.Grants[0].Service = NewServiceID() },
		"dangling provider":     func(s *State) { s.Services[0].Device = NewID() },
		"legacy provider":       func(s *State) { s.Services[0].Device = dev(t, s, "alexei/old").ID },
		"unallocated address":   func(s *State) { s.Services[0].Addr = netip.MustParseAddr("10.78.0.9") },
		"resolver address":      func(s *State) { s.Services[0].Addr = netip.MustParseAddr("10.78.0.1") },
		"outside the subnet":    func(s *State) { s.Services[0].Addr = netip.MustParseAddr("10.77.0.9") },
		"port 0":                func(s *State) { s.Services[0].Port = 0 },
		"retired name live":     func(s *State) { s.RetiredServices = append(s.RetiredServices, &Retired{Name: "ssh.alexei"}) },
		"no subnet":             func(s *State) { s.ServiceNet = ServiceSubnet{} },
		"repeated address": func(s *State) {
			x := *s.Services[0]
			x.ID, x.Name = NewServiceID(), "other"
			s.Services = append(s.Services, &x)
		},
		"repeated ID": func(s *State) { s.Grants[0].ID = s.Accounts[0].ID },
		"no account":  func(s *State) { s.Services[0].Account = NewID() },
	} {
		s := base()
		f(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: valid", name)
		}
	}
}

// TestServicesThroughWriter: the registry's operations commit through
// the writer, and a revocation and its registry changes are one commit.
func TestServicesThroughWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "accounts")
	w := &Writer{Store: FileStore{Path: path}, Holder: "a"}
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	do := func(op string, args []string, sr *ServiceRequest) Response {
		t.Helper()
		resp := Do(ctx, w, Request{Op: op, Args: args, Service: sr}, t0)
		if resp.Error != "" {
			t.Fatalf("%s %v: %s", op, args, resp.Error)
		}
		return resp
	}
	do("add", []string{"ops"}, nil)
	do("add-token", []string{"ops", "laptop"}, nil)
	// Bind the device to a key, as enrollment would.
	if err := w.Commit(ctx, func(st *State) error { st.Devices[0].Key = make([]byte, 32); return nil }); err != nil {
		t.Fatal(err)
	}
	do("service-subnet", []string{"10.78.0.0/16"}, nil)
	do("service-add", []string{"ops/mailbox"}, &ServiceRequest{Port: 443, Provider: "relay", Target: "unix:/run/mailbox.sock"})
	do("service-grant", []string{"ops/mailbox", "ops/laptop"}, nil)
	if out := do("service-list", nil, nil).Output; !strings.Contains(out, "ops/mailbox") || !strings.Contains(out, "ops/laptop") {
		t.Errorf("list:\n%s", out)
	}
	if resp := Do(ctx, w, Request{Op: "service-grant", Args: []string{"ops/mailbox"}}, t0); resp.Error == "" {
		t.Error("grant without a principal accepted")
	}
	do("revoke", []string{"ops/laptop"}, nil)
	st, err := Parse(mustRead(t, path), t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Devices) != 0 || len(st.Grants) != 0 || len(st.Services) != 1 {
		t.Errorf("stored after revoke:\n%s", st.Marshal())
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, _, err := FileStore{Path: path}.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestServiceNames: a service's canonical name, SERVICE.ACCOUNT in
// lowercase, is a DNS name that maps to one service only; uniqueness and
// retirement go by it.
func TestServiceNames(t *testing.T) {
	relay := &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80"}
	st := registry(t)
	for _, a := range []string{"Team", "team", "eng.ops", "a_b", "x..y"} {
		AddAccount(st, a, false, 0)
	}
	for _, bad := range []string{"ops/Mail", "ops/-a", "ops/a-", "ops/a.b", "ops/a_b", "ops/" + strings.Repeat("a", MaxNameLen+1), "ops/"} {
		if _, err := AddService(st, bad, relay, t0); err == nil {
			t.Errorf("registered %s", bad)
		}
	}
	if _, err := AddService(st, "a_b/web", relay, t0); err == nil {
		t.Error("registered a service under an account whose name is not a DNS name")
	}
	if st.AccountByName("x..y") != nil {
		if _, err := AddService(st, "x..y/web", relay, t0); err == nil {
			t.Error("registered a service under an account with an empty label")
		}
	}
	x := mustService(t, st, "Team/web", relay)
	if got := st.CanonicalName(x); got != "web.team" {
		t.Errorf("canonical name %q", got)
	}
	// Team and team differ as accounts but not as DNS names.
	if _, err := AddService(st, "team/web", relay, t0); err == nil {
		t.Error("registered web.team twice, by case")
	}
	if y := mustService(t, st, "eng.ops/web", relay); st.CanonicalName(y) != "web.eng.ops" {
		t.Errorf("dotted account: %q", st.CanonicalName(y))
	}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	// Validate refuses what the operations refuse.
	bad := st.Clone()
	bad.Services = append(bad.Services, &Service{ID: NewServiceID(), Account: bad.AccountByName("team").ID, Name: "web",
		Addr: netip.MustParseAddr("10.78.0.250"), Port: 80, Provider: ProviderRelay, Target: "tcp:127.0.0.1:80", Gen: 1, Created: t0})
	bad.ServiceNet.Next = netip.MustParseAddr("10.78.1.0")
	if err := bad.Validate(); err == nil {
		t.Error("valid with web.team twice")
	}
	// Retirement is by canonical name, so it outlives the account's
	// spelling.
	if _, err := RemoveService(st, "Team/web", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := AddService(st, "team/web", relay, t0); err == nil {
		t.Error("reused retired web.team under another spelling")
	}
	if _, err := RemoveAccount(st, "Team", t0); err != nil {
		t.Fatal(err)
	}
	AddAccount(st, "TEAM", false, 0)
	if _, err := AddService(st, "TEAM/web", relay, t0); err == nil {
		t.Error("reused retired web.team in a re-created account")
	}
	data := st.Marshal()
	if !strings.Contains(string(data), "\nretired web.team ") {
		t.Errorf("retired record:\n%s", data)
	}
	if _, err := Parse(data, t0); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"Web.team", "web", "team/web", "web.a_b", "-x.team"} {
		if _, err := Parse([]byte(string(data)+"retired "+r+" at=2026-11-15T12:00:00Z\n"), t0); err == nil {
			t.Errorf("parsed retired %q", r)
		}
	}
}

// TestServiceTargets: a target is printable ASCII without spaces, so
// every target a change commits reads back as written.
func TestServiceTargets(t *testing.T) {
	long := "/" + strings.Repeat("a", MaxUnixPath-1)
	good := []string{"unix:/run/a=b#c.sock", "unix:" + long, "tcp:127.0.0.1:80", "tcp:[::1]:443", "unix:/run/~x!y.sock"}
	for i, target := range good {
		st := registry(t)
		mustService(t, st, "ops/s"+string(rune('a'+i)), &ServiceRequest{Port: 80, Provider: "relay", Target: target})
		got, err := Parse(st.Marshal(), t0)
		if err != nil {
			t.Errorf("%q: %v", target, err)
			continue
		}
		if got.Services[0].Target != target {
			t.Errorf("%q read back as %q", target, got.Services[0].Target)
		}
	}
	for _, target := range []string{"unix:/run/a\rb", "unix:/run/a b", "unix:/run/a\x00b", "unix:/run/a\tb", "unix:/run/a b",
		"unix:/run/a\nb", "unix:/run/é", "unix:" + long + "a", "unix:/run/a\x7fb"} {
		if _, err := AddService(registry(t), "ops/x", &ServiceRequest{Port: 80, Provider: "relay", Target: target}, t0); err == nil {
			t.Errorf("accepted target %q", target)
		}
	}
	if _, err := AddService(registry(t), "ops/x", &ServiceRequest{Port: 80, Provider: "alexei/desktop", Target: "label:a b"}, t0); err == nil {
		t.Error("accepted a label with NBSP")
	}
}

// TestRenewalPrunesServices: a renewal that only expires a service or a
// grant still updates the gateway's snapshot (OnState), not only the
// store.
func TestRenewalPrunesServices(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "accounts")
	c := &clock{t: t0}
	w := newWriter(t, FileStore{Path: path}, "a", c)
	var applied *State
	w.OnState = func(st *State) { applied = st }
	w.Seed = func() (*State, error) { return registry(t), nil }
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(ctx, func(st *State) error {
		if _, err := AddService(st, "ops/tmp", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:80", TTL: 2 * time.Minute}, c.Now()); err != nil {
			return err
		}
		if _, err := AddService(st, "ops/web", &ServiceRequest{Port: 80, Provider: "relay", Target: "tcp:127.0.0.1:81"}, c.Now()); err != nil {
			return err
		}
		_, err := GrantService(st, "ops/web", "alexei/desktop", &ServiceRequest{TTL: time.Minute}, c.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(applied.Services) != 2 || len(applied.Grants) != 1 {
		t.Fatalf("applied: %s", applied.Marshal())
	}
	renew := func() {
		t.Helper()
		w.mu.Lock()
		defer w.mu.Unlock()
		if err := w.renewLocked(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// A renewal with nothing to prune does not call OnState.
	before := applied
	renew()
	if applied != before {
		t.Error("OnState called for a renewal alone")
	}
	c.Add(time.Minute)
	renew()
	if len(applied.Grants) != 0 || len(applied.Services) != 2 {
		t.Errorf("after the grant expired, applied: %s", applied.Marshal())
	}
	c.Add(time.Minute)
	renew()
	stored, err := Parse(mustRead(t, path), c.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]*State{"stored": stored, "applied": applied} {
		if len(st.Services) != 1 || len(st.RetiredServices) != 1 || st.RetiredServices[0].Name != "tmp.ops" {
			t.Errorf("after the service expired, %s: %s", name, st.Marshal())
		}
	}
}

// TestRegistryHeadroom: registry changes stop short of the store's size
// limit, leaving room for revocations and account removals.
func TestRegistryHeadroom(t *testing.T) {
	defer func(old int) { maxStateSize = old }(maxStateSize)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "accounts")
	w := &Writer{Store: FileStore{Path: path}, Holder: "a"}
	w.Seed = func() (*State, error) { return registry(t), nil }
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	maxStateSize = len(w.State().Marshal()) + RegistryHeadroom + 4096
	do := func(op string, args []string, sr *ServiceRequest) string {
		return Do(ctx, w, Request{Op: op, Args: args, Service: sr}, t0).Error
	}
	var refused string
	for i := 0; i < MaxServices && refused == ""; i++ {
		name := "ops/s" + strconv.Itoa(i)
		if refused = do("service-add", []string{name}, &ServiceRequest{Port: 80, Provider: "relay", Target: "unix:/run/" + strings.Repeat("x", 80)}); refused == "" {
			refused = do("service-grant", []string{name, "alexei"}, nil)
		}
	}
	if !strings.Contains(refused, "revocations") {
		t.Fatalf("refusal %q", refused)
	}
	if n := len(w.State().Marshal()); n > maxStateSize-RegistryHeadroom {
		t.Fatalf("registry grew into the headroom: %d bytes", n)
	}
	if c := w.State().ServiceCapacity(); c.Bytes >= 1024 {
		t.Errorf("capacity %+v: bytes left", c)
	}
	if out := do("service-list", nil, nil); out != "" {
		t.Error(out)
	}
	// A restorable self-revocation keeps a tombstone; an account removal
	// retires its services' names. Both still commit.
	desktop := dev(t, w.State(), "alexei/desktop")
	if err := w.Commit(ctx, func(st *State) error {
		d := st.DeviceByID(desktop.ID)
		d.Created = t0.Add(-2 * CoolingOff)
		st.AccountByName("alexei").MaxDevices = 3
		_, err := RevokeByDevice(st, d.ID, NewID(), d.ID, false, t0)
		return err
	}); err != nil {
		t.Fatalf("revocation near the limit: %v", err)
	}
	if e := do("remove", []string{"ops"}, nil); e != "" {
		t.Fatalf("account removal near the limit: %s", e)
	}
	if st := w.State(); len(st.Services) != 0 || len(st.RetiredServices) == 0 {
		t.Errorf("after removing ops: %d services, %d retired", len(st.Services), len(st.RetiredServices))
	}
}

// TestServiceSubnetPrivate: a service subnet lies wholly within RFC 1918
// or CGNAT space, since clients route it into the tunnel; a stored one
// that does not is kept but disables services.
func TestServiceSubnetPrivate(t *testing.T) {
	for p, ok := range map[string]bool{
		"10.78.0.0/16": true, "172.16.0.0/12": true, "172.31.255.0/24": true, "192.168.200.0/24": true,
		"100.64.0.0/10": true, "100.127.0.0/16": true,
		"198.51.100.0/24": false, "172.0.0.0/8": false, "100.0.0.0/8": false, "11.0.0.0/8": false, "192.0.0.0/8": false,
	} {
		st := &State{}
		_, err := SetServiceSubnet(st, p)
		if (err == nil) != ok {
			t.Errorf("SetServiceSubnet(%s): %v", p, err)
		}
	}
	st := &State{ServiceNet: ServiceSubnet{Prefix: netip.MustParsePrefix("198.51.100.0/24")}}
	if err := st.ServiceStatus(); err == nil || !strings.Contains(err.Error(), "not within") {
		t.Errorf("a public stored subnet: %v", err)
	}
}
