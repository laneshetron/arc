package invite

import (
	"bytes"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func sample() *Invite {
	v := &Invite{Carriers: CarrierUDP | CarrierTLS, Addr: netip.MustParseAddr("203.0.113.7"), UDPPort: 4433, TLSPort: 443,
		Fingerprint: "chrome", ServerName: "s3.amazonaws.com"}
	for i := range v.RelayKey {
		v.RelayKey[i] = byte(i)
	}
	copy(v.ID[:], "invite01")
	v.Secret = []byte("0123456789abcdef")
	return v
}

// sample2 is sample as a version 2 invite, with a 32-byte secret.
func sample2() *Invite {
	v := sample()
	v.PSK, v.Secret = true, []byte("0123456789abcdef0123456789ABCDEF")
	return v
}

func TestRoundTrip(t *testing.T) {
	for _, v := range []*Invite{
		sample(),
		{Carriers: CarrierUDP, Addr: netip.MustParseAddr("2001:db8::1"), UDPPort: 1, Secret: make([]byte, 16)},
		{Carriers: CarrierFront, Addr: netip.MustParseAddr("192.0.2.1"), FrontPort: 443, ServerName: "front.example", Secret: make([]byte, 16)},
		sample2(),
	} {
		s := v.String()
		got, err := Parse(" " + s + "\n")
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("round trip:\n got %+v\nwant %+v", got, v)
		}
	}
	// About 120 characters with UDP, TLS and a 16-byte cover (§3.3).
	if n := len(sample().String()); n > 130 {
		t.Errorf("invite is %d characters", n)
	}
}

// TestVersion2: a version 2 invite is version 1's layout with a 32-byte
// secret, 22 characters longer (spec/psk-handshake.md §4.4), and a secret
// of the other version's length is refused either way.
func TestVersion2(t *testing.T) {
	v1, v2 := sample(), sample2()
	if d := len(v2.String()) - len(v1.String()); d != 22 {
		t.Errorf("version 2 is %d characters longer:\n%s\n%s", d, v1, v2)
	}
	for _, v := range []*Invite{
		func() *Invite { v := sample(); v.PSK = true; return v }(),
		func() *Invite { v := sample2(); v.PSK = false; return v }(),
	} {
		if v.Validate() == nil {
			t.Errorf("valid with a %d-byte secret at version 2 %v", len(v.Secret), v.PSK)
		}
	}
}

func TestParseRejects(t *testing.T) {
	s := sample().String()
	// A transcription error: one character changed.
	b := []byte(s)
	i := len(Prefix) + 10
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	if _, err := Parse(string(b)); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("mistyped invite: %v", err)
	}
	for _, bad := range []string{"", "arc2:" + s[len(Prefix):], s[:len(s)-4], "arc1:!!!"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) succeeded", bad)
		}
	}
	for _, v := range []*Invite{
		{Carriers: 0, Addr: netip.MustParseAddr("192.0.2.1"), Secret: make([]byte, 16)},
		{Carriers: CarrierTLS | CarrierFront, Addr: netip.MustParseAddr("192.0.2.1"), TLSPort: 1, FrontPort: 1, ServerName: "x"},
		{Carriers: CarrierTLS, Addr: netip.MustParseAddr("192.0.2.1"), TLSPort: 443},
		{Carriers: CarrierUDP, Addr: netip.MustParseAddr("192.0.2.1")},
		{Carriers: CarrierUDP, Addr: netip.MustParseAddr("192.0.2.1"), UDPPort: 1, Fingerprint: "netscape"},
	} {
		if v.Validate() == nil {
			t.Errorf("valid: %+v", v)
		}
	}
}

func TestEnrollmentCredential(t *testing.T) {
	for _, tc := range []struct {
		secret string
		magic  string
	}{{"0123456789abcdef", enrollMagic}, {"0123456789abcdef0123456789ABCDEF", enrollMagic2}} {
		e := &Enrollment{Token: NewToken(), Name: "laptop", Secret: []byte(tc.secret)}
		copy(e.ID[:], "invite01")
		c := e.Credential()
		if !IsEnrollment(c) || IsEnrollment(e.Token) || !bytes.HasPrefix(c, []byte(tc.magic)) {
			t.Fatal("enrollment not told apart from a token")
		}
		got, err := ParseEnrollment(c)
		if err != nil || !reflect.DeepEqual(got, e) {
			t.Fatalf("round trip: %+v %v", got, err)
		}
		if len(e.Token) != 43 {
			t.Errorf("token is %d characters", len(e.Token))
		}
		for _, bad := range [][]byte{c[:len(c)-1], append(c, 0), []byte(tc.magic)} {
			if _, err := ParseEnrollment(bad); err == nil {
				t.Errorf("ParseEnrollment(%x) succeeded", bad)
			}
		}
	}
	// A 16-byte secret under the version 2 magic is short, and misparses.
	short := &Enrollment{Token: NewToken(), Name: "x", Secret: make([]byte, 16)}
	c := append([]byte(enrollMagic2), short.Credential()[len(enrollMagic):]...)
	if _, err := ParseEnrollment(c); err == nil {
		t.Error("a version 1 credential under the version 2 magic parsed")
	}
}
