package session

import (
	"bytes"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/wire"
)

// pskRelayConfig is a relay that knows psk for the test client's static key
// under PSK ID zero (spec/psk-handshake.md §4.2).
func pskRelayConfig(psk crypto.PSK) RelayConfig {
	rc := defaultRelayConfig()
	rc.LookupPSK = func(static []byte, id crypto.PSKID) (crypto.PSK, crypto.PSKOwner, bool) {
		return psk, crypto.PSKOwner{Kind: crypto.DeviceOwner, ID: [8]byte{1}}, id == crypto.PSKID{} && bytes.Equal(static, clientKey.Public)
	}
	return rc
}

// TestPSKSessionEstablishes: a version 2 client and a relay holding its PSK
// open a session as version 1 does, with 130-byte INITs.
func TestPSKSessionEstablishes(t *testing.T) {
	psk := crypto.PSK{1, 2, 3}
	n := newNetwork(t, 700, pskRelayConfig(psk), ClientConfig{PSK: &psk})
	inits := 0
	n.tap = func(toRelay bool, d []byte) {
		if toRelay && d[0] == byte(wire.TypeHandshakeInit) {
			inits++
			if len(d) != wire.HandshakeInit2Len || d[1] != wire.Version2 {
				t.Errorf("INIT of %d bytes, version %d", len(d), d[1])
			}
		}
	}
	n.establish()
	if inits == 0 {
		t.Error("no INIT seen")
	}
}

// TestPSKVersion2DroppedWithoutPSKs: a relay with no PSKs drops version 2
// INITs before any work, unanswered, as it would an unknown version: no
// cookie, no Diffie-Hellman, no failure to log.
func TestPSKVersion2DroppedWithoutPSKs(t *testing.T) {
	psk := crypto.PSK{1}
	rc := defaultRelayConfig()
	rc.AlwaysRequireCookie = true // an answered INIT would get a cookie
	n := newNetwork(t, 701, rc, ClientConfig{PSK: &psk})
	answered := 0
	n.tap = func(toRelay bool, d []byte) {
		if !toRelay {
			answered++
		}
	}
	n.runFor(3 * time.Second)
	if st := n.relay.Stats(); answered != 0 || st.Handshakes != 0 || st.CookiesSent != 0 || st.HandshakeFailures != 0 {
		t.Errorf("relay answered %d datagrams; stats %+v", answered, st)
	}
	if n.client.State() == StateActive {
		t.Error("client became active")
	}
}

// TestPSKWrongKeyNeverEstablishes: a client whose PSK the relay does not
// hold, as an attacker who broke X25519 would be, gets a decoy answer it
// cannot use. Every answer to the same INIT is the same bytes, so a prober
// learns nothing from repeats either.
func TestPSKWrongKeyNeverEstablishes(t *testing.T) {
	for _, tc := range []struct {
		name string
		rc   RelayConfig
	}{
		{"relay has another PSK", pskRelayConfig(crypto.PSK{2})},
		{"relay has none for this client", func() RelayConfig {
			rc := defaultRelayConfig()
			rc.LookupPSK = func([]byte, crypto.PSKID) (crypto.PSK, crypto.PSKOwner, bool) {
				return crypto.PSK{}, crypto.PSKOwner{}, false
			}
			return rc
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			psk := crypto.PSK{1}
			n := newNetwork(t, 702, tc.rc, ClientConfig{PSK: &psk})
			resps := map[string]int{}
			n.tap = func(toRelay bool, d []byte) {
				if !toRelay && d[0] == byte(wire.TypeHandshakeResp) {
					resps[string(d)]++
				}
			}
			n.runFor(5 * time.Second)
			if n.client.State() == StateActive {
				t.Fatal("client became active without the relay's PSK")
			}
			if len(resps) == 0 {
				t.Fatal("relay did not answer")
			}
			// One INIT per 10 s attempt, so within 5 s there is one, and
			// every answer to it repeats the first.
			if len(resps) != 1 {
				t.Errorf("%d distinct responses to one INIT", len(resps))
			}
			if n.relay.Stats().RespRetransmits == 0 {
				t.Error("repeats were not answered from the cache")
			}
		})
	}
}

// TestRequirePSKDropsVersion1: with RequirePSK the relay answers only
// version 2, and a version 1 client hears nothing at all.
func TestRequirePSKDropsVersion1(t *testing.T) {
	psk := crypto.PSK{1, 2, 3}
	rc := pskRelayConfig(psk)
	rc.RequirePSK = true
	n := newNetwork(t, 703, rc, ClientConfig{})
	answered := 0
	n.tap = func(toRelay bool, d []byte) {
		if !toRelay {
			answered++
		}
	}
	n.runFor(3 * time.Second)
	if st := n.relay.Stats(); answered != 0 || st.Handshakes != 0 {
		t.Errorf("version 1 client: relay answered %d, stats %+v", answered, st)
	}

	n = newNetwork(t, 704, rc, ClientConfig{PSK: &psk})
	n.establish()
}
