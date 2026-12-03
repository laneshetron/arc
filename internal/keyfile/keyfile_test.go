package keyfile

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/laneshetron/arc/internal/crypto"
)

func TestStaticRoundTrip(t *testing.T) {
	k, _ := crypto.GenerateStaticKey(nil)
	priv, err := Decode32(Encode(k.Private) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	again, err := StaticFromPrivate(priv)
	if err != nil || !bytes.Equal(again.Public, k.Public) {
		t.Fatalf("public key mismatch: %v", err)
	}
	if _, err := Decode32(Encode([]byte("short"))); err == nil {
		t.Error("accepted a short key")
	}
}

func TestLoadOrCreateSecretPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	a, err := LoadOrCreateSecret(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateSecret(path)
	if err != nil || a != b || a == ([32]byte{}) {
		t.Fatalf("secret not persisted: %v", err)
	}
}

// TestCreateSecret: a psk_key is made once and only read after: a missing
// file is an error, never a fresh key (spec/psk-handshake.md §4.1).
func TestCreateSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "psk.key")
	if _, err := LoadSecret(path); err == nil {
		t.Fatal("LoadSecret of a missing file succeeded")
	}
	if err := CreateSecret(path); err != nil {
		t.Fatal(err)
	}
	a, err := LoadSecret(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CreateSecret(path); err == nil {
		t.Error("CreateSecret overwrote an existing file")
	}
	if b, _ := LoadSecret(path); b != a {
		t.Error("the secret changed")
	}
}
