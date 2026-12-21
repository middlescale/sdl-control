package control

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestManifestSignaturePreservesRawPayload(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	trusted := map[string]ed25519.PublicKey{"test": key.Public().(ed25519.PublicKey)}
	// The signing layer preserves bytes, including any unknown protobuf fields.
	payload := []byte{8, 1, 0xa0, 6, 7}
	e, err := signManifest("test", key, payload)
	if err != nil {
		t.Fatal(err)
	}
	payload[0] ^= 1
	if bytes.Equal(e.Payload, payload) {
		t.Fatal("envelope aliases caller payload")
	}
	if hex.EncodeToString(e.Signature) != "ddcc403c0ae6ddc75e20f7b64d326afcfa9be9ca8e3d18939172522692b87f083888065294852afcc80dd7037bedf59283d9f8a315749ba8182ed2c231724104" {
		t.Fatal("cross-language signing vector changed")
	}
	if err := verifyManifest(&e, trusted); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*manifestEnvelope){
		func(e *manifestEnvelope) { e.Payload = payload },
		func(e *manifestEnvelope) { e.KeyId = "unknown" },
		func(e *manifestEnvelope) { e.Alg = "other" },
		func(e *manifestEnvelope) { e.Signature = ed25519.Sign(key, e.Payload) },
	} {
		bad := proto.Clone(&e).(*manifestEnvelope)
		mutate(bad)
		if verifyManifest(bad, trusted) == nil {
			t.Fatal("accepted invalid envelope")
		}
	}
	if _, err := signManifest("test", key, make([]byte, maxManifestPayload+1)); err == nil {
		t.Fatal("accepted oversized payload")
	}
}
