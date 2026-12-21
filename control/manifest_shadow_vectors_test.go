package control

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"sdl-control/protocol/pb"
)

type sharedManifestVectorFile struct {
	Issuer      string            `json:"issuer"`
	NetworkKey  string            `json:"network_key"`
	InstanceHex string            `json:"instance_hex"`
	NowUnixMs   int64             `json:"now_unix_ms"`
	TrustedKeys map[string]string `json:"trusted_keys"`
	Vectors     []sharedVector    `json:"vectors"`
}

type sharedVector struct {
	Name              string `json:"name"`
	Previous          string `json:"previous,omitempty"`
	WireHex           string `json:"wire_hex"`
	ExpectOK          bool   `json:"expect_ok"`
	ExpectErrorKind   string `json:"expect_error_kind,omitempty"`
	ExpectRevision    uint64 `json:"expect_revision,omitempty"`
	ExpectIssuanceSeq uint64 `json:"expect_issuance_seq,omitempty"`
}

func buildSharedManifestVectors(t *testing.T) sharedManifestVectorFile {
	t.Helper()
	seed1 := make([]byte, ed25519.SeedSize)
	seed1[0] = 0x11
	key1 := ed25519.NewKeyFromSeed(seed1)
	pub1 := key1.Public().(ed25519.PublicKey)

	seed2 := make([]byte, ed25519.SeedSize)
	seed2[0] = 0x22
	key2 := ed25519.NewKeyFromSeed(seed2)
	pub2 := key2.Public().(ed25519.PublicKey)

	seed3 := make([]byte, ed25519.SeedSize)
	seed3[0] = 0x33
	key3 := ed25519.NewKeyFromSeed(seed3)

	const (
		issuer     = "control.test"
		networkKey = "sales.ms.net"
		nowMs      = int64(1_700_000_000_000)
	)
	instanceID := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	devAPub := make([]byte, 32)
	devAPub[0] = 0xa1
	devBPub := make([]byte, 32)
	devBPub[0] = 0xb2

	baseConfig := func() *pb.ManifestNetworkConfig {
		return &pb.ManifestNetworkConfig{
			VirtualGateway: 0x0a1a0001, // 10.26.0.1
			VirtualNetmask: 0xffffff00, // 255.255.255.0
			DnsProfile: &pb.DnsProfile{
				Servers:        []string{"10.26.0.1"},
				MatchDomains:   []string{"ms.net"},
				PeerNameDomain: "sales.ms.net",
			},
			Members: []*pb.ManifestMember{
				{
					DeviceId:              "dev-a",
					Name:                  "node-a",
					VirtualIp:             0x0a1a0002,
					DevicePubKey:          devAPub,
					AuthorizedUntilUnixMs: nowMs + 7*24*3600*1000,
					ExitNodeApproved:      false,
				},
				{
					DeviceId:              "dev-b",
					Name:                  "node-b",
					VirtualIp:             0x0a1a0003,
					DevicePubKey:          devBPub,
					AuthorizedUntilUnixMs: nowMs + 7*24*3600*1000,
					ExitNodeApproved:      true,
				},
			},
			Gateways: []*pb.ManifestGateway{
				{
					GatewayId:    "gw-1",
					Endpoint:     "gw1.example.net:443",
					Capabilities: []string{"relay_v1"},
				},
			},
		}
	}

	mustMarshalDet := func(msg proto.Message) []byte {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	signRaw := func(keyID string, priv ed25519.PrivateKey, payload []byte) []byte {
		env, err := signManifest(keyID, priv, payload)
		if err != nil {
			t.Fatal(err)
		}
		return mustMarshalDet(&env)
	}

	// 1. valid_initial
	cfg1 := mustMarshalDet(baseConfig())
	man1 := &pb.NetworkManifest{
		SchemaVersion:     1,
		Issuer:            issuer,
		NetworkKey:        networkKey,
		NetworkInstanceId: instanceID,
		Revision:          1,
		IssuanceSeq:       1,
		IssuedAtUnixMs:    nowMs - 10_000,
		ExpiresAtUnixMs:   nowMs + 3_600_000,
		ConfigPayload:     cfg1,
	}
	raw1 := mustMarshalDet(man1)
	wire1 := signRaw("key-v1", key1, raw1)

	// 2. valid_unknown_optional_fields (unknown field tag 99 in both config and manifest)
	cfg2 := append(append([]byte(nil), cfg1...), protowire.AppendTag(nil, 99, protowire.VarintType)...)
	cfg2 = protowire.AppendVarint(cfg2, 42)
	man2 := &pb.NetworkManifest{
		SchemaVersion:     1,
		Issuer:            issuer,
		NetworkKey:        networkKey,
		NetworkInstanceId: instanceID,
		Revision:          2,
		IssuanceSeq:       2,
		IssuedAtUnixMs:    nowMs - 5_000,
		ExpiresAtUnixMs:   nowMs + 3_600_000,
		ConfigPayload:     cfg2,
	}
	raw2 := mustMarshalDet(man2)
	raw2 = protowire.AppendTag(raw2, 99, protowire.BytesType)
	raw2 = protowire.AppendString(raw2, "future-optional")
	wire2 := signRaw("key-v1", key1, raw2)

	// 3. valid_pure_renewal_same_bytes (same revision=2, seq=3, identical cfg2 bytes!)
	man3 := &pb.NetworkManifest{
		SchemaVersion:     1,
		Issuer:            issuer,
		NetworkKey:        networkKey,
		NetworkInstanceId: instanceID,
		Revision:          2,
		IssuanceSeq:       3,
		IssuedAtUnixMs:    nowMs - 1_000,
		ExpiresAtUnixMs:   nowMs + 7_200_000,
		ConfigPayload:     cfg2,
	}
	wire3 := signRaw("key-v1", key1, mustMarshalDet(man3))

	// 4. valid_key_rotation (key-v2 in trusted set, rev=2, seq=4, same cfg2 bytes)
	man4 := &pb.NetworkManifest{
		SchemaVersion:     1,
		Issuer:            issuer,
		NetworkKey:        networkKey,
		NetworkInstanceId: instanceID,
		Revision:          2,
		IssuanceSeq:       4,
		IssuedAtUnixMs:    nowMs,
		ExpiresAtUnixMs:   nowMs + 10_800_000,
		ConfigPayload:     cfg2,
	}
	wire4 := signRaw("key-v2", key2, mustMarshalDet(man4))

	// 5. reject_unknown_required_policy
	cfgReq := baseConfig()
	cfgReq.RequiredCapabilities = []string{"future_acl_v2"}
	manReq := &pb.NetworkManifest{
		SchemaVersion:     1,
		Issuer:            issuer,
		NetworkKey:        networkKey,
		NetworkInstanceId: instanceID,
		Revision:          3,
		IssuanceSeq:       5,
		IssuedAtUnixMs:    nowMs,
		ExpiresAtUnixMs:   nowMs + 3_600_000,
		ConfigPayload:     mustMarshalDet(cfgReq),
	}
	wireReq := signRaw("key-v1", key1, mustMarshalDet(manReq))

	// 6. reject_wrong_issuer
	manIssuer := proto.Clone(man1).(*pb.NetworkManifest)
	manIssuer.Issuer = "evil.issuer"
	wireIssuer := signRaw("key-v1", key1, mustMarshalDet(manIssuer))

	// 7. reject_wrong_domain_signature
	wrongDomainSig := ed25519.Sign(key1, append([]byte("sdl-gateway-ticket-v1\x00"), raw1...))
	wireWrongDomain := mustMarshalDet(&pb.SignedNetworkManifest{
		Alg:       manifestSignatureAlgorithm,
		KeyId:     "key-v1",
		Payload:   raw1,
		Signature: wrongDomainSig,
	})

	// 8. reject_wrong_alg
	wireWrongAlg := mustMarshalDet(&pb.SignedNetworkManifest{
		Alg:       "ed25519-gateway-ticket-v1",
		KeyId:     "key-v1",
		Payload:   raw1,
		Signature: ed25519.Sign(key1, manifestSigningBytes(raw1)),
	})

	// 9. reject_untrusted_key_id
	wireUntrustedKey := signRaw("key-v3", key3, raw1)

	// 10. reject_expired
	manExp := proto.Clone(man1).(*pb.NetworkManifest)
	manExp.ExpiresAtUnixMs = nowMs
	wireExp := signRaw("key-v1", key1, mustMarshalDet(manExp))

	// 11. reject_corrupted_signature
	sigBad := ed25519.Sign(key1, manifestSigningBytes(raw1))
	sigBad[0] ^= 0x01
	wireCorruptSig := mustMarshalDet(&pb.SignedNetworkManifest{
		Alg:       manifestSignatureAlgorithm,
		KeyId:     "key-v1",
		Payload:   raw1,
		Signature: sigBad,
	})

	// 12. reject_corrupted_payload_protobuf
	wireCorruptPayload := signRaw("key-v1", key1, []byte{0xff, 0xff, 0xff, 0xff, 0xff})

	// 13. reject_duplicate_vip
	cfgDupVIP := baseConfig()
	cfgDupVIP.Members[1].VirtualIp = cfgDupVIP.Members[0].VirtualIp
	manDupVIP := proto.Clone(man1).(*pb.NetworkManifest)
	manDupVIP.ConfigPayload = mustMarshalDet(cfgDupVIP)
	wireDupVIP := signRaw("key-v1", key1, mustMarshalDet(manDupVIP))

	// 14. reject_same_seq_different_content (duplicate schema_version tag so logical msg equals man1 but raw bytes differ)
	raw1Mutated := append(append([]byte(nil), raw1...), 8, 1)
	wireSameSeqDiff := signRaw("key-v1", key1, raw1Mutated)

	// 15. reject_renewal_config_changed (rev=2 same as valid_unknown_optional_fields, seq=3, mutated config bytes)
	cfgChanged := baseConfig()
	cfgChanged.Members[0].Name = "node-a-renamed"
	manRenewChanged := &pb.NetworkManifest{
		SchemaVersion:     1,
		Issuer:            issuer,
		NetworkKey:        networkKey,
		NetworkInstanceId: instanceID,
		Revision:          2,
		IssuanceSeq:       3,
		IssuedAtUnixMs:    nowMs,
		ExpiresAtUnixMs:   nowMs + 7_200_000,
		ConfigPayload:     mustMarshalDet(cfgChanged),
	}
	wireRenewChanged := signRaw("key-v1", key1, mustMarshalDet(manRenewChanged))

	// 16. reject_rollback_revision (rev=1 < previous rev=2, even with higher seq=3)
	manRollback := &pb.NetworkManifest{
		SchemaVersion:     1,
		Issuer:            issuer,
		NetworkKey:        networkKey,
		NetworkInstanceId: instanceID,
		Revision:          1,
		IssuanceSeq:       3,
		IssuedAtUnixMs:    nowMs,
		ExpiresAtUnixMs:   nowMs + 7_200_000,
		ConfigPayload:     cfg1,
	}
	wireRollback := signRaw("key-v1", key1, mustMarshalDet(manRollback))

	// 17. reject_cross_instance (different instance_id for same network_key)
	otherInstance := append([]byte(nil), instanceID...)
	otherInstance[15] ^= 0xff
	manCrossInst := proto.Clone(man1).(*pb.NetworkManifest)
	manCrossInst.NetworkInstanceId = otherInstance
	wireCrossInst := signRaw("key-v1", key1, mustMarshalDet(manCrossInst))

	return sharedManifestVectorFile{
		Issuer:      issuer,
		NetworkKey:  networkKey,
		InstanceHex: hex.EncodeToString(instanceID),
		NowUnixMs:   nowMs,
		TrustedKeys: map[string]string{
			"key-v1": hex.EncodeToString(pub1),
			"key-v2": hex.EncodeToString(pub2),
		},
		Vectors: []sharedVector{
			{Name: "valid_initial", WireHex: hex.EncodeToString(wire1), ExpectOK: true, ExpectRevision: 1, ExpectIssuanceSeq: 1},
			{Name: "valid_unknown_optional_fields", Previous: "valid_initial", WireHex: hex.EncodeToString(wire2), ExpectOK: true, ExpectRevision: 2, ExpectIssuanceSeq: 2},
			{Name: "valid_pure_renewal_same_bytes", Previous: "valid_unknown_optional_fields", WireHex: hex.EncodeToString(wire3), ExpectOK: true, ExpectRevision: 2, ExpectIssuanceSeq: 3},
			{Name: "valid_key_rotation", Previous: "valid_pure_renewal_same_bytes", WireHex: hex.EncodeToString(wire4), ExpectOK: true, ExpectRevision: 2, ExpectIssuanceSeq: 4},
			{Name: "reject_unknown_required_policy", Previous: "valid_key_rotation", WireHex: hex.EncodeToString(wireReq), ExpectOK: false, ExpectErrorKind: string(ShadowErrUnsupportedRequiredCapability)},
			{Name: "reject_wrong_issuer", WireHex: hex.EncodeToString(wireIssuer), ExpectOK: false, ExpectErrorKind: string(ShadowErrScopeMismatch)},
			{Name: "reject_wrong_domain_signature", WireHex: hex.EncodeToString(wireWrongDomain), ExpectOK: false, ExpectErrorKind: string(ShadowErrInvalidSignature)},
			{Name: "reject_wrong_alg", WireHex: hex.EncodeToString(wireWrongAlg), ExpectOK: false, ExpectErrorKind: string(ShadowErrUnsupportedAlgorithm)},
			{Name: "reject_untrusted_key_id", WireHex: hex.EncodeToString(wireUntrustedKey), ExpectOK: false, ExpectErrorKind: string(ShadowErrUntrustedKey)},
			{Name: "reject_expired", WireHex: hex.EncodeToString(wireExp), ExpectOK: false, ExpectErrorKind: string(ShadowErrExpired)},
			{Name: "reject_corrupted_signature", WireHex: hex.EncodeToString(wireCorruptSig), ExpectOK: false, ExpectErrorKind: string(ShadowErrInvalidSignature)},
			{Name: "reject_corrupted_payload_protobuf", WireHex: hex.EncodeToString(wireCorruptPayload), ExpectOK: false, ExpectErrorKind: string(ShadowErrMalformedManifest)},
			{Name: "reject_duplicate_vip", WireHex: hex.EncodeToString(wireDupVIP), ExpectOK: false, ExpectErrorKind: string(ShadowErrInvalidConfig)},
			{Name: "reject_same_seq_different_content", Previous: "valid_initial", WireHex: hex.EncodeToString(wireSameSeqDiff), ExpectOK: false, ExpectErrorKind: string(ShadowErrSequenceConflict)},
			{Name: "reject_renewal_config_changed", Previous: "valid_unknown_optional_fields", WireHex: hex.EncodeToString(wireRenewChanged), ExpectOK: false, ExpectErrorKind: string(ShadowErrRenewalConfigChanged)},
			{Name: "reject_rollback_revision", Previous: "valid_unknown_optional_fields", WireHex: hex.EncodeToString(wireRollback), ExpectOK: false, ExpectErrorKind: string(ShadowErrRollback)},
			{Name: "reject_cross_instance", WireHex: hex.EncodeToString(wireCrossInst), ExpectOK: false, ExpectErrorKind: string(ShadowErrScopeMismatch)},
		},
	}
}

func TestSharedManifestShadowVectors(t *testing.T) {
	generated := buildSharedManifestVectors(t)
	fixturePath := filepath.Join("testdata", "manifest_shadow_vectors.json")
	if os.Getenv("UPDATE_MANIFEST_VECTORS") == "1" {
		if err := os.MkdirAll(filepath.Dir(fixturePath), 0o755); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.MarshalIndent(generated, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, '\n')
		if err := os.WriteFile(fixturePath, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read shared vectors fixture %s: %v", fixturePath, err)
	}
	var file sharedManifestVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse shared vectors fixture: %v", err)
	}

	trusted := make(map[string]ed25519.PublicKey, len(file.TrustedKeys))
	for kid, hexPub := range file.TrustedKeys {
		pub, err := hex.DecodeString(hexPub)
		if err != nil {
			t.Fatalf("decode pubkey %s: %v", kid, err)
		}
		trusted[kid] = ed25519.PublicKey(pub)
	}
	instanceID, err := hex.DecodeString(file.InstanceHex)
	if err != nil {
		t.Fatalf("decode instance id: %v", err)
	}
	scope := shadowValidationScope{
		Issuer:     file.Issuer,
		NetworkKey: file.NetworkKey,
		InstanceID: instanceID,
		NowUnixMs:  file.NowUnixMs,
	}

	accepted := make(map[string]*validatedShadowManifest)
	for _, vec := range file.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			wire, err := hex.DecodeString(vec.WireHex)
			if err != nil {
				t.Fatalf("decode wire hex: %v", err)
			}
			var prev *validatedShadowManifest
			if vec.Previous != "" {
				var ok bool
				prev, ok = accepted[vec.Previous]
				if !ok {
					t.Fatalf("missing previous vector %q", vec.Previous)
				}
			}
			got, err := validateShadowManifestWire(wire, trusted, scope, prev)
			if vec.ExpectOK {
				if err != nil {
					t.Fatalf("expected valid vector, got error: %v", err)
				}
				if got.Manifest.Revision != vec.ExpectRevision || got.Manifest.IssuanceSeq != vec.ExpectIssuanceSeq {
					t.Fatalf("unexpected version got=(%d,%d) want=(%d,%d)",
						got.Manifest.Revision, got.Manifest.IssuanceSeq, vec.ExpectRevision, vec.ExpectIssuanceSeq)
				}
				accepted[vec.Name] = got
				return
			}
			if err == nil {
				t.Fatalf("expected error %q, got nil", vec.ExpectErrorKind)
			}
			var verr *ShadowVerifyError
			if !errors.As(err, &verr) {
				t.Fatalf("expected *ShadowVerifyError, got %T: %v", err, err)
			}
			if string(verr.Kind) != vec.ExpectErrorKind {
				t.Fatalf("error kind mismatch got=%q want=%q (err=%v)", verr.Kind, vec.ExpectErrorKind, err)
			}
		})
	}

	// Also verify oversized wire rejection directly (> 256 KiB).
	if _, err := validateShadowManifestWire(make([]byte, maxManifestWire+1), trusted, scope, nil); err == nil {
		t.Fatal("accepted oversized wire")
	} else {
		var verr *ShadowVerifyError
		if !errors.As(err, &verr) || verr.Kind != ShadowErrSizeLimit {
			t.Fatalf("expected size_limit error, got %v", err)
		}
	}
}
