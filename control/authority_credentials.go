package control

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"google.golang.org/protobuf/proto"
	"sdl-control/protocol/pb"
)

const (
	// Phase 1B capabilities.
	ManifestAuthorityCapability        = "manifest_authority_v1"
	GatewayTicketV2Capability          = "gateway_ticket_v2"
	GatewayMgmtStreamCapability        = "gateway_mgmt_stream_v1"
	GatewayInstanceIsolationCapability = "gateway_instance_isolation_v1"

	// Phase 2 capabilities.
	OfflineColdStartCapability     = "offline_cold_start_v1"
	PeerHandshakeNoiseXXCapability = "peer_handshake_noise_xx_v1"
	GatewayOfflineAuthCapability   = "gateway_offline_auth_v1"

	// Phase 5 P5-01 capabilities.
	NoiseOnlyPeerCryptoCapability = "noise_only_peer_crypto_v1"

	// Strictly separated Ed25519 signature algorithms and domain prefixes.
	GatewayTicketV2Algorithm    = "ed25519-gateway-ticket-v1"
	GatewayTicketV2Domain       = "sdl-gateway-ticket-v1\x00"
	GatewayAuthAlgorithm        = "ed25519-gateway-auth-v1"
	GatewayAuthDomain           = "sdl-gateway-auth-v1\x00"
	GatewayRevocationAlgorithm  = "ed25519-gateway-revocation-v1"
	GatewayRevocationDomain     = "sdl-gateway-revocation-v1\x00"
	GatewayConnectPopAlgorithm  = "ed25519-gateway-pop-v1"
	GatewayConnectPopDomain     = "sdl-gateway-pop-v1\x00"
	GatewayMgmtAuthDomain       = "sdl-gateway-mgmt-auth-v1\x00"

	maxGatewayCredentialWire = 64 * 1024
)

type purposeSigningKey struct {
	keyID       string
	privateKey  ed25519.PrivateKey
	trustedKeys map[string]ed25519.PublicKey
	configError string
}

type authorityKeySet struct {
	ticket     purposeSigningKey
	gwAuth     purposeSigningKey
	revocation purposeSigningKey
}

func loadAuthorityKeySetFromEnv() *authorityKeySet {
	ks := &authorityKeySet{
		ticket:     loadPurposeSigningKey("SDL_GATEWAY_TICKET", "gw-ticket-v1"),
		gwAuth:     loadPurposeSigningKey("SDL_GATEWAY_AUTH", "gw-auth-v1"),
		revocation: loadPurposeSigningKey("SDL_REVOCATION", "revocation-v1"),
	}
	return ks
}

func loadPurposeSigningKey(envPrefix, defaultKeyID string) purposeSigningKey {
	p := purposeSigningKey{
		trustedKeys: make(map[string]ed25519.PublicKey),
	}
	if rawTrusted := strings.TrimSpace(os.Getenv(envPrefix + "_TRUSTED_KEYS")); rawTrusted != "" {
		for _, item := range strings.Split(rawTrusted, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			k, v, ok := strings.Cut(item, "=")
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if !ok || !validManifestKeyID(k) {
				p.configError = fmt.Sprintf("invalid %s_TRUSTED_KEYS entry %q", envPrefix, item)
				continue
			}
			pub, err := hex.DecodeString(v)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				p.configError = fmt.Sprintf("invalid %s_TRUSTED_KEYS public key for %q", envPrefix, k)
				continue
			}
			p.trustedKeys[k] = ed25519.PublicKey(pub)
		}
	}
	keyID := strings.TrimSpace(os.Getenv(envPrefix + "_KEY_ID"))
	privHex := strings.TrimSpace(os.Getenv(envPrefix + "_PRIVATE_KEY"))
	if privHex == "" {
		if keyPath := strings.TrimSpace(os.Getenv(envPrefix + "_PRIVATE_KEY_PATH")); keyPath != "" {
			raw, err := readPrivateStateFile(keyPath)
			if err != nil {
				p.configError = fmt.Sprintf("read %s_PRIVATE_KEY_PATH: %v", envPrefix, err)
			} else {
				privHex = strings.TrimSpace(string(raw))
			}
		}
	}
	if privHex != "" {
		if keyID == "" {
			keyID = defaultKeyID
		}
		if !validManifestKeyID(keyID) {
			p.configError = fmt.Sprintf("invalid %s_KEY_ID=%q", envPrefix, keyID)
		} else if priv, err := parseEd25519PrivateKeyHex(privHex); err != nil {
			p.configError = fmt.Sprintf("invalid %s private key: %v", envPrefix, err)
		} else {
			p.keyID = keyID
			p.privateKey = priv
			p.trustedKeys[keyID] = priv.Public().(ed25519.PublicKey)
		}
	}
	return p
}

func (p *purposeSigningKey) ready() bool {
	return p != nil && p.configError == "" && p.keyID != "" && len(p.privateKey) == ed25519.PrivateKeySize
}

func signEd25519Domain(domain string, key ed25519.PrivateKey, payload []byte) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key length")
	}
	msg := make([]byte, 0, len(domain)+len(payload))
	msg = append(msg, domain...)
	msg = append(msg, payload...)
	return ed25519.Sign(key, msg), nil
}

func verifyEd25519Domain(domain string, pub ed25519.PublicKey, payload, signature []byte) error {
	if len(pub) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return errors.New("invalid ed25519 key or signature length")
	}
	msg := make([]byte, 0, len(domain)+len(payload))
	msg = append(msg, domain...)
	msg = append(msg, payload...)
	if !ed25519.Verify(pub, msg, signature) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

func SignGatewayTicketV2(keyID string, key ed25519.PrivateKey, claims *pb.GatewayTicketClaims) ([]byte, error) {
	if !validManifestKeyID(keyID) || claims == nil {
		return nil, errors.New("invalid gateway ticket signing parameters")
	}
	if strings.TrimSpace(claims.Issuer) == "" || len(claims.NetworkInstanceId) != 16 || len(claims.DevicePubKey) != ed25519.PublicKeySize || claims.BindingRevision == 0 {
		return nil, errors.New("gateway ticket v2 claims missing required identity/binding fields")
	}
	rawClaims, err := proto.MarshalOptions{Deterministic: true}.Marshal(claims)
	if err != nil {
		return nil, err
	}
	sig, err := signEd25519Domain(GatewayTicketV2Domain, key, rawClaims)
	if err != nil {
		return nil, err
	}
	signed := &pb.SignedGatewayTicket{
		Alg:       GatewayTicketV2Algorithm,
		KeyId:     keyID,
		Claims:    rawClaims,
		Signature: sig,
	}
	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, err
	}
	if len(wire) > maxGatewayCredentialWire {
		return nil, errors.New("signed gateway ticket exceeds size limit")
	}
	return wire, nil
}

func VerifyGatewayTicketV2(wire []byte, trusted map[string]ed25519.PublicKey, nowMs int64) (*pb.GatewayTicketClaims, error) {
	if len(wire) == 0 || len(wire) > maxGatewayCredentialWire {
		return nil, errors.New("gateway ticket wire size invalid")
	}
	var signed pb.SignedGatewayTicket
	if err := proto.Unmarshal(wire, &signed); err != nil {
		return nil, err
	}
	if signed.Alg != GatewayTicketV2Algorithm {
		return nil, fmt.Errorf("unexpected gateway ticket alg %q", signed.Alg)
	}
	pub, ok := trusted[signed.KeyId]
	if !ok {
		return nil, fmt.Errorf("untrusted gateway ticket key_id %q", signed.KeyId)
	}
	if err := verifyEd25519Domain(GatewayTicketV2Domain, pub, signed.Claims, signed.Signature); err != nil {
		return nil, err
	}
	var claims pb.GatewayTicketClaims
	if err := proto.Unmarshal(signed.Claims, &claims); err != nil {
		return nil, err
	}
	if strings.TrimSpace(claims.Issuer) == "" || len(claims.NetworkInstanceId) != 16 ||
		len(claims.DevicePubKey) != ed25519.PublicKeySize || claims.BindingRevision == 0 ||
		strings.TrimSpace(claims.DeviceId) == "" || claims.VirtualIp == 0 || claims.VirtualGateway == 0 {
		return nil, errors.New("gateway ticket v2 claims incomplete")
	}
	if claims.NotBeforeUnixMs > nowMs || nowMs >= claims.ExpireUnixMs {
		return nil, errors.New("gateway ticket outside validity window")
	}
	return &claims, nil
}

func SignGatewayAuthorization(keyID string, key ed25519.PrivateKey, payload *pb.GatewayAuthorizationPayload) ([]byte, error) {
	if !validManifestKeyID(keyID) || payload == nil {
		return nil, errors.New("invalid gateway auth signing parameters")
	}
	if payload.SchemaVersion != 1 || strings.TrimSpace(payload.Issuer) == "" ||
		strings.TrimSpace(payload.GatewayId) == "" || len(payload.GatewayPubKey) != ed25519.PublicKeySize ||
		payload.AuthSeq == 0 || payload.ExpiresAtUnixMs <= payload.IssuedAtUnixMs {
		return nil, errors.New("gateway authorization payload incomplete")
	}
	rawPayload, err := proto.MarshalOptions{Deterministic: true}.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sig, err := signEd25519Domain(GatewayAuthDomain, key, rawPayload)
	if err != nil {
		return nil, err
	}
	signed := &pb.SignedGatewayAuthorization{
		Alg:       GatewayAuthAlgorithm,
		KeyId:     keyID,
		Payload:   rawPayload,
		Signature: sig,
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

func VerifyGatewayAuthorization(wire []byte, trusted map[string]ed25519.PublicKey, expectedIssuer, expectedGatewayID string, expectedPubKey []byte, nowMs int64) (*pb.GatewayAuthorizationPayload, error) {
	if len(wire) == 0 || len(wire) > maxGatewayCredentialWire {
		return nil, errors.New("gateway authorization wire size invalid")
	}
	var signed pb.SignedGatewayAuthorization
	if err := proto.Unmarshal(wire, &signed); err != nil {
		return nil, err
	}
	if signed.Alg != GatewayAuthAlgorithm {
		return nil, fmt.Errorf("unexpected gateway auth alg %q", signed.Alg)
	}
	pub, ok := trusted[signed.KeyId]
	if !ok {
		return nil, fmt.Errorf("untrusted gateway auth key_id %q", signed.KeyId)
	}
	if err := verifyEd25519Domain(GatewayAuthDomain, pub, signed.Payload, signed.Signature); err != nil {
		return nil, err
	}
	var payload pb.GatewayAuthorizationPayload
	if err := proto.Unmarshal(signed.Payload, &payload); err != nil {
		return nil, err
	}
	if payload.SchemaVersion != 1 || payload.Issuer != expectedIssuer || payload.GatewayId != expectedGatewayID ||
		!bytes.Equal(payload.GatewayPubKey, expectedPubKey) || payload.AuthSeq == 0 {
		return nil, errors.New("gateway authorization scope mismatch")
	}
	if payload.NotBeforeUnixMs > nowMs || nowMs >= payload.ExpiresAtUnixMs {
		return nil, errors.New("gateway authorization outside validity window")
	}
	return &payload, nil
}

func SignGatewayRevocation(keyID string, key ed25519.PrivateKey, rec *pb.GatewayRevocationRecord) (*pb.SignedGatewayRevocation, []byte, error) {
	if !validManifestKeyID(keyID) || rec == nil {
		return nil, nil, errors.New("invalid revocation signing parameters")
	}
	if rec.SchemaVersion != 1 || strings.TrimSpace(rec.Issuer) == "" || rec.RevocationSeq == 0 || rec.Kind == pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_UNSPECIFIED {
		return nil, nil, errors.New("revocation record incomplete")
	}
	rawPayload, err := proto.MarshalOptions{Deterministic: true}.Marshal(rec)
	if err != nil {
		return nil, nil, err
	}
	sig, err := signEd25519Domain(GatewayRevocationDomain, key, rawPayload)
	if err != nil {
		return nil, nil, err
	}
	signed := &pb.SignedGatewayRevocation{
		Alg:       GatewayRevocationAlgorithm,
		KeyId:     keyID,
		Payload:   rawPayload,
		Signature: sig,
	}
	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, nil, err
	}
	return signed, wire, nil
}

func VerifyGatewayRevocation(signed *pb.SignedGatewayRevocation, trusted map[string]ed25519.PublicKey, expectedIssuer string) (*pb.GatewayRevocationRecord, error) {
	if signed == nil || signed.Alg != GatewayRevocationAlgorithm {
		return nil, errors.New("invalid signed gateway revocation")
	}
	pub, ok := trusted[signed.KeyId]
	if !ok {
		return nil, fmt.Errorf("untrusted revocation key_id %q", signed.KeyId)
	}
	if err := verifyEd25519Domain(GatewayRevocationDomain, pub, signed.Payload, signed.Signature); err != nil {
		return nil, err
	}
	var rec pb.GatewayRevocationRecord
	if err := proto.Unmarshal(signed.Payload, &rec); err != nil {
		return nil, err
	}
	if rec.SchemaVersion != 1 || rec.Issuer != expectedIssuer || rec.RevocationSeq == 0 {
		return nil, errors.New("revocation record scope invalid")
	}
	return &rec, nil
}

func MarshalGatewayConnectPopProof(proof *pb.GatewayConnectPopProof) ([]byte, error) {
	if proof == nil {
		return nil, errors.New("pop proof is nil")
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(proof)
}

func SignGatewayConnectPop(deviceKey ed25519.PrivateKey, proof *pb.GatewayConnectPopProof) ([]byte, error) {
	raw, err := MarshalGatewayConnectPopProof(proof)
	if err != nil {
		return nil, err
	}
	return signEd25519Domain(GatewayConnectPopDomain, deviceKey, raw)
}

func VerifyGatewayConnectPop(devicePub ed25519.PublicKey, proof *pb.GatewayConnectPopProof, sig []byte) error {
	raw, err := MarshalGatewayConnectPopProof(proof)
	if err != nil {
		return err
	}
	return verifyEd25519Domain(GatewayConnectPopDomain, devicePub, raw, sig)
}

func MarshalGatewayMgmtAuthProof(proof *pb.GatewayMgmtAuthProof) ([]byte, error) {
	if proof == nil {
		return nil, errors.New("mgmt auth proof is nil")
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(proof)
}

func SignGatewayMgmtAuth(gwKey ed25519.PrivateKey, proof *pb.GatewayMgmtAuthProof) ([]byte, error) {
	raw, err := MarshalGatewayMgmtAuthProof(proof)
	if err != nil {
		return nil, err
	}
	return signEd25519Domain(GatewayMgmtAuthDomain, gwKey, raw)
}

func VerifyGatewayMgmtAuth(gwPub ed25519.PublicKey, proof *pb.GatewayMgmtAuthProof, sig []byte) error {
	raw, err := MarshalGatewayMgmtAuthProof(proof)
	if err != nil {
		return err
	}
	return verifyEd25519Domain(GatewayMgmtAuthDomain, gwPub, raw, sig)
}
