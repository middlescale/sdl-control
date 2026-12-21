package control

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"
	"sdl-control/protocol/pb"
)

const (
	manifestSignatureAlgorithm = "ed25519-manifest-v1"
	manifestSignatureDomain    = "sdl-network-manifest-v1\x00"
	// Leave space for the protobuf envelope within the 256 KiB wire budget.
	maxManifestWire    = 256 * 1024
	maxManifestPayload = 255 * 1024
	maxManifestKeyID   = 128
)

type manifestEnvelope = pb.SignedNetworkManifest

type ShadowVerifyErrorKind string

const (
	ShadowErrSizeLimit                     ShadowVerifyErrorKind = "size_limit"
	ShadowErrMalformedEnvelope             ShadowVerifyErrorKind = "malformed_envelope"
	ShadowErrUnsupportedAlgorithm          ShadowVerifyErrorKind = "unsupported_algorithm"
	ShadowErrUntrustedKey                  ShadowVerifyErrorKind = "untrusted_key"
	ShadowErrInvalidSignature              ShadowVerifyErrorKind = "invalid_signature"
	ShadowErrMalformedManifest             ShadowVerifyErrorKind = "malformed_manifest"
	ShadowErrScopeMismatch                 ShadowVerifyErrorKind = "scope_mismatch"
	ShadowErrExpired                       ShadowVerifyErrorKind = "expired"
	ShadowErrNotYetValid                   ShadowVerifyErrorKind = "not_yet_valid"
	ShadowErrRollback                      ShadowVerifyErrorKind = "rollback"
	ShadowErrSequenceConflict              ShadowVerifyErrorKind = "sequence_conflict"
	ShadowErrRenewalConfigChanged          ShadowVerifyErrorKind = "renewal_config_changed"
	ShadowErrUnsupportedRequiredCapability ShadowVerifyErrorKind = "unsupported_required_capability"
	ShadowErrInvalidConfig                 ShadowVerifyErrorKind = "invalid_config"
)

type ShadowVerifyError struct {
	Kind ShadowVerifyErrorKind
	Msg  string
}

func (e *ShadowVerifyError) Error() string {
	return fmt.Sprintf("%s: %s", e.Kind, e.Msg)
}

func newShadowVerifyError(kind ShadowVerifyErrorKind, msg string) error {
	return &ShadowVerifyError{Kind: kind, Msg: msg}
}

func manifestSigningBytes(payload []byte) []byte {
	return append([]byte(manifestSignatureDomain), payload...)
}

func validManifestKeyID(id string) bool {
	if len(id) == 0 || len(id) > maxManifestKeyID {
		return false
	}
	for _, c := range []byte(id) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func signManifest(keyID string, key ed25519.PrivateKey, payload []byte) (manifestEnvelope, error) {
	if !validManifestKeyID(keyID) || len(key) != ed25519.PrivateKeySize ||
		len(payload) == 0 || len(payload) > maxManifestPayload {
		return manifestEnvelope{}, errors.New("invalid manifest signing input")
	}
	raw := append([]byte(nil), payload...)
	return manifestEnvelope{Alg: manifestSignatureAlgorithm, KeyId: keyID, Payload: raw,
		Signature: ed25519.Sign(key, manifestSigningBytes(raw))}, nil
}

// The caller supplies only keys trusted for this issuer and manifest purpose.
// A valid signature does not imply that the payload passed semantic checks.
func verifyManifest(e *manifestEnvelope, trustedKeys map[string]ed25519.PublicKey) error {
	if e == nil {
		return newShadowVerifyError(ShadowErrMalformedEnvelope, "nil envelope")
	}
	if e.Alg != manifestSignatureAlgorithm {
		return newShadowVerifyError(ShadowErrUnsupportedAlgorithm, "unsupported manifest algorithm")
	}
	if !validManifestKeyID(e.KeyId) {
		return newShadowVerifyError(ShadowErrUntrustedKey, "invalid manifest key id")
	}
	if len(e.Payload) == 0 || len(e.Payload) > maxManifestPayload {
		return newShadowVerifyError(ShadowErrSizeLimit, "manifest payload size out of bounds")
	}
	if len(e.Signature) != ed25519.SignatureSize {
		return newShadowVerifyError(ShadowErrInvalidSignature, "invalid manifest signature length")
	}
	key := trustedKeys[e.KeyId]
	if len(key) != ed25519.PublicKeySize {
		return newShadowVerifyError(ShadowErrUntrustedKey, "untrusted manifest key")
	}
	if !ed25519.Verify(key, manifestSigningBytes(e.Payload), e.Signature) {
		return newShadowVerifyError(ShadowErrInvalidSignature, "invalid manifest signature")
	}
	return nil
}

type shadowValidationScope struct {
	Issuer      string
	NetworkKey  string
	InstanceID  []byte
	NowUnixMs   int64
}

type validatedShadowManifest struct {
	Envelope      *manifestEnvelope
	Manifest      *pb.NetworkManifest
	Config        *pb.ManifestNetworkConfig
	SignedPayload []byte
}

// validateShadowManifestWire runs the exact same envelope, signature, scope,
// validity, rollback, and config checks as the Rust client verifier.
func validateShadowManifestWire(
	wire []byte,
	trustedKeys map[string]ed25519.PublicKey,
	scope shadowValidationScope,
	previous *validatedShadowManifest,
) (*validatedShadowManifest, error) {
	if len(wire) == 0 || len(wire) > maxManifestWire {
		return nil, newShadowVerifyError(ShadowErrSizeLimit, "manifest wire size out of bounds")
	}
	envelope := new(manifestEnvelope)
	if err := proto.Unmarshal(wire, envelope); err != nil {
		return nil, newShadowVerifyError(ShadowErrMalformedEnvelope, err.Error())
	}
	if err := verifyManifest(envelope, trustedKeys); err != nil {
		return nil, err
	}
	manifest := new(pb.NetworkManifest)
	if err := proto.Unmarshal(envelope.Payload, manifest); err != nil {
		return nil, newShadowVerifyError(ShadowErrMalformedManifest, err.Error())
	}
	if manifest.SchemaVersion != 1 ||
		strings.TrimSpace(scope.Issuer) == "" ||
		strings.TrimSpace(scope.NetworkKey) == "" ||
		len(scope.InstanceID) != 16 ||
		manifest.Issuer != scope.Issuer ||
		manifest.NetworkKey != scope.NetworkKey ||
		!bytes.Equal(manifest.NetworkInstanceId, scope.InstanceID) {
		return nil, newShadowVerifyError(ShadowErrScopeMismatch, "manifest scope or schema mismatch")
	}
	if manifest.Revision == 0 || manifest.IssuanceSeq < manifest.Revision {
		return nil, newShadowVerifyError(ShadowErrMalformedManifest, "invalid revision or issuance_seq")
	}
	if manifest.IssuedAtUnixMs <= 0 || manifest.ExpiresAtUnixMs <= manifest.IssuedAtUnixMs {
		return nil, newShadowVerifyError(ShadowErrMalformedManifest, "invalid validity interval")
	}
	if manifest.IssuedAtUnixMs > scope.NowUnixMs {
		return nil, newShadowVerifyError(ShadowErrNotYetValid, "manifest issued_at is in the future")
	}
	if scope.NowUnixMs >= manifest.ExpiresAtUnixMs {
		return nil, newShadowVerifyError(ShadowErrExpired, "manifest expired")
	}
	if previous != nil && previous.Manifest != nil {
		old := previous.Manifest
		if old.Issuer != manifest.Issuer ||
			old.NetworkKey != manifest.NetworkKey ||
			!bytes.Equal(old.NetworkInstanceId, manifest.NetworkInstanceId) ||
			old.SchemaVersion != manifest.SchemaVersion {
			return nil, newShadowVerifyError(ShadowErrScopeMismatch, "previous manifest belongs to different scope")
		}
		if manifest.Revision < old.Revision || manifest.IssuanceSeq < old.IssuanceSeq {
			return nil, newShadowVerifyError(ShadowErrRollback, "manifest version rollback")
		}
		if manifest.IssuanceSeq == old.IssuanceSeq {
			if !bytes.Equal(envelope.Payload, previous.SignedPayload) {
				return nil, newShadowVerifyError(ShadowErrSequenceConflict, "same issuance_seq with different signed bytes")
			}
		}
		if manifest.Revision == old.Revision && !bytes.Equal(manifest.ConfigPayload, old.ConfigPayload) {
			return nil, newShadowVerifyError(ShadowErrRenewalConfigChanged, "config_payload changed without revision increment")
		}
	}
	config := new(pb.ManifestNetworkConfig)
	if err := proto.Unmarshal(manifest.ConfigPayload, config); err != nil {
		return nil, newShadowVerifyError(ShadowErrInvalidConfig, err.Error())
	}
	if len(config.RequiredCapabilities) > 0 {
		return nil, newShadowVerifyError(ShadowErrUnsupportedRequiredCapability, "unsupported required capability")
	}
	seenDevices := make(map[string]struct{}, len(config.Members))
	seenVIPs := make(map[uint32]struct{}, len(config.Members))
	for _, member := range config.Members {
		if member == nil ||
			strings.TrimSpace(member.DeviceId) == "" ||
			member.VirtualIp == 0 ||
			len(member.DevicePubKey) != ed25519.PublicKeySize {
			return nil, newShadowVerifyError(ShadowErrInvalidConfig, "invalid manifest member")
		}
		if _, dup := seenDevices[member.DeviceId]; dup {
			return nil, newShadowVerifyError(ShadowErrInvalidConfig, "duplicate manifest device_id")
		}
		if _, dup := seenVIPs[member.VirtualIp]; dup {
			return nil, newShadowVerifyError(ShadowErrInvalidConfig, "duplicate manifest virtual_ip")
		}
		seenDevices[member.DeviceId] = struct{}{}
		seenVIPs[member.VirtualIp] = struct{}{}
	}
	seenGateways := make(map[string]struct{}, len(config.Gateways))
	for _, gw := range config.Gateways {
		if gw == nil || strings.TrimSpace(gw.GatewayId) == "" || strings.TrimSpace(gw.Endpoint) == "" {
			return nil, newShadowVerifyError(ShadowErrInvalidConfig, "invalid manifest gateway descriptor")
		}
		if _, dup := seenGateways[gw.GatewayId]; dup {
			return nil, newShadowVerifyError(ShadowErrInvalidConfig, "duplicate manifest gateway_id")
		}
		seenGateways[gw.GatewayId] = struct{}{}
	}
	return &validatedShadowManifest{
		Envelope:      envelope,
		Manifest:      manifest,
		Config:        config,
		SignedPayload: append([]byte(nil), envelope.Payload...),
	}, nil
}
