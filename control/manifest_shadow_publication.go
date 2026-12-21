package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"sdl-control/control/store"
	"sdl-control/protocol/pb"
	"sdl-control/util"
)

type shadowPublishOutcome struct {
	Published      bool
	Reused         bool
	Revision       uint64
	IssuanceSeq    uint64
	EnvelopeBytes  int
	PreviousBytes  int
	ConfigChanged  bool
	InstanceIDBytes []byte
}

// publishShadowManifest publishes (or reuses, when unchanged and not forced)
// the signed NetworkManifest for an instance using CAS on shadow_input_seq,
// revision, and issuance_seq.
func publishShadowManifest(ctx context.Context, db *store.Store, issuer, instanceID, keyID string,
	key ed25519.PrivateKey, trusted map[string]ed25519.PublicKey, authority []manifestAuthorityMember,
	network *pb.ManifestNetworkConfig, now, expires time.Time) error {
	_, err := publishShadowManifestWithOptions(ctx, db, issuer, instanceID, keyID, key, trusted,
		authority, network, now, expires, true)
	return err
}

func publishShadowManifestWithOptions(ctx context.Context, db *store.Store, issuer, instanceID, keyID string,
	key ed25519.PrivateKey, trusted map[string]ed25519.PublicKey, authority []manifestAuthorityMember,
	network *pb.ManifestNetworkConfig, now, expires time.Time, forcePublish bool) (shadowPublishOutcome, error) {
	input, err := db.LoadShadowManifestInput(ctx, issuer, instanceID)
	if err != nil {
		return shadowPublishOutcome{}, err
	}
	return publishShadowManifestFromInput(ctx, db, issuer, instanceID, keyID, key, trusted,
		input, authority, network, now, expires, forcePublish, nil)
}

func publishShadowManifestFromInput(ctx context.Context, db *store.Store, issuer, instanceID, keyID string,
	key ed25519.PrivateKey, trusted map[string]ed25519.PublicKey, input store.ShadowManifestInput,
	authority []manifestAuthorityMember, network *pb.ManifestNetworkConfig, now, expires time.Time,
	forcePublish bool, beforeCommit func() error) (shadowPublishOutcome, error) {
	var outcome shadowPublishOutcome
	idBytes, err := decodeInstanceUUIDBytes(instanceID)
	if err != nil {
		return outcome, err
	}
	outcome.InstanceIDBytes = idBytes

	var previous *manifestEnvelope
	var priorManifest pb.NetworkManifest
	if input.Issued != 0 {
		if len(input.PreviousEnvelope) == 0 || len(input.PreviousEnvelope) > maxManifestWire {
			return outcome, errors.New("invalid stored manifest envelope size")
		}
		previous = new(manifestEnvelope)
		if err := proto.Unmarshal(input.PreviousEnvelope, previous); err != nil {
			return outcome, err
		}
		if err := verifyManifest(previous, trusted); err != nil {
			return outcome, err
		}
		if err := proto.Unmarshal(previous.Payload, &priorManifest); err != nil {
			return outcome, err
		}
		outcome.PreviousBytes = len(input.PreviousEnvelope)
	} else if len(input.PreviousEnvelope) != 0 {
		return outcome, errors.New("unexpected stored manifest")
	}

	// Check if we can reuse the already-committed envelope verbatim when
	// inputs are synced, config bytes are identical, and renewal is not forced.
	if !forcePublish && previous != nil && input.PublishedInputSeq != nil && *input.PublishedInputSeq == input.Sequence &&
		priorManifest.IssuedAtUnixMs > 0 && priorManifest.IssuedAtUnixMs <= now.UnixMilli() &&
		priorManifest.ExpiresAtUnixMs > now.UnixMilli() {
		candidateConfigBytes, err := marshalShadowConfig(input, authority, network, expires)
		if err != nil {
			return outcome, err
		}
		if bytes.Equal(candidateConfigBytes, priorManifest.ConfigPayload) {
			if beforeCommit != nil {
				if err := beforeCommit(); err != nil {
					return outcome, err
				}
			}
			outcome.Reused = true
			outcome.Revision = priorManifest.Revision
			outcome.IssuanceSeq = priorManifest.IssuanceSeq
			outcome.EnvelopeBytes = len(input.PreviousEnvelope)
			return outcome, nil
		}
	}

	wire, err := buildShadowManifest(issuer, instanceID, keyID, key, previous, trusted, input,
		authority, network, now, expires)
	if err != nil {
		return outcome, err
	}
	if len(wire) == 0 || len(wire) > maxManifestWire {
		return outcome, newShadowVerifyError(ShadowErrSizeLimit, "signed manifest wire exceeds 256 KiB")
	}
	var envelope manifestEnvelope
	var payload pb.NetworkManifest
	if err := proto.Unmarshal(wire, &envelope); err != nil {
		return outcome, err
	}
	if err := proto.Unmarshal(envelope.Payload, &payload); err != nil {
		return outcome, err
	}
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			return outcome, err
		}
	}
	if err := db.CommitShadowManifest(ctx, issuer, instanceID, input.Sequence, input.Revision, input.Issued,
		payload.Revision, wire); err != nil {
		return outcome, err
	}
	outcome.Published = true
	outcome.Revision = payload.Revision
	outcome.IssuanceSeq = payload.IssuanceSeq
	outcome.EnvelopeBytes = len(wire)
	outcome.ConfigChanged = payload.Revision != input.Revision
	return outcome, nil
}

// manifestAuthorityMember is supplied by the complete authenticated member
// projection, never by the online session table. Either publicKey (raw 32-byte
// Ed25519 key) or pubKeyFingerprint (toPubKeyHex(raw, "ed25519") from
// um_certified_devices) must be set.
type manifestAuthorityMember struct {
	deviceID, name    string
	publicKey         []byte
	pubKeyFingerprint string
	expiry            time.Time
	exitApproved      bool
}

func (a manifestAuthorityMember) matchesBindingKey(bindingKey []byte) bool {
	if len(bindingKey) != ed25519.PublicKeySize {
		return false
	}
	if len(a.publicKey) == ed25519.PublicKeySize {
		if !bytes.Equal(a.publicKey, bindingKey) {
			return false
		}
	}
	if a.pubKeyFingerprint != "" {
		if !strings.EqualFold(toPubKeyHex(bindingKey, "ed25519"), a.pubKeyFingerprint) {
			return false
		}
	}
	return len(a.publicKey) == ed25519.PublicKeySize || a.pubKeyFingerprint != ""
}

func decodeInstanceUUIDBytes(instanceID string) ([]byte, error) {
	id, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(instanceID), "-", ""))
	if err != nil || len(id) != 16 {
		return nil, errors.New("invalid network_instance_id UUID")
	}
	return id, nil
}

func marshalShadowConfig(input store.ShadowManifestInput, authority []manifestAuthorityMember,
	network *pb.ManifestNetworkConfig, expires time.Time) ([]byte, error) {
	if network == nil || len(network.Members) != 0 || len(authority) == 0 || len(authority) != len(input.Members) {
		return nil, errors.New("invalid shadow publication input")
	}
	byDevice := make(map[string]manifestAuthorityMember, len(authority))
	for _, a := range authority {
		hasKey := len(a.publicKey) == ed25519.PublicKeySize || a.pubKeyFingerprint != ""
		if _, exists := byDevice[a.deviceID]; exists || a.deviceID == "" || !hasKey ||
			a.expiry.Before(expires) {
			return nil, errors.New("invalid authoritative member")
		}
		byDevice[a.deviceID] = a
	}
	config := proto.Clone(network).(*pb.ManifestNetworkConfig)
	if len(config.Gateways) > 1 {
		sort.Slice(config.Gateways, func(i, j int) bool {
			return config.Gateways[i].GetGatewayId() < config.Gateways[j].GetGatewayId()
		})
	}
	for _, gw := range config.Gateways {
		if gw != nil && len(gw.Capabilities) > 1 {
			sort.Strings(gw.Capabilities)
		}
	}
	ips := make(map[uint32]bool, len(input.Members))
	for _, binding := range input.Members {
		a, ok := byDevice[binding.DeviceID]
		ip := util.IpToUint32(net.ParseIP(binding.VIP))
		if !ok || ip == 0 || ips[ip] || !a.matchesBindingKey(binding.Key) || a.expiry.UnixMilli() != binding.Expiry.UnixMilli() {
			return nil, errors.New("authorized member and stored binding differ")
		}
		delete(byDevice, binding.DeviceID)
		ips[ip] = true
		config.Members = append(config.Members, &pb.ManifestMember{
			DeviceId:              a.deviceID,
			Name:                  a.name,
			VirtualIp:             ip,
			DevicePubKey:          append([]byte(nil), binding.Key...),
			AuthorizedUntilUnixMs: a.expiry.UnixMilli(),
			ExitNodeApproved:      a.exitApproved,
		})
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(config)
}

// The caller supplies a consistent authority projection and must commit using
// the publication compare-and-swap before serving anything.
func buildShadowManifest(issuer, instanceID, keyID string, key ed25519.PrivateKey,
	previous *manifestEnvelope, trusted map[string]ed25519.PublicKey,
	input store.ShadowManifestInput, authority []manifestAuthorityMember,
	network *pb.ManifestNetworkConfig, now, expires time.Time) ([]byte, error) {
	id, err := decodeInstanceUUIDBytes(instanceID)
	if err != nil || issuer == "" || input.NetworkKey == "" ||
		input.Issued == ^uint64(0) || network == nil || len(network.Members) != 0 ||
		now.UnixMilli() <= 0 || expires.UnixMilli() <= now.UnixMilli() ||
		len(authority) == 0 || len(authority) != len(input.Members) {
		return nil, errors.New("invalid shadow publication input")
	}
	payload, err := marshalShadowConfig(input, authority, network, expires)
	if err != nil {
		return nil, err
	}
	revision := input.Revision
	if input.Issued == 0 {
		if revision != 0 || previous != nil {
			return nil, errors.New("unexpected previous manifest")
		}
		revision = 1
	} else {
		var prior pb.NetworkManifest
		if verifyManifest(previous, trusted) != nil || proto.Unmarshal(previous.Payload, &prior) != nil ||
			prior.SchemaVersion != 1 || prior.Issuer != issuer || prior.NetworkKey != input.NetworkKey ||
			!bytes.Equal(prior.NetworkInstanceId, id) || prior.Revision != revision || revision == 0 ||
			prior.IssuanceSeq != input.Issued || prior.IssuedAtUnixMs > now.UnixMilli() {
			return nil, errors.New("previous manifest failed verification")
		}
		if !bytes.Equal(payload, prior.ConfigPayload) {
			if revision == ^uint64(0) {
				return nil, errors.New("manifest revision exhausted")
			}
			revision++
		} else {
			payload = prior.ConfigPayload
		}
	}
	raw, err := proto.Marshal(&pb.NetworkManifest{
		SchemaVersion:     1,
		Issuer:            issuer,
		NetworkKey:        input.NetworkKey,
		NetworkInstanceId: id,
		Revision:          revision,
		IssuanceSeq:       input.Issued + 1,
		IssuedAtUnixMs:    now.UnixMilli(),
		ExpiresAtUnixMs:   expires.UnixMilli(),
		ConfigPayload:     payload,
	})
	if err != nil {
		return nil, err
	}
	envelope, err := signManifest(keyID, key, raw)
	if err != nil {
		return nil, err
	}
	wire, err := proto.Marshal(&envelope)
	if err != nil {
		return nil, err
	}
	if len(wire) > maxManifestWire {
		return nil, newShadowVerifyError(ShadowErrSizeLimit, "signed manifest wire exceeds 256 KiB")
	}
	return wire, nil
}
