package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"sdl-control/config"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

func TestSignedInvalidRegistrationSignatureNotCountedAsLegacyCapability(t *testing.T) {
	requireProof := true
	cfg := &config.Config{
		DefaultDomain:            "ms.net",
		GatewayTicketSecret:      "test-secret-011",
		RequireRegistrationProof: &requireProof,
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"default": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Stop()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remote := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 41000}
	nonceA := make([]byte, registrationNonceLen)
	nonceB := make([]byte, registrationNonceLen)
	for i := range nonceA {
		nonceA[i] = byte(i + 1)
		nonceB[i] = byte(i + 101)
	}

	// 1. Modern signed request signed with stale nonceA while server holds nonceB:
	// MUST return invalid registration signature, trigger the independent
	// registration_proof_invalid limiter after threshold, and NEVER touch
	// legacy_capability_rejected rate limits or legacy audit.
	onlineKx := make([]byte, 32)
	for i := range onlineKx {
		onlineKx[i] = byte(i + 7)
	}
	payloadA := BuildRegistrationSignedPayload(nonceA, "default.ms.net", "dev-modern-1", pub, onlineKx)
	sigA := ed25519.Sign(priv, payloadA)
	var gotProofRateLimited bool
	for i := 0; i < 25; i++ {
		reg := &pb.RegistrationRequest{
			Token:                 "default.ms.net",
			DeviceId:              "dev-modern-1",
			Name:                  "macmini",
			DevicePubKey:          pub,
			OnlineKxPub:           onlineKx,
			RegistrationSignature: sigA,
		}
		raw, err := proto.Marshal(reg)
		if err != nil {
			t.Fatal(err)
		}
		pkt := &protocol.Packet{
			Proto:    protocol.ProtocolService,
			AppProto: protocol.AppProtoRegistrationRequest,
			Payload:  raw,
		}
		_, _, _, regErr := ctrl.HandleRegistrationPacketWithSession(pkt, remote, requiredModernClientCapabilities, nonceB)
		if regErr == nil {
			t.Fatalf("attempt %d: expected rejection", i+1)
		}
		if strings.Contains(regErr.Error(), "too many invalid registration signatures") {
			gotProofRateLimited = true
			break
		}
		if !strings.Contains(regErr.Error(), "invalid registration signature") {
			t.Fatalf("attempt %d: expected invalid registration signature, got %v", i+1, regErr)
		}
	}
	if !gotProofRateLimited {
		t.Fatalf("expected repeated signed invalid signatures to trigger independent registration_proof_invalid rate limit")
	}
	if ctrl.proofRejectTotal.Load() == 0 {
		t.Fatalf("expected proofRejectTotal > 0")
	}
	if ctrl.isLegacyRejectionRateLimited(LegacyMetricCapabilityRejected, remote, "dev-modern-1") {
		t.Fatalf("signed invalid registration signature must NOT trigger legacy capability rate limit")
	}
	if !ctrl.isProofRejectionRateLimited(remote, "dev-modern-1") {
		t.Fatalf("expected proof rejection limiter to be active for dev-modern-1")
	}
	ctrl.clearProofRejectionLimit(remote, "dev-modern-1")
	if ctrl.isProofRejectionRateLimited(remote, "dev-modern-1") {
		t.Fatalf("expected clearProofRejectionLimit to reset proof limiter")
	}

	// 2. Truly unsigned legacy registration (empty signature) MUST still be
	// counted and rate-limited under legacy_capability_rejected.
	unsignedReg := &pb.RegistrationRequest{
		Token:        "default.ms.net",
		DeviceId:     "dev-legacy-1",
		Name:         "old-client",
		DevicePubKey: pub,
		OnlineKxPub:  onlineKx,
	}
	rawUnsigned, err := proto.Marshal(unsignedReg)
	if err != nil {
		t.Fatal(err)
	}
	unsignedPkt := &protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoRegistrationRequest,
		Payload:  rawUnsigned,
	}
	var gotRateLimited bool
	for i := 0; i < 25; i++ {
		_, _, _, regErr := ctrl.HandleRegistrationPacketWithSession(unsignedPkt, remote, nil, nonceB)
		if regErr == nil {
			t.Fatalf("expected unsigned registration to be rejected")
		}
		if strings.Contains(regErr.Error(), "registration rate limited") {
			gotRateLimited = true
			break
		}
	}
	if !gotRateLimited {
		t.Fatalf("expected repeated unsigned legacy registrations to trigger legacy capability rate limit")
	}
}
