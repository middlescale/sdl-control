package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

func TestP503StrictEnforcementRejectsLegacyAndAutoProvisionsModernNetworksPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.DB().Close() })
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := db.DB().ExecContext(ctx, `
		TRUNCATE TABLE
			um_gateway_authorizations,
			um_network_instances
		RESTART IDENTITY CASCADE
	`); err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	manifestPriv := deterministicKey(0x71)
	ticketPriv := deterministicKey(0x72)
	authPriv := deterministicKey(0x73)
	revPriv := deterministicKey(0x74)
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "phase5-p503-strict")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-k1")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(ticketPriv.Seed()))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "auth-k1")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(authPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "rev-k1")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(revPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))

	// Config deliberately has NO GatewayTicketSecret and RequireRegistrationProof=false
	// to prove P5-03 starts cleanly without HMAC secrets and still enforces signed registration!
	falseVal := false
	cfg := &config.Config{
		Gateway:                  net.ParseIP("10.26.0.1"),
		Netmask:                  "255.255.255.0",
		DefaultDomain:            "ms.net",
		DefaultGatewayID:         "gw-1",
		RequireRegistrationProof: &falseVal,
		Domains: map[string]config.DomainConfig{
			"ms.net": {Groups: map[string]config.GroupConfig{
				"sales":     {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				"marketing": {Gateway: net.ParseIP("10.26.1.1"), Netmask: "255.255.255.0"},
				"user":      {Gateway: net.ParseIP("10.26.2.1"), Netmask: "255.255.255.0"},
			}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("P5-03 config without gateway_ticket_secret must validate: %v", err)
	}
	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Stop()

	// 1. SetManifestShadowEnabled(false), SetNetworkAuthorityMode(false / allowLegacy=true),
	//    and SetNetworkRetirementMode are all permanently rejected.
	if err := ctrl.SetManifestShadowEnabled(false); err == nil {
		t.Fatal("expected SetManifestShadowEnabled(false) to fail in P5-03")
	}
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, "sales.ms.net", false, false); err == nil {
		t.Fatal("expected SetNetworkAuthorityMode(authority=false) to fail in P5-03")
	}
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, "sales.ms.net", true, true); err == nil {
		t.Fatal("expected SetNetworkAuthorityMode(allowLegacyTickets=true) to fail in P5-03")
	}
	if _, _, err := ctrl.SetNetworkRetirementMode(ctx, "sales.ms.net", store.RetirementModeCompatible, false); err == nil {
		t.Fatal("expected SetNetworkRetirementMode to fail in P5-03")
	}

	// 2. Unauthenticated HTTP/3 AppProto 17 is rejected under fixed __gateway__:unknown key.
	for _, fakeID := range []string{"spoof-1", "spoof-2"} {
		payload, _ := proto.Marshal(&pb.GatewayReportRequest{GatewayId: fakeID})
		ackPkt, err := ctrl.HandleGatewayReportPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRetiredGatewayReportRequest,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: payload,
		})
		if err != nil {
			t.Fatalf("HandleGatewayReportPacket: %v", err)
		}
		var ack pb.GatewayReportAck
		_ = proto.Unmarshal(ackPkt.Payload, &ack)
		if ack.Ok || !strings.Contains(ack.Reason, "legacy_gateway_report_retired") {
			t.Fatalf("expected legacy_gateway_report_retired, got %+v", ack)
		}
	}
	ctrl.legacyAudit.mu.Lock()
	if _, leaked := ctrl.legacyAudit.rejectedNet["__gateway__:spoof-1"]; leaked {
		t.Fatal("unauthenticated gateway_id leaked into rejectedNet map")
	}
	ctrl.legacyAudit.mu.Unlock()

	// 3. GatewayMgmtAuth rejects UDP gateway missing gateway_observed_addr_v1,
	//    while accepting QUIC gateway without gateway_observed_addr_v1.
	runGwAuth := func(gwID string, ch *pb.GatewayChannel, caps []string, seed byte) *pb.GatewayMgmtWelcome {
		priv := deterministicKey(seed)
		pub := priv.Public().(ed25519.PublicKey)
		ctrl.ApproveGatewayNode(gwID, primaryGatewayEndpoint([]*pb.GatewayChannel{ch}))
		st := &GatewayMgmtConnState{StreamKey: "s-" + gwID}
		hp, _ := proto.Marshal(&pb.GatewayMgmtHello{
			GatewayId: gwID, GatewayPubKey: pub, ClientNonce: bytes.Repeat([]byte{seed}, 16),
			ClientTimeUnixMs: time.Now().UnixMilli(), GatewayChannel: ch, Capabilities: caps,
		})
		cp, err := ctrl.HandleGatewayMgmtHelloPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtHello,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: hp,
		}, st)
		if err != nil {
			t.Fatalf("hello %s: %v", gwID, err)
		}
		var chal pb.GatewayMgmtChallenge
		_ = proto.Unmarshal(cp.Payload, &chal)
		nowMs := time.Now().UnixMilli()
		proof := &pb.GatewayMgmtAuthProof{
			GatewayId: gwID, GatewayPubKey: pub, ServerNonce: chal.ServerNonce,
			ClientNonce: bytes.Repeat([]byte{seed}, 16), AuthUnixMs: nowMs,
			Capabilities: caps, GatewayChannel: ch,
		}
		sig, _ := SignGatewayMgmtAuth(priv, proof)
		ap, _ := proto.Marshal(&pb.GatewayMgmtAuth{AuthUnixMs: nowMs, Signature: sig})
		wp, _, err := ctrl.HandleGatewayMgmtAuthPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtAuth,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: ap,
		}, st, func(*protocol.Packet) error { return nil })
		if err != nil {
			t.Fatalf("auth %s: %v", gwID, err)
		}
		var wel pb.GatewayMgmtWelcome
		_ = proto.Unmarshal(wp.Payload, &wel)
		return &wel
	}
	udpCh := &pb.GatewayChannel{
		Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP, Addr: "udp://gw-udp.local:29901",
		UdpPublicKey: bytes.Repeat([]byte{0x11}, 32), UdpKeyId: "uk1",
	}
	welBadUDP := runGwAuth("gw-udp-old", udpCh, append(append([]string(nil), requiredModernGatewayCapabilities...), capabilityGatewayUDPV2), 0x81)
	if welBadUDP.Ok || !strings.Contains(welBadUDP.Reason, GatewayObservedAddrCapability) {
		t.Fatalf("expected UDP gateway without observed_addr to be rejected, got %+v", welBadUDP)
	}
	quicCh := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://gw-quic.local:29900"}
	welGoodQUIC := runGwAuth("gw-quic-ok", quicCh, requiredModernGatewayCapabilities, 0x82)
	if !welGoodQUIC.Ok {
		t.Fatalf("expected QUIC gateway with modern caps to be accepted, got %+v", welGoodQUIC)
	}

	// 4. Unsigned registration is rejected even though RequireRegistrationProof=false in config.
	unsignedReq := &pb.RegistrationRequest{
		Token:        "marketing.ms.net",
		DeviceId:     "dev-unsigned",
		Name:         "unsigned-node",
		Version:      "0.9.0",
		DevicePubKey: deterministicKey(0x83).Public().(ed25519.PublicKey),
		OnlineKxPub:  bytes.Repeat([]byte{0x44}, 32),
	}
	rawUnsigned, _ := proto.Marshal(unsignedReq)
	_, _, _, unsignedErr := ctrl.HandleRegistrationPacketWithSession(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: rawUnsigned,
	}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 5000}, allModernTestClientCaps(), bytes.Repeat([]byte{0xaa}, 32))
	if unsignedErr == nil {
		t.Fatal("expected unsigned registration to be rejected unconditionally in P5-03")
	}

	// 5. Brand-new group network (marketing.ms.net) & personal network (personal:sdl-alice@user.ms.net)
	//    auto-provision atomically in modern_only on first registration!
	registerModern := func(userID, group, devID string, seed byte, port int) *pb.RegistrationResponse {
		priv := deterministicKey(seed)
		pub := priv.Public().(ed25519.PublicKey)
		if _, err := ctrl.UMCreateUserWithID(userID, group, "ms.net"); err != nil && !strings.Contains(err.Error(), "exists") {
			t.Fatalf("create user %s: %v", userID, err)
		}
		tkt, err := ctrl.UMIssueDeviceTicket(userID, group, 5*time.Minute)
		if err != nil {
			t.Fatalf("issue ticket: %v", err)
		}
		if _, err := ctrl.UMAuthDevice(userID, group, devID, tkt.Ticket, pub); err != nil {
			t.Fatalf("bind device: %v", err)
		}
		nonce := bytes.Repeat([]byte{seed}, 32)
		kx := bytes.Repeat([]byte{seed ^ 0x55}, 32)
		req := &pb.RegistrationRequest{
			Token:        group,
			DeviceId:     devID,
			Name:         devID,
			Version:      "2.0.0",
			DevicePubKey: pub,
			OnlineKxPub:  kx,
			RegistrationSignature: ed25519.Sign(priv, BuildRegistrationSignedPayload(nonce, group, devID, pub, kx)),
		}
		raw, _ := proto.Marshal(req)
		rp, _, _, err := ctrl.HandleRegistrationPacketWithSession(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: raw,
		}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20), Port: port}, allModernTestClientCaps(), nonce)
		if err != nil {
			t.Fatalf("register %s in %s: %v", devID, group, err)
		}
		var resp pb.RegistrationResponse
		_ = proto.Unmarshal(rp.Payload, &resp)
		return &resp
	}

	groupResp := registerModern("u-mkt", "marketing.ms.net", "dev-mkt-1", 0x91, 6001)
	if !groupResp.ManifestAuthorityEnabled || !groupResp.OndemandControlEffective || groupResp.DefaultPunchCoordinator != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER {
		t.Fatalf("brand-new group network must initialize in modern_only+authority+ondemand+peer_punch, got %+v", groupResp)
	}
	personalResp := registerModern("sdl-alice", "user.ms.net", "dev-alice-1", 0x92, 6002)
	if !personalResp.ManifestAuthorityEnabled || !personalResp.OndemandControlEffective {
		t.Fatalf("brand-new personal network must initialize in modern_only+authority+ondemand, got %+v", personalResp)
	}

	for _, nk := range []string{"marketing.ms.net", "personal:sdl-alice@user.ms.net"} {
		st, err := db.GetNetworkRetirementState(ctx, "phase5-p503-strict", nk)
		if err != nil {
			t.Fatalf("GetNetworkRetirementState(%s): %v", nk, err)
		}
		if !st.AuthorityEnabled || st.LegacyTicketsAllowed || !st.AutonomousPunchEnabled || !st.OnDemandControlEnabled || st.RetirementMode != store.RetirementModeModernOnly || !st.CreatedInModernOnly {
			t.Fatalf("network %s not atomically initialized in modern_only: %+v", nk, st)
		}
	}
}

func TestPolicyCachesRejectStaleEpochAndRetiredInstance(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	netKey := "sales.ms.net"
	instA := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	instB := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	ctrl.cacheNetworkRetirementState(store.NetworkRetirementState{
		NetworkKey: netKey, NetworkInstanceID: instA, RetirementMode: store.RetirementModeModernOnly, SyncPolicyEpoch: 6,
	})
	ctrl.cacheNetworkRetirementState(store.NetworkRetirementState{
		NetworkKey: netKey, NetworkInstanceID: instA, RetirementMode: store.RetirementModeCompatible, SyncPolicyEpoch: 5,
	})
	if ctrl.retirementModes[netKey].SyncPolicyEpoch != 6 {
		t.Fatalf("stale epoch overwrote retirementModes: %+v", ctrl.retirementModes[netKey])
	}

	ctrl.cacheNetworkPunchPolicy(store.NetworkPunchPolicy{
		NetworkKey: netKey, NetworkInstanceID: instA, AutonomousPunchEnabled: true, PunchPolicyEpoch: 4,
	})
	ctrl.cacheNetworkPunchPolicy(store.NetworkPunchPolicy{
		NetworkKey: netKey, NetworkInstanceID: instA, AutonomousPunchEnabled: false, PunchPolicyEpoch: 3,
	})
	if ctrl.punchPolicies[netKey].PunchPolicyEpoch != 4 {
		t.Fatalf("stale epoch overwrote punchPolicies: %+v", ctrl.punchPolicies[netKey])
	}

	ctrl.cacheNetworkOnDemandPolicy(store.NetworkOnDemandPolicy{
		NetworkKey: netKey, NetworkInstanceID: instA, OnDemandControlEnabled: true, SyncPolicyEpoch: 6,
	})
	ctrl.cacheNetworkOnDemandPolicy(store.NetworkOnDemandPolicy{
		NetworkKey: netKey, NetworkInstanceID: instA, OnDemandControlEnabled: false, SyncPolicyEpoch: 5,
	})
	if ctrl.ondemandPolicies[netKey].SyncPolicyEpoch != 6 {
		t.Fatalf("stale epoch overwrote ondemandPolicies: %+v", ctrl.ondemandPolicies[netKey])
	}

	ctrl.invalidateNetworkRetirementState(netKey, instA)
	ctrl.replaceNetworkRetirementState(store.NetworkRetirementState{
		NetworkKey: netKey, NetworkInstanceID: instB, RetirementMode: store.RetirementModeModernOnly, SyncPolicyEpoch: 1,
	})
	ctrl.replaceNetworkRetirementState(store.NetworkRetirementState{
		NetworkKey: netKey, NetworkInstanceID: instA, RetirementMode: store.RetirementModeModernOnly, SyncPolicyEpoch: 99,
	})
	if ctrl.retirementModes[netKey].NetworkInstanceID != instB {
		t.Fatalf("retired instance A overwrote replacement instance B: %+v", ctrl.retirementModes[netKey])
	}
}

func TestP503StartupRejectsNonRetiredExistingNetworks(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.DB().Close() })
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := db.DB().ExecContext(ctx, `
		TRUNCATE TABLE
			um_gateway_authorizations,
			um_network_instances
		RESTART IDENTITY CASCADE
	`); err != nil {
		t.Fatalf("truncate tables: %v", err)
	}
	issuer := "p503-startup-preflight.ms.net"

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-preflight-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x61}, 32)))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-preflight-k1")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x62}, 32)))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "auth-preflight-k1")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x63}, 32)))
	t.Setenv("SDL_REVOCATION_KEY_ID", "rev-preflight-k1")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x64}, 32)))
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))

	cfg := &config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Netmask:          "255.255.255.0",
		DefaultDomain:    "ms.net",
		DefaultGatewayID: "default",
		ListenAddr:       ":4242",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales":     {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
					"marketing": {Gateway: net.ParseIP("10.27.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}
	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Stop()

	// 1. Clean modern_only active network + retired non-modern historical instance -> allowed.
	if _, _, err := ctrl.pgStore.EnsureNetworkInstance(ctx, issuer, "sales.ms.net", "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().ExecContext(ctx, `
		INSERT INTO um_network_instances (
			issuer, network_instance_id, network_key,
			authority_enabled, legacy_tickets_allowed, autonomous_punch_enabled,
			retirement_mode, retired_at
		) VALUES ($1, '11111111-1111-4111-8111-111111111111', 'legacy-retired.ms.net', FALSE, TRUE, FALSE, 'compatible', now())
	`, issuer); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ValidateP503StartupAuthority(); err != nil {
		t.Fatalf("expected startup preflight to pass when all active networks are modern_only, got: %v", err)
	}

	// 2. Insert an active unmigrated network violating all 4 invariants -> startup MUST fail
	//    with network name + unmet conditions, and MUST NOT mutate the database row.
	if _, err := db.DB().ExecContext(ctx, `
		INSERT INTO um_network_instances (
			issuer, network_instance_id, network_key,
			authority_enabled, legacy_tickets_allowed, autonomous_punch_enabled,
			retirement_mode
		) VALUES ($1, '22222222-2222-4222-8222-222222222222', 'marketing.ms.net', FALSE, TRUE, FALSE, 'require_modern')
	`, issuer); err != nil {
		t.Fatal(err)
	}
	err = ctrl.ValidateP503StartupAuthority()
	if err == nil {
		t.Fatal("expected ValidateP503StartupAuthority to refuse startup for unmigrated active network")
	}
	msg := err.Error()
	for _, want := range []string{
		"marketing.ms.net",
		`retirement_mode="require_modern"`,
		"authority_enabled=false",
		"legacy_tickets_allowed=true",
		"autonomous_punch_enabled=false",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("expected startup error to contain %q, got: %s", want, msg)
		}
	}

	// Verify read-only guarantee: DB row was NOT auto-mutated.
	st, err := ctrl.pgStore.GetNetworkRetirementState(ctx, issuer, "marketing.ms.net")
	if err != nil {
		t.Fatalf("read marketing.ms.net after rejected startup: %v", err)
	}
	if st.RetirementMode != store.RetirementModeRequireModern || st.AuthorityEnabled || !st.LegacyTicketsAllowed || st.AutonomousPunchEnabled {
		t.Fatalf("ValidateP503StartupAuthority unexpectedly mutated DB state: %+v", st)
	}
}
