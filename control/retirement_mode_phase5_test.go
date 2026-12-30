package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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

func TestControlConfigAllowsEmptyGatewayTicketSecretWhenEd25519KeyConfigured(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(priv.Seed()))

	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "",
		Groups: map[string]config.GroupConfig{
			"sales.ms.net": {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected Config.Validate to succeed with empty gateway_ticket_secret when Ed25519 key is configured, got: %v", err)
	}

	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", "")
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected Config.Validate to fail when both gateway_ticket_secret and SDL_GATEWAY_TICKET_PRIVATE_KEY are empty")
	}
}

func TestLegacyGatewayReportRetiredAndMgmtCapabilityGate(t *testing.T) {
	t.Setenv("SDL_RETIRE_LEGACY_GATEWAY_REPORT", "true")
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret",
		Groups: map[string]config.GroupConfig{
			"sales.ms.net": {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.closeLegacyAudit()

	// 1. Legacy HTTP/3 GatewayReportRequest (AppProto 17) must be rejected without
	//    marking gateway seen/alive.
	reportPayload, _ := proto.Marshal(&pb.GatewayReportRequest{
		GatewayId:    "gw-legacy-http3",
		ReportUnixMs: time.Now().UnixMilli(),
		GatewayChannel: &pb.GatewayChannel{
			Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC,
			Addr: "quic://127.0.0.1:29900",
		},
	})
	respPkt, err := ctrl.HandleGatewayReportPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayReportRequest,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: reportPayload,
	})
	if err != nil {
		t.Fatalf("HandleGatewayReportPacket: %v", err)
	}
	var ack pb.GatewayReportAck
	if err := proto.Unmarshal(respPkt.Payload, &ack); err != nil {
		t.Fatalf("unmarshal GatewayReportAck: %v", err)
	}
	if ack.GetOk() || !strings.Contains(ack.GetReason(), "legacy_gateway_report_retired") {
		t.Fatalf("expected legacy_gateway_report_retired ack, got ok=%v reason=%q", ack.GetOk(), ack.GetReason())
	}

	// 2. GatewayMgmtAuth with missing modern capabilities (e.g. missing
	//    gateway_observed_addr_v1 on UDP gateway) must be rejected with
	//    gateway_upgrade_required.
	gwPub, gwPriv, _ := ed25519.GenerateKey(rand.Reader)
	udpPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ctrl.ApproveGatewayNode("gw-udp-old", "127.0.0.1:29901")
	state := &GatewayMgmtConnState{StreamKey: "s-old-udp"}
	clientNonce := []byte("0123456789abcdef")
	ch := &pb.GatewayChannel{
		Kind:         pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP,
		Addr:         "udp://127.0.0.1:29901",
		UdpPublicKey: udpPub,
		UdpKeyId:     "k1",
	}
	oldCaps := []string{GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability, GatewayOfflineAuthCapability, ManifestNotifyCapability, capabilityGatewayUDPV2}
	helloPayload, _ := proto.Marshal(&pb.GatewayMgmtHello{
		GatewayId:        "gw-udp-old",
		GatewayPubKey:    gwPub,
		Capabilities:     oldCaps,
		GatewayChannel:   ch,
		GatewayVersion:   "0.9.0",
		ClientNonce:      clientNonce,
		ClientTimeUnixMs: time.Now().UnixMilli(),
	})
	chalPkt, err := ctrl.HandleGatewayMgmtHelloPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtHello,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: helloPayload,
	}, state)
	if err != nil {
		t.Fatalf("HandleGatewayMgmtHelloPacket: %v", err)
	}
	var chal pb.GatewayMgmtChallenge
	_ = proto.Unmarshal(chalPkt.Payload, &chal)
	authNowMs := time.Now().UnixMilli()
	sig, err := SignGatewayMgmtAuth(gwPriv, &pb.GatewayMgmtAuthProof{
		GatewayId:      "gw-udp-old",
		GatewayPubKey:  gwPub,
		ServerNonce:    chal.GetServerNonce(),
		ClientNonce:    clientNonce,
		AuthUnixMs:     authNowMs,
		Capabilities:   oldCaps,
		GatewayChannel: ch,
		GatewayVersion: "0.9.0",
	})
	if err != nil {
		t.Fatalf("SignGatewayMgmtAuth: %v", err)
	}
	authPayload, _ := proto.Marshal(&pb.GatewayMgmtAuth{Signature: sig, AuthUnixMs: authNowMs})
	welcomePkt, _, err := ctrl.HandleGatewayMgmtAuthPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtAuth,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: authPayload,
	}, state, func(_ *protocol.Packet) error { return nil })
	if err != nil {
		t.Fatalf("HandleGatewayMgmtAuthPacket: %v", err)
	}
	var welcome pb.GatewayMgmtWelcome
	_ = proto.Unmarshal(welcomePkt.Payload, &welcome)
	if welcome.GetOk() || !strings.Contains(welcome.GetReason(), "gateway_upgrade_required") || !strings.Contains(welcome.GetReason(), GatewayObservedAddrCapability) {
		t.Fatalf("expected gateway_upgrade_required missing %s, got ok=%v reason=%q", GatewayObservedAddrCapability, welcome.GetOk(), welcome.GetReason())
	}
}

func TestLegacyRejectLimiterSamplesLogsAndRateLimits(t *testing.T) {
	lim := newLegacyRejectLimiter()
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	rl, shouldLog, supp := lim.record("10.0.0.1|dev-old|cap", t0)
	if rl || !shouldLog || supp != 0 {
		t.Fatalf("first attempt should log and not be rate-limited: rl=%v log=%v supp=%d", rl, shouldLog, supp)
	}
	for i := 0; i < legacyRejectMaxPerWindow; i++ {
		rl, shouldLog, _ = lim.record("10.0.0.1|dev-old|cap", t0.Add(time.Second))
		if shouldLog {
			t.Fatalf("attempt %d within 60s should suppress log", i)
		}
	}
	if !rl {
		t.Fatal("expected attempt above legacyRejectMaxPerWindow within 60s to be rate-limited")
	}
	// After 61s: new window resets rate limit & emits sampled summary with suppressed count.
	rl, shouldLog, supp = lim.record("10.0.0.1|dev-old|cap", t0.Add(61*time.Second))
	if rl || !shouldLog || supp != legacyRejectMaxPerWindow {
		t.Fatalf("after 61s expected reset + suppressed=%d, got rl=%v log=%v supp=%d", legacyRejectMaxPerWindow, rl, shouldLog, supp)
	}
}

func TestP502RetirementModeStateMachineDormantScanAndModernNewNetworksDB(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("SDL_TEST_DATABASE_URL"))
	}
	if dsn == "" {
		t.Skip("SDL_TEST_DISPOSABLE_POSTGRES_URL not set")
	}
	dbStore, err := store.Open(dsn)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer dbStore.Close()
	if err := dbStore.ApplyMigrations(); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}

	issuer := "p502-gate-" + hex.EncodeToString([]byte{byte(time.Now().UnixNano()), byte(time.Now().UnixNano() >> 8)})
	stockNet := "p502stock.ms.net"
	newGroupNet := "p502newgrp.ms.net"
	ctx := context.Background()

	_, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, ticketPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwAuthPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwRevPriv, _ := ed25519.GenerateKey(rand.Reader)

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "true")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-p502")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-p502")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(ticketPriv.Seed()))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "auth-p502")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(gwAuthPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "rev-p502")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(gwRevPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	t.Setenv("SDL_NEW_NETWORKS_MODERN_ONLY", "false")
	t.Setenv("SDL_RETIRE_LEGACY_GATEWAY_REPORT", "false")
	t.Setenv("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY", "false")

	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "", // Verify P5-02 Control runs with NO legacy HMAC secret!
		Groups: map[string]config.GroupConfig{
			stockNet:         {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
			newGroupNet:      {Gateway: net.IPv4(10, 27, 0, 1), Netmask: "255.255.255.0"},
			"default.ms.net": {Gateway: net.IPv4(10, 28, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate without HMAC secret: %v", err)
	}
	ctrl, err := NewController(cfg, dbStore.DB())
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.closeLegacyAudit()

	// Provision stock network & bind two devices: dev-modern (full caps) and dev-dormant-old (missing noise_only_peer_crypto_v1).
	if _, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, stockNet, ""); err != nil {
		t.Fatalf("ProvisionShadowNetworkInstance: %v", err)
	}
	modPub, modPriv, _ := ed25519.GenerateKey(rand.Reader)
	dormPub, dormPriv, _ := ed25519.GenerateKey(rand.Reader)
	ensureAuthed(t, ctrl, stockNet, "dev-modern", modPub)
	ensureAuthed(t, ctrl, stockNet, "dev-dormant-old", dormPub)

	fullCaps := append([]string{}, requiredModernClientCapabilities...)
	oldCaps := make([]string, 0, len(fullCaps)-1)
	for _, c := range fullCaps {
		if c != NoiseOnlyPeerCryptoCapability {
			oldCaps = append(oldCaps, c)
		}
	}

	registerDev := func(group, devID string, pub ed25519.PublicKey, priv ed25519.PrivateKey, caps []string) (*pb.RegistrationResponse, uint32, error) {
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		kxPub := make([]byte, 32)
		_, _ = rand.Read(kxPub)
		sig := ed25519.Sign(priv, BuildRegistrationSignedPayload(nonce, group, devID, pub, kxPub))
		payload, _ := proto.Marshal(&pb.RegistrationRequest{
			Token:                 group,
			DeviceId:              devID,
			Name:                  devID,
			Version:               "1.1.0",
			DevicePubKey:          pub,
			OnlineKxPub:           kxPub,
			RegistrationSignature: sig,
		})
		respPkt, vip, _, err := ctrl.HandleRegistrationPacketWithSession(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: payload,
		}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41000}, caps, nonce)
		if err != nil {
			return nil, 0, err
		}
		var resp pb.RegistrationResponse
		_ = proto.Unmarshal(respPkt.Payload, &resp)
		return &resp, vip, nil
	}

	if _, _, err := registerDev(stockNet, "dev-modern", modPub, modPriv, fullCaps); err != nil {
		t.Fatalf("register dev-modern: %v", err)
	}
	if _, dormVIP, err := registerDev(stockNet, "dev-dormant-old", dormPub, dormPriv, oldCaps); err != nil {
		t.Fatalf("register dev-dormant-old: %v", err)
	} else {
		// Mark dev-dormant-old as offline (Dormant!) so we prove ModernOnly scans
		// persisted Dormant members too, not just online sessions.
		ctrl.nc.VirtualNetwork.mutex.Lock()
		if n, ok := ctrl.nc.VirtualNetwork.data[stockNet]; ok {
			if cl, ok := n.Clients[dormVIP]; ok {
				cl.ControlOnline = false
				n.Clients[dormVIP] = cl
			}
		}
		ctrl.nc.VirtualNetwork.mutex.Unlock()
	}

	// Enable Authority + Autonomous Punch so prerequisites are met.
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, stockNet, true, false); err != nil {
		t.Fatalf("SetNetworkAuthorityMode: %v", err)
	}
	if _, err := ctrl.SetNetworkAutonomousPunch(ctx, stockNet, true); err != nil {
		t.Fatalf("SetNetworkAutonomousPunch: %v", err)
	}

	// 1. Direct Compatible -> ModernOnly jump MUST be rejected!
	if _, _, err := ctrl.SetNetworkRetirementMode(ctx, stockNet, store.RetirementModeModernOnly, false); err == nil {
		t.Fatal("expected Compatible -> ModernOnly jump to be rejected")
	}

	// 2. Compatible -> RequireModern succeeds and rejects new registrations missing noise_only_peer_crypto_v1 with code 426!
	if _, _, err := ctrl.SetNetworkRetirementMode(ctx, stockNet, store.RetirementModeRequireModern, false); err != nil {
		t.Fatalf("Compatible -> RequireModern: %v", err)
	}
	_, _, regErr := registerDev(stockNet, "dev-dormant-old", dormPub, dormPriv, oldCaps)
	if regErr == nil {
		t.Fatal("expected legacy registration without noise_only_peer_crypto_v1 to be rejected in RequireModern")
	}
	code, reasonEnum, _ := classifyRegistrationError(regErr)
	if code != 426 || reasonEnum != pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY {
		t.Fatalf("expected code=426 MISSING_HANDSHAKE_CAPABILITY, got code=%d reason=%v err=%v", code, reasonEnum, regErr)
	}

	// Cannot disable authority or re-enable legacy tickets or disable autonomous punch while in RequireModern.
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, stockNet, true, true); err == nil {
		t.Fatal("expected re-enabling legacy_tickets_allowed in RequireModern to fail")
	}
	if _, err := ctrl.SetNetworkAutonomousPunch(ctx, stockNet, false); err == nil {
		t.Fatal("expected disabling autonomous_punch_enabled in RequireModern to fail")
	}

	// 3. RequireModern -> ModernOnly WITHOUT --evict-noncompliant MUST fail because of Dormant dev-dormant-old!
	stBlocked, _, err := ctrl.SetNetworkRetirementMode(ctx, stockNet, store.RetirementModeModernOnly, false)
	if err == nil {
		t.Fatal("expected RequireModern -> ModernOnly to fail when Dormant member lacks noise_only_peer_crypto_v1")
	}
	if len(stBlocked.BlockingDevices) != 1 || stBlocked.BlockingDevices[0].DeviceID != "dev-dormant-old" || stBlocked.BlockingDevices[0].Online {
		t.Fatalf("expected blocking Dormant dev-dormant-old, got %+v", stBlocked.BlockingDevices)
	}

	// 4. RequireModern -> ModernOnly WITH --evict-noncompliant evicts dev-dormant-old and succeeds!
	stModern, _, err := ctrl.SetNetworkRetirementMode(ctx, stockNet, store.RetirementModeModernOnly, true)
	if err != nil {
		t.Fatalf("RequireModern -> ModernOnly with evict: %v", err)
	}
	if stModern.RetirementMode != store.RetirementModeModernOnly || len(stModern.EvictedDevices) != 1 {
		t.Fatalf("unexpected modern_only status: %+v", stModern)
	}

	// 5. In ModernOnly, register a second modern peer -> DeviceInfo.OnlineKxPub MUST be omitted AND PunchRequest dropped!
	mod2Pub, mod2Priv, _ := ed25519.GenerateKey(rand.Reader)
	ensureAuthed(t, ctrl, stockNet, "dev-modern-2", mod2Pub)
	respMod2, mod2VIP, err := registerDev(stockNet, "dev-modern-2", mod2Pub, mod2Priv, fullCaps)
	if err != nil {
		t.Fatalf("register dev-modern-2 in ModernOnly: %v", err)
	}
	if len(respMod2.GetDeviceInfoList()) == 0 {
		t.Fatal("expected dev-modern in DeviceInfoList")
	}
	for _, di := range respMod2.GetDeviceInfoList() {
		if len(di.GetOnlineKxPub()) != 0 {
			t.Fatalf("ModernOnly MUST omit DeviceInfo.OnlineKxPub, got %d bytes for %s", len(di.GetOnlineKxPub()), di.GetDeviceId())
		}
	}
	punchPayload, _ := proto.Marshal(&pb.PunchRequest{SessionId: 77, Attempt: 1, Source: mod2VIP, Target: mod2VIP})
	punchResp, punchErr := ctrl.HandlePunchRequestPacketInNetwork(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoPunchRequest,
		SrcIP: net.IPv4(10, 26, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: punchPayload, RouteNetworkKey: stockNet,
	}, stockNet)
	if punchErr != nil || punchResp != nil {
		t.Fatalf("ModernOnly MUST silently drop PunchRequest, got resp=%v err=%v", punchResp, punchErr)
	}

	// 6. Enable SDL_NEW_NETWORKS_MODERN_ONLY=true and verify brand-new group & personal networks
	//    initialize atomically in ModernOnly (and reject legacy clients BEFORE provisioning!).
	t.Setenv("SDL_NEW_NETWORKS_MODERN_ONLY", "true")
	newGrpPub, newGrpPriv, _ := ed25519.GenerateKey(rand.Reader)
	ensureAuthed(t, ctrl, newGroupNet, "dev-newgrp-1", newGrpPub)
	if _, _, err := registerDev(newGroupNet, "dev-newgrp-1", newGrpPub, newGrpPriv, oldCaps); err == nil {
		t.Fatal("expected legacy client to be rejected before provisioning new modern group network")
	}
	if _, err := dbStore.GetNetworkRetirementState(ctx, issuer, newGroupNet); err == nil {
		t.Fatal("rejected legacy client must NOT have provisioned newGroupNet")
	}

	grpResp, _, err := registerDev(newGroupNet, "dev-newgrp-1", newGrpPub, newGrpPriv, fullCaps)
	if err != nil {
		t.Fatalf("modern client in brand-new group network failed: %v", err)
	}
	if !grpResp.GetManifestAuthorityEnabled() || !grpResp.GetOndemandControlEffective() {
		t.Fatalf("expected brand-new group network to immediately enable Authority + OnDemand, got auth=%v ondemand=%v",
			grpResp.GetManifestAuthorityEnabled(), grpResp.GetOndemandControlEffective())
	}
	grpState, err := dbStore.GetNetworkRetirementState(ctx, issuer, newGroupNet)
	if err != nil || grpState.RetirementMode != store.RetirementModeModernOnly || !grpState.CreatedInModernOnly || !grpState.AuthorityEnabled || grpState.LegacyTicketsAllowed || !grpState.AutonomousPunchEnabled || !grpState.OnDemandControlEnabled {
		t.Fatalf("unexpected brand-new group network state: %+v err=%v", grpState, err)
	}

	// Brand-new personal network (default.ms.net -> user:u-personal@default.ms.net).
	persPub, persPriv, _ := ed25519.GenerateKey(rand.Reader)
	persUser, err := ctrl.UMCreateUserWithID("u-personal", "default.ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID personal: %v", err)
	}
	tk, err := ctrl.UMIssueDeviceTicket(persUser.UserID, "default.ms.net", 5*time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket personal: %v", err)
	}
	if _, err := ctrl.UMAuthDevice(persUser.UserID, "default.ms.net", "dev-pers-1", tk.Ticket, persPub); err != nil {
		t.Fatalf("UMAuthDevice personal: %v", err)
	}
	persResp, _, err := registerDev("default.ms.net", "dev-pers-1", persPub, persPriv, fullCaps)
	if err != nil {
		t.Fatalf("modern client in brand-new personal network failed: %v", err)
	}
	if !persResp.GetManifestAuthorityEnabled() || !persResp.GetOndemandControlEffective() {
		t.Fatalf("expected brand-new personal network Authority + OnDemand, got auth=%v ondemand=%v",
			persResp.GetManifestAuthorityEnabled(), persResp.GetOndemandControlEffective())
	}
	persNetKey := NewNetworkIdentity("default.ms.net", "u-personal").Key()
	persState, err := dbStore.GetNetworkRetirementState(ctx, issuer, persNetKey)
	if err != nil || persState.RetirementMode != store.RetirementModeModernOnly || !persState.CreatedInModernOnly {
		t.Fatalf("unexpected brand-new personal network state: %+v err=%v", persState, err)
	}

	// 7. Rolling back newGroupNet out of ModernOnly resets created_in_modern_only = FALSE.
	rolledBack, _, err := ctrl.SetNetworkRetirementMode(ctx, newGroupNet, store.RetirementModeRequireModern, false)
	if err != nil {
		t.Fatalf("rollback ModernOnly -> RequireModern: %v", err)
	}
	if rolledBack.CreatedInModernOnly || rolledBack.RetirementMode != store.RetirementModeRequireModern {
		t.Fatalf("rollback from ModernOnly must clear created_in_modern_only, got %+v", rolledBack)
	}
}

func TestP502RetirementModeDBFailureFailsClosedDB(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("SDL_TEST_DATABASE_URL"))
	}
	if dsn == "" {
		t.Skip("SDL_TEST_DISPOSABLE_POSTGRES_URL not set")
	}
	dbStore, err := store.Open(dsn)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := dbStore.ApplyMigrations(); err != nil {
		dbStore.Close()
		t.Fatalf("ApplyMigrations: %v", err)
	}

	issuer := "p502-failclosed-" + hex.EncodeToString([]byte{byte(time.Now().UnixNano()), byte(time.Now().UnixNano() >> 8)})
	netKey := "p502fc.ms.net"
	_, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "true")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-fc")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret",
		Groups: map[string]config.GroupConfig{
			netKey: {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	ctrl, err := NewController(cfg, dbStore.DB())
	if err != nil {
		dbStore.Close()
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.closeLegacyAudit()

	devPub, devPriv, _ := ed25519.GenerateKey(rand.Reader)
	ensureAuthed(t, ctrl, netKey, "dev-fc-old", devPub)

	// Close the underlying Postgres pool to simulate DB outage/timeout and clear cache.
	dbStore.Close()
	ctrl.retirementModeMu.Lock()
	ctrl.retirementModes = make(map[string]store.NetworkRetirementState)
	ctrl.retirementModeMu.Unlock()

	if mode, err := ctrl.ResolveNetworkRetirementMode(context.Background(), netKey); err == nil {
		t.Fatalf("ResolveNetworkRetirementMode MUST fail closed on DB error, got mode=%q", mode)
	}
	if mode := ctrl.GetNetworkRetirementMode(netKey); mode != store.RetirementModeModernOnly {
		t.Fatalf("GetNetworkRetirementMode MUST fail closed to modern_only on uncached DB error, got %q", mode)
	}

	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	kxPub := make([]byte, 32)
	_, _ = rand.Read(kxPub)
	req := &pb.RegistrationRequest{
		Token:                 netKey,
		DeviceId:              "dev-fc-old",
		Name:                  "dev-fc-old",
		Version:               "1.0.0",
		DevicePubKey:          devPub,
		OnlineKxPub:           kxPub,
		RegistrationSignature: ed25519.Sign(devPriv, BuildRegistrationSignedPayload(nonce, netKey, "dev-fc-old", devPub, kxPub)),
	}
	payload, _ := proto.Marshal(req)
	pkt := &protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: payload,
	}
	oldCaps := []string{ManifestShadowCapability, ManifestAuthorityCapability}
	_, _, _, regErr := ctrl.HandleRegistrationPacketWithSession(pkt, &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 40000}, oldCaps, nonce)
	if regErr == nil || !strings.Contains(regErr.Error(), "failed to query network retirement_mode") {
		t.Fatalf("registration MUST fail closed with retryable DB error when retirement_mode lookup fails, got: %v", regErr)
	}
}

func TestP502RetirementModeConcurrentCASPreventsIllegalJumpDB(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("SDL_TEST_DATABASE_URL"))
	}
	if dsn == "" {
		t.Skip("SDL_TEST_DISPOSABLE_POSTGRES_URL not set")
	}
	dbStore, err := store.Open(dsn)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer dbStore.Close()
	if err := dbStore.ApplyMigrations(); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}

	issuer := "p502-cas-" + hex.EncodeToString([]byte{byte(time.Now().UnixNano()), byte(time.Now().UnixNano() >> 8)})
	netKey := "p502cas.ms.net"
	ctx := context.Background()

	_, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, ticketPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwAuthPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwRevPriv, _ := ed25519.GenerateKey(rand.Reader)

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "true")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-cas")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-cas")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(ticketPriv.Seed()))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "auth-cas")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(gwAuthPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "rev-cas")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(gwRevPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret",
		Groups: map[string]config.GroupConfig{
			netKey: {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	ctrl, err := NewController(cfg, dbStore.DB())
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.closeLegacyAudit()

	if _, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, netKey, ""); err != nil {
		t.Fatalf("provision: %v", err)
	}
	casPub, casPriv, _ := ed25519.GenerateKey(rand.Reader)
	ensureAuthed(t, ctrl, netKey, "dev-cas-1", casPub)
	{
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		kxPub := make([]byte, 32)
		_, _ = rand.Read(kxPub)
		payload, _ := proto.Marshal(&pb.RegistrationRequest{
			Token:                 netKey,
			DeviceId:              "dev-cas-1",
			Name:                  "dev-cas-1",
			Version:               "1.1.0",
			DevicePubKey:          casPub,
			OnlineKxPub:           kxPub,
			RegistrationSignature: ed25519.Sign(casPriv, BuildRegistrationSignedPayload(nonce, netKey, "dev-cas-1", casPub, kxPub)),
		})
		if _, _, _, err := ctrl.HandleRegistrationPacketWithSession(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: payload,
		}, &net.UDPAddr{IP: net.ParseIP("198.51.100.30"), Port: 41001}, requiredModernClientCapabilities, nonce); err != nil {
			t.Fatalf("register dev-cas-1: %v", err)
		}
	}
	if _, err := ctrl.PublishShadowManifest(ctx, netKey, true); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, netKey, true, false); err != nil {
		t.Fatalf("enable authority: %v", err)
	}
	if _, err := ctrl.SetNetworkAutonomousPunch(ctx, netKey, true); err != nil {
		t.Fatalf("enable autonomous punch: %v", err)
	}
	if _, _, err := ctrl.SetNetworkRetirementMode(ctx, netKey, store.RetirementModeRequireModern, false); err != nil {
		t.Fatalf("compatible -> require_modern: %v", err)
	}

	// Simulate Admin B concurrently rolling require_modern -> compatible right
	// after Admin A reads require_modern & scans members, BEFORE Admin A's CAS UPDATE.
	beforeState, err := dbStore.GetNetworkRetirementState(ctx, issuer, netKey)
	if err != nil {
		t.Fatalf("GetNetworkRetirementState: %v", err)
	}
	ctrl.beforeRetirementModeUpdateHook = func() {
		_, _, bErr := dbStore.SetNetworkRetirementMode(
			ctx,
			issuer,
			netKey,
			beforeState.NetworkInstanceID,
			store.RetirementModeRequireModern,
			beforeState.SyncPolicyEpoch,
			store.RetirementModeCompatible,
			time.Now().UTC(),
		)
		if bErr != nil {
			t.Errorf("concurrent Admin B rollback failed: %v", bErr)
		}
	}
	_, _, aErr := ctrl.SetNetworkRetirementMode(ctx, netKey, store.RetirementModeModernOnly, false)
	ctrl.beforeRetirementModeUpdateHook = nil
	if !errors.Is(aErr, store.ErrRetirementModeConflict) {
		t.Fatalf("expected Admin A require_modern -> modern_only to fail with ErrRetirementModeConflict after concurrent rollback, got: %v", aErr)
	}

	afterState, err := dbStore.GetNetworkRetirementState(ctx, issuer, netKey)
	if err != nil {
		t.Fatalf("GetNetworkRetirementState after race: %v", err)
	}
	if afterState.RetirementMode != store.RetirementModeCompatible {
		t.Fatalf("illegal compatible -> modern_only jump must not happen; expected compatible, got %q", afterState.RetirementMode)
	}

	// Verify SQL CAS also rejects stale network_instance_id.
	if _, _, err := dbStore.SetNetworkRetirementMode(
		ctx, issuer, netKey, "00000000-0000-0000-0000-000000000000",
		store.RetirementModeCompatible, afterState.SyncPolicyEpoch,
		store.RetirementModeRequireModern, time.Now().UTC(),
	); !errors.Is(err, store.ErrRetirementModeConflict) {
		t.Fatalf("expected CAS conflict on mismatched network_instance_id, got: %v", err)
	}
}

func TestP502UnsignedRegistrationRejectedInRequireModernAndModernOnlyDB(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("SDL_TEST_DATABASE_URL"))
	}
	if dsn == "" {
		t.Skip("SDL_TEST_DISPOSABLE_POSTGRES_URL not set")
	}
	dbStore, err := store.Open(dsn)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer dbStore.Close()
	if err := dbStore.ApplyMigrations(); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}

	issuer := "p502-unsigned-" + hex.EncodeToString([]byte{byte(time.Now().UnixNano()), byte(time.Now().UnixNano() >> 8)})
	netKey := "p502unsig.ms.net"
	ctx := context.Background()

	_, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, ticketPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwAuthPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwRevPriv, _ := ed25519.GenerateKey(rand.Reader)

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "true")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-unsig")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-unsig")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(ticketPriv.Seed()))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "auth-unsig")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(gwAuthPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "rev-unsig")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(gwRevPriv.Seed()))
	t.Setenv("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY", "false")
	t.Setenv("SDL_NEW_NETWORKS_MODERN_ONLY", "false")
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	requireProofFalse := false
	cfg := &config.Config{
		Gateway:                  net.IPv4(10, 26, 0, 1),
		Netmask:                  "255.255.255.0",
		Domain:                   "ms.net",
		GatewayTicketSecret:      "test-secret",
		RequireRegistrationProof: &requireProofFalse,
		Groups: map[string]config.GroupConfig{
			netKey: {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	ctrl, err := NewController(cfg, dbStore.DB())
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.closeLegacyAudit()

	devPub, devPriv, _ := ed25519.GenerateKey(rand.Reader)
	ensureAuthed(t, ctrl, netKey, "dev-unsig-1", devPub)

	if _, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, netKey, ""); err != nil {
		t.Fatalf("provision: %v", err)
	}
	fullCaps := append([]string{}, requiredModernClientCapabilities...)
	{
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		kxPub := make([]byte, 32)
		_, _ = rand.Read(kxPub)
		payload, _ := proto.Marshal(&pb.RegistrationRequest{
			Token:                 netKey,
			DeviceId:              "dev-unsig-1",
			Name:                  "dev-unsig-1",
			Version:               "1.1.0",
			DevicePubKey:          devPub,
			OnlineKxPub:           kxPub,
			RegistrationSignature: ed25519.Sign(devPriv, BuildRegistrationSignedPayload(nonce, netKey, "dev-unsig-1", devPub, kxPub)),
		})
		if _, _, _, err := ctrl.HandleRegistrationPacketWithSession(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: payload,
		}, &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 41000}, fullCaps, nonce); err != nil {
			t.Fatalf("initial signed registration for binding: %v", err)
		}
	}
	if _, err := ctrl.PublishShadowManifest(ctx, netKey, true); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, netKey, true, false); err != nil {
		t.Fatalf("enable authority: %v", err)
	}
	if _, err := ctrl.SetNetworkAutonomousPunch(ctx, netKey, true); err != nil {
		t.Fatalf("enable autonomous punch: %v", err)
	}
	sendUnsigned := func() error {
		kxPub := make([]byte, 32)
		_, _ = rand.Read(kxPub)
		req := &pb.RegistrationRequest{
			Token:        netKey,
			DeviceId:     "dev-unsig-1",
			Name:         "dev-unsig-1",
			Version:      "1.1.0",
			DevicePubKey: devPub,
			OnlineKxPub:  kxPub,
			// Intentionally empty RegistrationSignature.
		}
		payload, _ := proto.Marshal(req)
		pkt := &protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: payload,
		}
		_, _, _, err := ctrl.HandleRegistrationPacketWithSession(pkt, &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 41000}, fullCaps, []byte("unsig-nonce-1234"))
		return err
	}

	// 1. In Compatible mode with RequireRegistrationProof=false, unsigned still works.
	if err := sendUnsigned(); err != nil {
		t.Fatalf("expected unsigned registration to be allowed in explicit Compatible mode when RequireRegistrationProof=false, got: %v", err)
	}

	// 2. Transition to RequireModern: unsigned MUST be rejected even with RequireRegistrationProof=false!
	if _, _, err := ctrl.SetNetworkRetirementMode(ctx, netKey, store.RetirementModeRequireModern, false); err != nil {
		t.Fatalf("compatible -> require_modern: %v", err)
	}
	if err := sendUnsigned(); err == nil {
		t.Fatal("RequireModern MUST reject unsigned registration even when RequireRegistrationProof=false")
	}

	// 3. Transition to ModernOnly (with eviction of the previous unsigned device if needed):
	//    unsigned MUST still be rejected!
	if _, _, err := ctrl.SetNetworkRetirementMode(ctx, netKey, store.RetirementModeModernOnly, false); err != nil {
		t.Fatalf("require_modern -> modern_only: %v", err)
	}
	if err := sendUnsigned(); err == nil {
		t.Fatal("ModernOnly MUST reject unsigned registration even when RequireRegistrationProof=false")
	}
}

func TestP502ProductionRegistrationEarlyRateLimitShortCircuits(t *testing.T) {
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	netKey := "p502rl.ms.net"
	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret",
		Groups: map[string]config.GroupConfig{
			netKey: {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.closeLegacyAudit()

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	ctrl.legacyAudit.nowFn = func() time.Time { return now }
	ctrl.cacheNetworkRetirementState(store.NetworkRetirementState{
		NetworkKey:     netKey,
		RetirementMode: store.RetirementModeRequireModern,
	})

	devPub, devPriv, _ := ed25519.GenerateKey(rand.Reader)
	ensureAuthed(t, ctrl, netKey, "dev-flood", devPub)

	oldCaps := []string{ManifestShadowCapability, ManifestAuthorityCapability}
	fullCaps := append([]string{}, requiredModernClientCapabilities...)
	remote := &net.UDPAddr{IP: net.ParseIP("198.51.100.77"), Port: 42000}

	sendReg := func(caps []string, corruptSig bool) error {
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		kxPub := make([]byte, 32)
		_, _ = rand.Read(kxPub)
		req := &pb.RegistrationRequest{
			Token:        netKey,
			DeviceId:     "dev-flood",
			Name:         "dev-flood",
			Version:      "1.0.0",
			DevicePubKey: devPub,
			OnlineKxPub:  kxPub,
		}
		if corruptSig {
			req.RegistrationSignature = []byte("not-a-valid-signature")
		} else {
			req.RegistrationSignature = ed25519.Sign(devPriv, BuildRegistrationSignedPayload(nonce, netKey, "dev-flood", devPub, kxPub))
		}
		payload, _ := proto.Marshal(req)
		pkt := &protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: payload,
		}
		_, _, _, err := ctrl.HandleRegistrationPacketWithSession(pkt, remote, caps, nonce)
		return err
	}

	// First legacyRejectMaxPerWindow (20) rejected attempts get the normal 426 upgrade error.
	for i := 0; i < legacyRejectMaxPerWindow; i++ {
		err := sendReg(oldCaps, false)
		if err == nil || !strings.Contains(err.Error(), "client upgrade required") {
			t.Fatalf("attempt %d expected client upgrade required error, got: %v", i+1, err)
		}
	}

	// Attempt 21 within the same 60s window MUST short-circuit EARLY with rate limit
	// BEFORE signature verification (even with a corrupt signature!).
	err = sendReg(oldCaps, true)
	if err == nil || !strings.Contains(err.Error(), "registration rate limited") {
		t.Fatalf("attempt %d expected early rate-limit short-circuit, got: %v", legacyRejectMaxPerWindow+1, err)
	}
	code, _, _ := classifyRegistrationError(err)
	if code != 429 {
		t.Fatalf("expected HTTP-like 429 error code for rate-limited registration, got %d", code)
	}

	// After the 60s window expires, an upgraded client succeeds cleanly and clears the limiter.
	now = now.Add(61 * time.Second)
	if err := sendReg(fullCaps, false); err != nil {
		t.Fatalf("expected upgraded client to succeed after 60s rate-limit window, got: %v", err)
	}
}

func TestP502StaleRetirementModeCacheReadCannotOverwriteNewerEpochOrReplacementInstance(t *testing.T) {
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	netKey := "p502cache.ms.net"
	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret",
		Groups: map[string]config.GroupConfig{
			netKey: {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.closeLegacyAudit()

	t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)

	// 1. Simulate Query A reading (inst-1, require_modern, epoch=5), then Admin B
	//    advancing cache & DB to (inst-1, modern_only, epoch=6), then Query A's
	//    stale read arriving late.
	staleReadA := store.NetworkRetirementState{
		NetworkInstanceID:     "11111111-1111-1111-1111-111111111111",
		NetworkKey:            netKey,
		RetirementMode:        store.RetirementModeRequireModern,
		RetirementModeChanged: t0,
		SyncPolicyEpoch:       5,
	}
	newerWriteB := store.NetworkRetirementState{
		NetworkInstanceID:     "11111111-1111-1111-1111-111111111111",
		NetworkKey:            netKey,
		RetirementMode:        store.RetirementModeModernOnly,
		RetirementModeChanged: t0.Add(time.Second),
		SyncPolicyEpoch:       6,
	}
	ctrl.cacheNetworkRetirementState(newerWriteB)
	ctrl.cacheNetworkRetirementState(staleReadA)
	// Concurrent idempotent Provision (replaceNetworkRetirementState) reading an
	// older epoch on the SAME instance must ALSO not overwrite epoch=6.
	ctrl.replaceNetworkRetirementState(staleReadA)

	if mode := ctrl.GetNetworkRetirementMode(netKey); mode != store.RetirementModeModernOnly {
		t.Fatalf("stale epoch=5 read/provision must NOT overwrite cached epoch=6 modern_only, got %q", mode)
	}
	ctrl.retirementModeMu.RLock()
	cached := ctrl.retirementModes[netKey]
	ctrl.retirementModeMu.RUnlock()
	if cached.SyncPolicyEpoch != 6 {
		t.Fatalf("expected cached SyncPolicyEpoch to stay 6, got %d", cached.SyncPolicyEpoch)
	}

	// 2. A legitimately newer epoch=7 rollback on the same instance MUST update cache.
	rollbackWrite := store.NetworkRetirementState{
		NetworkInstanceID:     "11111111-1111-1111-1111-111111111111",
		NetworkKey:            netKey,
		RetirementMode:        store.RetirementModeRequireModern,
		RetirementModeChanged: t0.Add(2 * time.Second),
		SyncPolicyEpoch:       7,
	}
	ctrl.cacheNetworkRetirementState(rollbackWrite)
	if mode := ctrl.GetNetworkRetirementMode(netKey); mode != store.RetirementModeRequireModern {
		t.Fatalf("expected newer epoch=7 rollback to update cache to require_modern, got %q", mode)
	}

	// 3. Instance replacement: retire inst-1 and provision inst-2 starting at epoch=1.
	//    Epoch MUST NOT be compared across instances, and late reads or late
	//    replaceNetworkRetirementState calls from retired inst-1 MUST NOT reinstall it.
	ctrl.invalidateNetworkRetirementState(netKey, "11111111-1111-1111-1111-111111111111")
	replacementInst := store.NetworkRetirementState{
		NetworkInstanceID:     "22222222-2222-2222-2222-222222222222",
		NetworkKey:            netKey,
		RetirementMode:        store.RetirementModeCompatible,
		RetirementModeChanged: t0.Add(5 * time.Second),
		SyncPolicyEpoch:       1,
	}
	ctrl.replaceNetworkRetirementState(replacementInst)
	if mode := ctrl.GetNetworkRetirementMode(netKey); mode != store.RetirementModeCompatible {
		t.Fatalf("expected replacement instance (epoch=1) to be cached as compatible, got %q", mode)
	}
	// Late read or provision refresh from retired inst-1 (epoch=7 > epoch=1): MUST be dropped!
	ctrl.cacheNetworkRetirementState(rollbackWrite)
	ctrl.replaceNetworkRetirementState(rollbackWrite)
	ctrl.retirementModeMu.RLock()
	afterLate := ctrl.retirementModes[netKey]
	ctrl.retirementModeMu.RUnlock()
	if afterLate.NetworkInstanceID != replacementInst.NetworkInstanceID || afterLate.SyncPolicyEpoch != 1 {
		t.Fatalf("late read/replace from retired instance must NOT overwrite replacement instance cache, got %+v", afterLate)
	}

	// 4. Unified monotonic epoch & instance replacement checks for punchPolicies
	//    and ondemandPolicies caches.
	inst2 := replacementInst.NetworkInstanceID
	inst3 := "33333333-3333-3333-3333-333333333333"

	ctrl.cacheNetworkPunchPolicy(store.NetworkPunchPolicy{
		NetworkInstanceID:      inst2,
		NetworkKey:             netKey,
		AutonomousPunchEnabled: true,
		PunchPolicyEpoch:       4,
	})
	ctrl.cacheNetworkPunchPolicy(store.NetworkPunchPolicy{
		NetworkInstanceID:      inst2,
		NetworkKey:             netKey,
		AutonomousPunchEnabled: false,
		PunchPolicyEpoch:       3,
	})
	if got := ctrl.GetNetworkPunchPolicy(netKey); !got.AutonomousPunchEnabled || got.PunchPolicyEpoch != 4 {
		t.Fatalf("stale PunchPolicy epoch=3 must NOT overwrite cached epoch=4, got %+v", got)
	}

	ctrl.cacheNetworkOnDemandPolicy(store.NetworkOnDemandPolicy{
		NetworkInstanceID:      inst2,
		NetworkKey:             netKey,
		OnDemandControlEnabled: true,
		SyncPolicyEpoch:        6,
	})
	ctrl.cacheNetworkOnDemandPolicy(store.NetworkOnDemandPolicy{
		NetworkInstanceID:      inst2,
		NetworkKey:             netKey,
		OnDemandControlEnabled: false,
		SyncPolicyEpoch:        5,
	})
	if got := ctrl.GetNetworkOnDemandPolicy(netKey); !got.OnDemandControlEnabled || got.SyncPolicyEpoch != 6 {
		t.Fatalf("stale OnDemandPolicy epoch=5 must NOT overwrite cached epoch=6, got %+v", got)
	}

	// Instance retirement invalidates all 3 caches and new inst3 (epoch=1) replaces cleanly;
	// late reads from retired inst2 with higher epochs MUST be dropped.
	ctrl.invalidateNetworkRetirementState(netKey, inst2)
	ctrl.cacheNetworkPunchPolicy(store.NetworkPunchPolicy{
		NetworkInstanceID:      inst3,
		NetworkKey:             netKey,
		AutonomousPunchEnabled: false,
		PunchPolicyEpoch:       1,
	})
	ctrl.cacheNetworkOnDemandPolicy(store.NetworkOnDemandPolicy{
		NetworkInstanceID:      inst3,
		NetworkKey:             netKey,
		OnDemandControlEnabled: false,
		SyncPolicyEpoch:        1,
	})
	ctrl.cacheNetworkPunchPolicy(store.NetworkPunchPolicy{
		NetworkInstanceID:      inst2,
		NetworkKey:             netKey,
		AutonomousPunchEnabled: true,
		PunchPolicyEpoch:       4,
	})
	ctrl.cacheNetworkOnDemandPolicy(store.NetworkOnDemandPolicy{
		NetworkInstanceID:      inst2,
		NetworkKey:             netKey,
		OnDemandControlEnabled: true,
		SyncPolicyEpoch:        6,
	})
	if got := ctrl.GetNetworkPunchPolicy(netKey); got.NetworkInstanceID != inst3 || got.PunchPolicyEpoch != 1 {
		t.Fatalf("late PunchPolicy read from retired inst2 must NOT overwrite inst3, got %+v", got)
	}
	if got := ctrl.GetNetworkOnDemandPolicy(netKey); got.NetworkInstanceID != inst3 || got.SyncPolicyEpoch != 1 {
		t.Fatalf("late OnDemandPolicy read from retired inst2 must NOT overwrite inst3, got %+v", got)
	}
}

func TestP502UnauthenticatedGatewayReportUsesFixedUnknownAuditKey(t *testing.T) {
	t.Setenv("SDL_RETIRE_LEGACY_GATEWAY_REPORT", "true")
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret",
		Groups: map[string]config.GroupConfig{
			"sales.ms.net": {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.closeLegacyAudit()

	// Send 50 unauthenticated retired GatewayReportRequests with distinct spoofed IDs.
	const totalSpoofed = 50
	for i := 0; i < totalSpoofed; i++ {
		reportPayload, _ := proto.Marshal(&pb.GatewayReportRequest{
			GatewayId:    fmt.Sprintf("gw-spoof-%d", i),
			ReportUnixMs: time.Now().UnixMilli(),
		})
		respPkt, err := ctrl.HandleGatewayReportPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayReportRequest,
			SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: reportPayload,
		})
		if err != nil {
			t.Fatalf("HandleGatewayReportPacket[%d]: %v", i, err)
		}
		var ack pb.GatewayReportAck
		_ = proto.Unmarshal(respPkt.Payload, &ack)
		if ack.GetOk() || !strings.Contains(ack.GetReason(), "legacy_gateway_report_retired") {
			t.Fatalf("expected legacy_gateway_report_retired ack, got ok=%v reason=%q", ack.GetOk(), ack.GetReason())
		}
	}

	ctrl.legacyAudit.mu.Lock()
	pendingCount := len(ctrl.legacyAudit.pending)
	var foundKey string
	var foundTotal int64
	for k, v := range ctrl.legacyAudit.pending {
		foundKey = k.networkKey
		foundTotal += v.count
	}
	ctrl.legacyAudit.mu.Unlock()

	if pendingCount != 1 {
		t.Fatalf("unauthenticated gateway rejections MUST collapse into 1 fixed audit key, got %d distinct keys", pendingCount)
	}
	if foundKey != legacyAuditUnknownGatewayKey {
		t.Fatalf("expected audit key %q, got %q", legacyAuditUnknownGatewayKey, foundKey)
	}
	if foundTotal != totalSpoofed {
		t.Fatalf("expected total rejected count %d, got %d", totalSpoofed, foundTotal)
	}
}

func TestResolveNetworkRetirementModeWithoutAuthorityIssuer(t *testing.T) {
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "0")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "")
	t.Setenv("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY", "false")
	t.Setenv("SDL_NEW_NETWORKS_MODERN_ONLY", "false")
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))

	ctrl, err := NewController(&config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		GatewayTicketSecret: "test-secret",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
				},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Stop()
	// Simulate Postgres-backed controller before manifest authority/issuer is enabled.
	ctrl.pgStore = &store.Store{}

	mode, err := ctrl.ResolveNetworkRetirementMode(context.Background(), "sales.ms.net")
	if err != nil || mode != store.RetirementModeCompatible {
		t.Fatalf("expected compatible when authority & strict gates are disabled without issuer, got mode=%q err=%v", mode, err)
	}
	if got := ctrl.GetNetworkRetirementMode("sales.ms.net"); got != store.RetirementModeCompatible {
		t.Fatalf("expected GetNetworkRetirementMode=compatible without issuer/gates, got %q", got)
	}

	// Enabling a strict retirement gate without an issuer MUST still fail closed.
	t.Setenv("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY", "true")
	if mode, err := ctrl.ResolveNetworkRetirementMode(context.Background(), "sales.ms.net"); err == nil {
		t.Fatalf("expected strict gate without issuer to fail closed, got mode=%q", mode)
	}
	if got := ctrl.GetNetworkRetirementMode("sales.ms.net"); got != store.RetirementModeModernOnly {
		t.Fatalf("expected GetNetworkRetirementMode=modern_only under strict gate without issuer, got %q", got)
	}
}
