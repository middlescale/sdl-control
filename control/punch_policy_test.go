package control

import (
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
	"sdl-control/util"
)

func allModernTestClientCaps() []string {
	return append([]string{capabilityUDPEndpointReportV1, capabilityGatewayUDPV2}, requiredModernClientCapabilities...)
}

func mustRegisterWithCaps(
	t *testing.T,
	ctrl *Controller,
	devID, name string,
	addr *net.UDPAddr,
	caps []string,
) *pb.RegistrationResponse {
	t.Helper()
	req := newBaseRegisterReq(devID, name)
	pub, priv := testDeviceKeypair(req.GetDeviceId())
	req.DevicePubKey = append([]byte(nil), pub...)
	ensureAuthed(t, ctrl, req.GetToken(), req.GetDeviceId(), req.GetDevicePubKey())
	nonce := make([]byte, registrationNonceLen)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	req.RegistrationSignature = ed25519.Sign(priv, BuildRegistrationSignedPayload(
		nonce,
		req.GetToken(),
		req.GetDeviceId(),
		req.GetDevicePubKey(),
		req.GetOnlineKxPub(),
	))
	payload, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal registration req: %v", err)
	}
	pkt := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoRegistrationRequest,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     net.IPv4(0, 0, 0, 2),
		DstIP:     net.IPv4(0, 0, 0, 1),
		Payload:   payload,
	}
	respPkt, _, _, err := ctrl.HandleRegistrationPacketWithSession(pkt, addr, caps, nonce)
	if err != nil {
		t.Fatalf("HandleRegistrationPacketWithSession(%s): %v", devID, err)
	}
	var resp pb.RegistrationResponse
	if err := proto.Unmarshal(respPkt.Payload, &resp); err != nil {
		t.Fatalf("unmarshal registration resp: %v", err)
	}
	if resp.GetErrorCode() != 0 {
		t.Fatalf("registration error for %s: %d %s", devID, resp.GetErrorCode(), resp.GetErrorMessage())
	}
	return &resp
}

func TestP503PunchCoordinatorFixedPeerAndRefusesDisable(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	modernCaps := allModernTestClientCaps()

	respA := mustRegisterWithCaps(t, ctrl, "dev-a", "node-a", &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 10001}, modernCaps)
	if respA.GetPunchPolicyEpoch() != 1 || respA.GetPunchScheduleSeq() != 1 {
		t.Fatalf("expected epoch=1 seq=1, got epoch=%d seq=%d", respA.GetPunchPolicyEpoch(), respA.GetPunchScheduleSeq())
	}
	if respA.GetDefaultPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER {
		t.Fatalf("expected default PEER in P5-03, got %v", respA.GetDefaultPunchCoordinator())
	}

	respB := mustRegisterWithCaps(t, ctrl, "dev-b", "node-b", &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 10002}, modernCaps)
	if len(respB.GetDeviceInfoList()) != 1 {
		t.Fatalf("expected 1 peer in DeviceInfoList, got %d", len(respB.GetDeviceInfoList()))
	}
	if respB.GetDeviceInfoList()[0].GetPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER {
		t.Fatalf("expected peer coordinator PEER, got %v", respB.GetDeviceInfoList()[0].GetPunchCoordinator())
	}
	if len(respB.GetDeviceInfoList()[0].GetOnlineKxPub()) != 0 {
		t.Fatalf("P5-03 MUST omit DeviceInfo.OnlineKxPub, got %d bytes", len(respB.GetDeviceInfoList()[0].GetOnlineKxPub()))
	}

	netKey := "default.ms.net"
	if info, ok := ctrl.nc.FindClientByVirtualIP(respA.GetVirtualIp()); ok {
		netKey = clientNetworkKey(info, netKey)
	}
	if _, err := ctrl.SetNetworkAutonomousPunch(context.Background(), netKey, false); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("expected SetNetworkAutonomousPunch(false) to be rejected in P5-03, got err=%v", err)
	}

	// Enabling again keeps autonomous punch true and bumps epoch monotonically.
	policy, err := ctrl.SetNetworkAutonomousPunch(context.Background(), netKey, true)
	if err != nil {
		t.Fatalf("SetNetworkAutonomousPunch(true): %v", err)
	}
	if !policy.AutonomousPunchEnabled || policy.PunchPolicyEpoch != 2 {
		t.Fatalf("expected enabled=true epoch=2, got %+v", policy)
	}

	pushPackets, err := ctrl.BuildPushDeviceListPacketsForNetwork(netKey)
	if err != nil {
		t.Fatalf("BuildPushDeviceListPacketsForNetwork: %v", err)
	}
	if len(pushPackets) != 2 {
		t.Fatalf("expected 2 push packets, got %d", len(pushPackets))
	}
	for _, pkt := range pushPackets {
		var dl pb.DeviceList
		if err := proto.Unmarshal(pkt.Payload, &dl); err != nil {
			t.Fatalf("unmarshal push: %v", err)
		}
		if dl.GetPunchPolicyEpoch() != 2 || dl.GetDefaultPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER {
			t.Fatalf("unexpected push policy: epoch=%d default=%v", dl.GetPunchPolicyEpoch(), dl.GetDefaultPunchCoordinator())
		}
		for _, d := range dl.GetDeviceInfoList() {
			if d.GetPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER {
				t.Fatalf("expected peer %x PEER, got %v", d.GetVirtualIp(), d.GetPunchCoordinator())
			}
			if len(d.GetOnlineKxPub()) != 0 {
				t.Fatalf("expected empty OnlineKxPub on pushed DeviceInfo")
			}
		}
	}

	// Missing-capability legacy client MUST be rejected with 426.
	reqLegacy := newBaseRegisterReq("dev-legacy", "node-legacy")
	pubL, privL := testDeviceKeypair(reqLegacy.GetDeviceId())
	reqLegacy.DevicePubKey = append([]byte(nil), pubL...)
	ensureAuthed(t, ctrl, reqLegacy.GetToken(), reqLegacy.GetDeviceId(), reqLegacy.GetDevicePubKey())
	nonce := make([]byte, registrationNonceLen)
	reqLegacy.RegistrationSignature = ed25519.Sign(privL, BuildRegistrationSignedPayload(
		nonce, reqLegacy.GetToken(), reqLegacy.GetDeviceId(), reqLegacy.GetDevicePubKey(), reqLegacy.GetOnlineKxPub(),
	))
	rawLegacy, _ := proto.Marshal(reqLegacy)
	_, _, _, regErr := ctrl.HandleRegistrationPacketWithSession(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: rawLegacy,
	}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 3), Port: 10003}, []string{capabilityUDPEndpointReportV1}, nonce)
	if regErr == nil {
		t.Fatal("expected legacy client missing modern capabilities to be rejected")
	}
	code, reason, _ := classifyRegistrationError(regErr)
	if code != 426 || reason != pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY {
		t.Fatalf("expected 426 MISSING_HANDSHAKE_CAPABILITY, got code=%d reason=%v err=%v", code, reason, regErr)
	}
}

func TestPunchPolicyEpochPersistsMonotonicallyAcrossControlRestartPostgres(t *testing.T) {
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
	if _, err := db.DB().ExecContext(ctx, `TRUNCATE TABLE um_network_instances RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate tables: %v", err)
	}
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "phase5-punch-pg")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gw.json")
	cfg := &config.Config{
		Gateway:       net.ParseIP("10.26.0.1"),
		Netmask:       "255.255.255.0",
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {Groups: map[string]config.GroupConfig{
				"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
			}},
		},
	}
	ctrl1, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ctrl1.ProvisionShadowNetworkInstance(ctx, "sales.ms.net", ""); err != nil {
		t.Fatal(err)
	}
	p1, err := ctrl1.SetNetworkAutonomousPunch(ctx, "sales.ms.net", true)
	if err != nil {
		t.Fatal(err)
	}
	ctrl1.Stop()

	ctrl2, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl2.Stop()
	got := ctrl2.GetNetworkPunchPolicy("sales.ms.net")
	if !got.AutonomousPunchEnabled || got.PunchPolicyEpoch < p1.PunchPolicyEpoch {
		t.Fatalf("expected persisted punch policy epoch>=%d enabled=true, got %+v", p1.PunchPolicyEpoch, got)
	}
	_ = util.Uint32ToIP(0)
}
