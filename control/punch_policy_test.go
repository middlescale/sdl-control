package control

import (
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
	"sdl-control/util"
)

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

func submitClientStatusForPunchTest(t *testing.T, ctrl *Controller, srcVIP uint32, pubPort uint32, reason pb.PunchTriggerReason) *protocol.Packet {
	t.Helper()
	status := &pb.ClientStatusInfo{
		Source:            srcVIP,
		NatType:           pb.PunchNatType_Cone,
		PunchTriggerReason: reason,
		PublicUdpEndpoints: []*pb.PunchEndpoint{
			{Ip: util.IpToUint32(net.IPv4(198, 51, 100, byte(srcVIP&0xff))), Port: pubPort},
		},
	}
	payload, err := proto.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	pkt := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoClientStatusInfo,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     util.Uint32ToIP(srcVIP),
		DstIP:     net.IPv4(10, 26, 0, 1),
		Payload:   payload,
	}
	if _, err := ctrl.HandleClientStatusInfoPacket(pkt); err != nil {
		t.Fatalf("HandleClientStatusInfoPacket: %v", err)
	}
	return pkt
}

func TestPerPairPunchCoordinatorMixedLegacyAndRollback(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	newCaps := []string{capabilityUDPEndpointReportV1, "punch_coord_v1", HRWRendezvousCapability, PeerPunchCoordCapability}
	legacyCaps := []string{capabilityUDPEndpointReportV1, "punch_coord_v1"}

	// Default policy is CONTROL (epoch 1).
	respA := mustRegisterWithCaps(t, ctrl, "dev-a", "node-a", &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 10001}, newCaps)
	if respA.GetPunchPolicyEpoch() != 1 || respA.GetPunchScheduleSeq() != 1 {
		t.Fatalf("expected epoch=1 seq=1, got epoch=%d seq=%d", respA.GetPunchPolicyEpoch(), respA.GetPunchScheduleSeq())
	}
	if respA.GetDefaultPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL {
		t.Fatalf("expected default CONTROL, got %v", respA.GetDefaultPunchCoordinator())
	}

	respB := mustRegisterWithCaps(t, ctrl, "dev-b", "node-b", &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 10002}, newCaps)
	respC := mustRegisterWithCaps(t, ctrl, "dev-c", "node-c", &net.UDPAddr{IP: net.IPv4(198, 51, 100, 3), Port: 10003}, legacyCaps)

	// Enable autonomous punch for the test network (epoch 1 -> 2).
	netKey := "default.ms.net"
	if info, ok := ctrl.nc.FindClientByVirtualIP(respA.GetVirtualIp()); ok {
		netKey = clientNetworkKey(info, netKey)
	}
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
	if len(pushPackets) != 3 {
		t.Fatalf("expected 3 push packets, got %d", len(pushPackets))
	}

	var listForA, listForC *pb.DeviceList
	for _, pkt := range pushPackets {
		var dl pb.DeviceList
		if err := proto.Unmarshal(pkt.Payload, &dl); err != nil {
			t.Fatalf("unmarshal push: %v", err)
		}
		dst := util.IpToUint32(pkt.DstIP)
		if dst == respA.GetVirtualIp() {
			listForA = &dl
		} else if dst == respC.GetVirtualIp() {
			listForC = &dl
		}
	}
	if listForA == nil || listForC == nil {
		t.Fatalf("missing DeviceList pushes for A or C")
	}
	if listForA.GetPunchPolicyEpoch() != 2 || listForA.GetPunchScheduleSeq() != 2 {
		t.Fatalf("expected A push epoch=2 seq=2, got epoch=%d seq=%d", listForA.GetPunchPolicyEpoch(), listForA.GetPunchScheduleSeq())
	}
	if listForA.GetDefaultPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER {
		t.Fatalf("expected A default PEER, got %v", listForA.GetDefaultPunchCoordinator())
	}
	// A sees B as PEER (both support peer_punch_coord_v1) and C as CONTROL (legacy peer).
	modeAtoB := pb.PunchCoordinatorMode_PUNCH_COORDINATOR_UNSPECIFIED
	modeAtoC := pb.PunchCoordinatorMode_PUNCH_COORDINATOR_UNSPECIFIED
	for _, d := range listForA.GetDeviceInfoList() {
		if d.GetVirtualIp() == respB.GetVirtualIp() {
			modeAtoB = d.GetPunchCoordinator()
		} else if d.GetVirtualIp() == respC.GetVirtualIp() {
			modeAtoC = d.GetPunchCoordinator()
		}
	}
	if modeAtoB != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER {
		t.Fatalf("expected A->B PEER, got %v", modeAtoB)
	}
	if modeAtoC != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL {
		t.Fatalf("expected A->C CONTROL, got %v", modeAtoC)
	}
	// Legacy client C sees default CONTROL and all peers CONTROL.
	if listForC.GetDefaultPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL {
		t.Fatalf("expected legacy C default CONTROL, got %v", listForC.GetDefaultPunchCoordinator())
	}
	for _, d := range listForC.GetDeviceInfoList() {
		if d.GetPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL {
			t.Fatalf("expected legacy C peer %x to be CONTROL, got %v", d.GetVirtualIp(), d.GetPunchCoordinator())
		}
	}

	// Control punch scheduling MUST skip (A, B) while still issuing PunchStart for (A, C).
	submitClientStatusForPunchTest(t, ctrl, respB.GetVirtualIp(), 20002, pb.PunchTriggerReason_StatusReportOnly)
	submitClientStatusForPunchTest(t, ctrl, respC.GetVirtualIp(), 20003, pb.PunchTriggerReason_StatusReportOnly)
	pktA := submitClientStatusForPunchTest(t, ctrl, respA.GetVirtualIp(), 20001, pb.PunchTriggerReason_PunchTriggerRouteTimeout)
	punchPackets, err := ctrl.BuildPunchStartPacketsFromStatusInNetwork(pktA, netKey)
	if err != nil {
		t.Fatalf("BuildPunchStartPacketsFromStatusInNetwork: %v", err)
	}
	if len(punchPackets) == 0 {
		t.Fatalf("expected PunchStart packets for mixed legacy pair (A, C)")
	}
	sawPairAC := false
	for _, p := range punchPackets {
		var ps pb.PunchStart
		if err := proto.Unmarshal(p.Payload, &ps); err != nil {
			t.Fatalf("unmarshal PunchStart: %v", err)
		}
		if (ps.GetSource() == respA.GetVirtualIp() && ps.GetTarget() == respB.GetVirtualIp()) ||
			(ps.GetSource() == respB.GetVirtualIp() && ps.GetTarget() == respA.GetVirtualIp()) {
			t.Fatalf("Control must NOT emit PunchStart for PEER-scheduled pair (A, B)")
		}
		if (ps.GetSource() == respA.GetVirtualIp() && ps.GetTarget() == respC.GetVirtualIp()) ||
			(ps.GetSource() == respC.GetVirtualIp() && ps.GetTarget() == respA.GetVirtualIp()) {
			sawPairAC = true
		}
	}
	if !sawPairAC {
		t.Fatalf("expected Control to emit PunchStart for legacy pair (A, C)")
	}

	// Same-epoch peer capability upgrade: C reconnects with peer_punch_coord_v1 -> A receives seq=3 with C=PEER.
	_ = mustRegisterWithCaps(t, ctrl, "dev-c", "node-c", &net.UDPAddr{IP: net.IPv4(198, 51, 100, 3), Port: 10013}, newCaps)
	peerChangePushes, err := ctrl.BuildPushDeviceListPacketsForPeerChangeInNetwork(netKey, respC.GetVirtualIp())
	if err != nil {
		t.Fatalf("BuildPushDeviceListPacketsForPeerChangeInNetwork: %v", err)
	}
	for _, pkt := range peerChangePushes {
		if util.IpToUint32(pkt.DstIP) != respA.GetVirtualIp() {
			continue
		}
		var dl pb.DeviceList
		if err := proto.Unmarshal(pkt.Payload, &dl); err != nil {
			t.Fatalf("unmarshal peer change push: %v", err)
		}
		if dl.GetPunchPolicyEpoch() != 2 || dl.GetPunchScheduleSeq() != 3 {
			t.Fatalf("expected same epoch=2 seq=3, got epoch=%d seq=%d", dl.GetPunchPolicyEpoch(), dl.GetPunchScheduleSeq())
		}
		for _, d := range dl.GetDeviceInfoList() {
			if d.GetVirtualIp() == respC.GetVirtualIp() && d.GetPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER {
				t.Fatalf("expected upgraded C to become PEER, got %v", d.GetPunchCoordinator())
			}
		}
	}

	// Rollback: disable autonomous punch (epoch 2 -> 3), push CONTROL to all clients, and resume Control PunchStart for (A, B).
	policy, err = ctrl.SetNetworkAutonomousPunch(context.Background(), netKey, false)
	if err != nil {
		t.Fatalf("SetNetworkAutonomousPunch(false): %v", err)
	}
	if policy.AutonomousPunchEnabled || policy.PunchPolicyEpoch != 3 {
		t.Fatalf("expected enabled=false epoch=3, got %+v", policy)
	}
	rollbackPushes, err := ctrl.BuildPushDeviceListPacketsForNetwork(netKey)
	if err != nil {
		t.Fatalf("BuildPushDeviceListPacketsForNetwork rollback: %v", err)
	}
	for _, pkt := range rollbackPushes {
		var dl pb.DeviceList
		if err := proto.Unmarshal(pkt.Payload, &dl); err != nil {
			t.Fatalf("unmarshal rollback push: %v", err)
		}
		if dl.GetPunchPolicyEpoch() != 3 {
			t.Fatalf("expected rollback epoch=3, got %d", dl.GetPunchPolicyEpoch())
		}
		if dl.GetDefaultPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL {
			t.Fatalf("expected rollback default CONTROL, got %v", dl.GetDefaultPunchCoordinator())
		}
		for _, d := range dl.GetDeviceInfoList() {
			if d.GetPunchCoordinator() != pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL {
				t.Fatalf("expected rollback peer CONTROL, got %v", d.GetPunchCoordinator())
			}
		}
	}
	// Trigger manual recovery on A->B after rollback: Control MUST emit PunchStart for (A, B).
	statusRollback := &pb.ClientStatusInfo{
		Source:              respA.GetVirtualIp(),
		NatType:             pb.PunchNatType_Cone,
		PunchTriggerReason:  pb.PunchTriggerReason_PunchTriggerManualRequest,
		RecoveryPunchTarget: respB.GetVirtualIp(),
		PublicUdpEndpoints: []*pb.PunchEndpoint{
			{Ip: util.IpToUint32(net.IPv4(198, 51, 100, 1)), Port: 20001},
		},
	}
	statusPayload, _ := proto.Marshal(statusRollback)
	statusPkt := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoClientStatusInfo,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     util.Uint32ToIP(respA.GetVirtualIp()),
		DstIP:     net.IPv4(10, 26, 0, 1),
		Payload:   statusPayload,
	}
	if _, err := ctrl.HandleClientStatusInfoPacket(statusPkt); err != nil {
		t.Fatalf("HandleClientStatusInfoPacket rollback: %v", err)
	}
	punchAfterRollback, err := ctrl.BuildPunchStartPacketsFromStatusInNetwork(statusPkt, netKey)
	if err != nil {
		t.Fatalf("BuildPunchStartPacketsFromStatusInNetwork rollback: %v", err)
	}
	sawPairAB := false
	for _, p := range punchAfterRollback {
		var ps pb.PunchStart
		if err := proto.Unmarshal(p.Payload, &ps); err != nil {
			t.Fatalf("unmarshal rollback PunchStart: %v", err)
		}
		if (ps.GetSource() == respA.GetVirtualIp() && ps.GetTarget() == respB.GetVirtualIp()) ||
			(ps.GetSource() == respB.GetVirtualIp() && ps.GetTarget() == respA.GetVirtualIp()) {
			sawPairAB = true
		}
	}
	if !sawPairAB {
		t.Fatalf("expected Control to resume PunchStart for (A, B) after rollback")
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
	issuer := "ctrl-p3-restart"
	netKey := "sales.ms.net"
	if _, _, err := db.EnsureNetworkInstance(ctx, issuer, netKey, "11111111-2222-4333-8444-555555555555"); err != nil {
		t.Fatalf("EnsureNetworkInstance: %v", err)
	}
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "false")
	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              netKey,
		GatewayTicketSecret: "test-secret-0123456789abcdef0123456789",
	}

	ctrl1, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatalf("NewController(1): %v", err)
	}
	p0 := ctrl1.GetNetworkPunchPolicy(netKey)
	if p0.AutonomousPunchEnabled || p0.PunchPolicyEpoch != 1 {
		t.Fatalf("initial policy expected enabled=false epoch=1, got %+v", p0)
	}
	p1, err := ctrl1.SetNetworkAutonomousPunch(ctx, netKey, true)
	if err != nil || !p1.AutonomousPunchEnabled || p1.PunchPolicyEpoch != 2 {
		t.Fatalf("enable expected enabled=true epoch=2, got %+v err=%v", p1, err)
	}
	p2, err := ctrl1.SetNetworkAutonomousPunch(ctx, netKey, false)
	if err != nil || p2.AutonomousPunchEnabled || p2.PunchPolicyEpoch != 3 {
		t.Fatalf("disable expected enabled=false epoch=3, got %+v err=%v", p2, err)
	}
	ctrl1.Stop()

	// Simulate Control restart with a fresh Controller reading from the same PostgreSQL DB.
	ctrl2, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatalf("NewController(2): %v", err)
	}
	defer ctrl2.Stop()
	pAfterRestart := ctrl2.GetNetworkPunchPolicy(netKey)
	if pAfterRestart.AutonomousPunchEnabled || pAfterRestart.PunchPolicyEpoch != 3 {
		t.Fatalf("after restart expected enabled=false epoch=3, got %+v", pAfterRestart)
	}
	p3, err := ctrl2.SetNetworkAutonomousPunch(ctx, netKey, true)
	if err != nil || !p3.AutonomousPunchEnabled || p3.PunchPolicyEpoch != 4 {
		t.Fatalf("post-restart enable expected enabled=true epoch=4, got %+v err=%v", p3, err)
	}
}
