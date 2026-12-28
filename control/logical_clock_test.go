package control

import (
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

func TestControlResponsesPopulateServerTimeUnixMs(t *testing.T) {
	t.Setenv("UM_STORE_JSON_PATH", t.TempDir()+"/um.json")
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	ctrl, err := NewController(&config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "g1.ms.net",
		GatewayTicketSecret: "test-secret",
	}, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Stop()

	// 1. HandshakeResponse carries server_time_unix_ms.
	before := time.Now().UnixMilli()
	hsResp := testHandshake(t, ctrl, allModernTestClientCaps()...)
	after := time.Now().UnixMilli()
	if hsResp.GetServerTimeUnixMs() < before || hsResp.GetServerTimeUnixMs() > after {
		t.Fatalf("HandshakeResponse.server_time_unix_ms=%d outside [%d, %d]", hsResp.GetServerTimeUnixMs(), before, after)
	}

	// Register a certified device and check RegistrationResponse.
	user, err := ctrl.UMCreateUserWithID("u-lclk-1", "g1.ms.net", "g1.ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID: %v", err)
	}
	tkt, err := ctrl.UMIssueDeviceTicket(user.UserID, "g1.ms.net", 5*time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket: %v", err)
	}
	devPub, devPriv := testDeviceKeypair("dev-lclk-1")
	if _, err := ctrl.UMAuthDevice(user.UserID, "g1.ms.net", "dev-lclk-1", tkt.Ticket, devPub); err != nil {
		t.Fatalf("UMAuthDevice: %v", err)
	}

	onlineKx := make([]byte, 32)
	onlineKx[0] = 7
	regReq := &pb.RegistrationRequest{
		Token:        "g1.ms.net",
		DeviceId:     "dev-lclk-1",
		Name:         "node-1",
		Version:      "1.0.0",
		DevicePubKey: devPub,
		OnlineKxPub:  onlineKx,
	}
	signRegistrationRequestWithKey(regReq, hsResp.GetRegistrationNonce(), devPriv)
	regPayload, _ := proto.Marshal(regReq)
	before = time.Now().UnixMilli()
	regPkt, err := registerWithHandshake(ctrl, &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoRegistrationRequest,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     net.IPv4(0, 0, 0, 2),
		DstIP:     net.IPv4(10, 26, 0, 1),
		Payload:   regPayload,
	}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 50000}, hsResp)
	after = time.Now().UnixMilli()
	if err != nil {
		t.Fatalf("registerWithHandshake: %v", err)
	}
	var regResp pb.RegistrationResponse
	if err := proto.Unmarshal(regPkt.Payload, &regResp); err != nil {
		t.Fatalf("unmarshal RegistrationResponse: %v", err)
	}
	if regResp.GetErrorCode() != 0 {
		t.Fatalf("unexpected registration error: %d %s", regResp.GetErrorCode(), regResp.GetErrorMessage())
	}
	if regResp.GetServerTimeUnixMs() < before || regResp.GetServerTimeUnixMs() > after {
		t.Fatalf("RegistrationResponse.server_time_unix_ms=%d outside [%d, %d]", regResp.GetServerTimeUnixMs(), before, after)
	}

	vip := net.IPv4(byte(regResp.GetVirtualIp()>>24), byte(regResp.GetVirtualIp()>>16), byte(regResp.GetVirtualIp()>>8), byte(regResp.GetVirtualIp()))

	// 2. PullDeviceList response carries server_time_unix_ms.
	before = time.Now().UnixMilli()
	pullPkt, err := ctrl.HandlePullDeviceListPacketInNetwork(&protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoPullDeviceList,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     vip,
		DstIP:     net.IPv4(10, 26, 0, 1),
	}, "g1.ms.net")
	after = time.Now().UnixMilli()
	if err != nil {
		t.Fatalf("HandlePullDeviceListPacketInNetwork: %v", err)
	}
	var dl pb.DeviceList
	if err := proto.Unmarshal(pullPkt.Payload, &dl); err != nil {
		t.Fatalf("unmarshal DeviceList: %v", err)
	}
	if dl.GetServerTimeUnixMs() < before || dl.GetServerTimeUnixMs() > after {
		t.Fatalf("PullDeviceList.server_time_unix_ms=%d outside [%d, %d]", dl.GetServerTimeUnixMs(), before, after)
	}

	// 3. RefreshGatewayGrantResponse carries server_time_unix_ms.
	refreshPayload, _ := proto.Marshal(&pb.RefreshGatewayGrantRequest{
		VirtualIp: regResp.GetVirtualIp(),
		DeviceId:  "dev-lclk-1",
	})
	before = time.Now().UnixMilli()
	refPkt, err := ctrl.HandleRefreshGatewayGrantPacketInNetwork(&protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoRefreshGatewayGrantRequest,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     vip,
		DstIP:     net.IPv4(10, 26, 0, 1),
		Payload:   refreshPayload,
	}, "g1.ms.net")
	after = time.Now().UnixMilli()
	if err != nil {
		t.Fatalf("HandleRefreshGatewayGrantPacketInNetwork: %v", err)
	}
	var refResp pb.RefreshGatewayGrantResponse
	if err := proto.Unmarshal(refPkt.Payload, &refResp); err != nil {
		t.Fatalf("unmarshal RefreshGatewayGrantResponse: %v", err)
	}
	if refResp.GetServerTimeUnixMs() < before || refResp.GetServerTimeUnixMs() > after {
		t.Fatalf("RefreshGatewayGrantResponse.server_time_unix_ms=%d outside [%d, %d]", refResp.GetServerTimeUnixMs(), before, after)
	}

	// 4. Unsolicited PushDeviceList must leave server_time_unix_ms == 0.
	pushPkts, err := ctrl.BuildPushDeviceListPacketsForPeerChangeInNetwork("g1.ms.net", regResp.GetVirtualIp())
	if err != nil {
		t.Fatalf("BuildPushDeviceListPacketsForPeerChangeInNetwork: %v", err)
	}
	for _, p := range pushPkts {
		var pushDL pb.DeviceList
		if err := proto.Unmarshal(p.Payload, &pushDL); err != nil {
			t.Fatalf("unmarshal PushDeviceList: %v", err)
		}
		if pushDL.GetServerTimeUnixMs() != 0 {
			t.Fatalf("unsolicited PushDeviceList must not set server_time_unix_ms, got %d", pushDL.GetServerTimeUnixMs())
		}
	}
}
