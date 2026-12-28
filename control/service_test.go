package control

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net"
	"path/filepath"
	"sdl-control/config"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
	"sdl-control/util"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

const testGatewayTicketSecret = "test-gateway-ticket-secret"

func TestHandleHandshakePacketSuccess(t *testing.T) {
	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Domain:              "ms.net",
		Netmask:             "255.255.255.0",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	}
	ctrl := newControllerWithConfig(t, cfg)
	defer ctrl.Stop()

	req := &pb.HandshakeRequest{
		Version:      "test-client",
		Capabilities: []string{"udp_endpoint_report_v1", PeerPunchCoordCapability, GatewayTicketV2Capability, "punch_coord_v1", "gateway_ticket_v1", "unknown_cap"},
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal handshake request failed: %v", err)
	}
	srcIP := net.ParseIP("10.26.0.2")
	reqPacket := &protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoHandshakeRequest,
		SrcIP:    srcIP,
		DstIP:    net.ParseIP("0.0.0.1"),
		Payload:  payload,
	}
	respPacket, err := ctrl.HandleHandshakePacket(reqPacket)
	if err != nil {
		t.Fatalf("HandleHandshakePacket failed: %v", err)
	}
	if respPacket.Ver != protocol.V3 {
		t.Fatalf("unexpected version: %v", respPacket.Ver)
	}
	if respPacket.Proto != protocol.ProtocolService {
		t.Fatalf("unexpected proto: %v", respPacket.Proto)
	}
	if respPacket.AppProto != protocol.AppProtoHandshakeResponse {
		t.Fatalf("unexpected app proto: %v", respPacket.AppProto)
	}
	if respPacket.SourceTTL != protocol.MAX_TTL {
		t.Fatalf("unexpected source ttl: %v", respPacket.SourceTTL)
	}
	if respPacket.TTL != protocol.MAX_TTL {
		t.Fatalf("unexpected ttl: %v", respPacket.TTL)
	}
	if !respPacket.SrcIP.Equal(reqPacket.DstIP) {
		t.Fatalf("unexpected source ip: %v", respPacket.SrcIP)
	}
	if !respPacket.DstIP.Equal(srcIP) {
		t.Fatalf("unexpected destination ip: %v", respPacket.DstIP)
	}

	var resp pb.HandshakeResponse
	if err := proto.Unmarshal(respPacket.Payload, &resp); err != nil {
		t.Fatalf("unmarshal handshake response failed: %v", err)
	}
	if resp.GetVersion() != "goversion-1.0.0" {
		t.Fatalf("unexpected response version: %s", resp.GetVersion())
	}
	if len(resp.GetCapabilities()) != 3 || resp.GetCapabilities()[0] != "udp_endpoint_report_v1" || resp.GetCapabilities()[1] != PeerPunchCoordCapability || resp.GetCapabilities()[2] != GatewayTicketV2Capability {
		t.Fatalf("unexpected capabilities (retired punch_coord_v1/gateway_ticket_v1 must be filtered): %v", resp.GetCapabilities())
	}
}

func TestHandleHandshakePacketInvalidPayload(t *testing.T) {
	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Domain:              "ms.net",
		Netmask:             "255.255.255.0",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	}
	ctrl := newControllerWithConfig(t, cfg)
	defer ctrl.Stop()

	reqPacket := &protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoHandshakeRequest,
		SrcIP:    net.ParseIP("10.26.0.2"),
		Payload:  []byte{0x01, 0x02},
	}

	if _, err := ctrl.HandleHandshakePacket(reqPacket); err == nil {
		t.Fatalf("expected error for invalid payload")
	}
}

func TestHandleHandshakePacketUnsupportedCapabilities(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	req := &pb.HandshakeRequest{
		Version:      "test-client",
		Capabilities: []string{"unknown_cap_a", "unknown_cap_b"},
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal handshake request failed: %v", err)
	}
	respPacket, err := ctrl.HandleHandshakePacket(&protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoHandshakeRequest,
		SrcIP:    net.ParseIP("10.26.0.2"),
		DstIP:    net.ParseIP("0.0.0.1"),
		Payload:  payload,
	})
	if err != nil {
		t.Fatalf("HandleHandshakePacket failed: %v", err)
	}
	var resp pb.HandshakeResponse
	if err := proto.Unmarshal(respPacket.Payload, &resp); err != nil {
		t.Fatalf("unmarshal handshake response failed: %v", err)
	}
	if len(resp.GetCapabilities()) != 0 {
		t.Fatalf("expected empty negotiated capabilities, got: %v", resp.GetCapabilities())
	}
}

func TestRegistrationPersistsNegotiatedCapabilities(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.10"), Port: 1111}
	handshake := testHandshake(t, ctrl, append(allModernTestClientCaps(), "unknown_cap")...)

	regReq := newBaseRegisterReq("dev-cap-a", "node-cap-a")
	ensureAuthed(t, ctrl, regReq.GetToken(), regReq.GetDeviceId(), regReq.GetDevicePubKey())
	respPacket, err := registerWithHandshake(ctrl, newRegistrationPacket(t, regReq), remoteAddr, handshake)
	if err != nil {
		t.Fatalf("HandleRegistrationPacket failed: %v", err)
	}
	var regResp pb.RegistrationResponse
	if err := proto.Unmarshal(respPacket.Payload, &regResp); err != nil {
		t.Fatalf("unmarshal registration response failed: %v", err)
	}
	netInfo, ok := ctrl.nc.VirtualNetwork.Get(regReq.GetToken())
	if !ok {
		t.Fatalf("expected network info for %s", regReq.GetToken())
	}
	clientInfo, ok := netInfo.Clients[regResp.GetVirtualIp()]
	if !ok {
		t.Fatalf("expected client info for virtual ip %v", util.Uint32ToIP(regResp.GetVirtualIp()))
	}
	if len(clientInfo.Capabilities) != len(allModernTestClientCaps()) {
		t.Fatalf("unexpected client capabilities: %+v", clientInfo.Capabilities)
	}
}

func TestRegistrationAllowsMissingUDPEndpointReportCapability(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.11"), Port: 1112}
	handshake := testHandshake(t, ctrl, requiredModernClientCapabilities...)

	regReq := newBaseRegisterReq("dev-cap-bad", "node-cap-bad")
	ensureAuthed(t, ctrl, regReq.GetToken(), regReq.GetDeviceId(), regReq.GetDevicePubKey())
	respPacket, err := registerWithHandshake(ctrl, newRegistrationPacket(t, regReq), remoteAddr, handshake)
	if err != nil {
		t.Fatalf("expected registration to proceed without udp_endpoint_report_v1, got %v", err)
	}
	var regResp pb.RegistrationResponse
	if err := proto.Unmarshal(respPacket.Payload, &regResp); err != nil {
		t.Fatalf("unmarshal registration response failed: %v", err)
	}
	netInfo, ok := ctrl.nc.VirtualNetwork.Get(regReq.GetToken())
	if !ok {
		t.Fatalf("expected network info for %s", regReq.GetToken())
	}
	clientInfo, ok := netInfo.Clients[regResp.GetVirtualIp()]
	if !ok {
		t.Fatalf("expected client info for virtual ip %v", util.Uint32ToIP(regResp.GetVirtualIp()))
	}
	if len(clientInfo.Capabilities) != len(requiredModernClientCapabilities) {
		t.Fatalf("expected negotiated capabilities to be preserved, got %+v", clientInfo.Capabilities)
	}
}

func TestRegistrationRetryReusesHandshakeAfterAuthPending(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.12"), Port: 1113}
	handshake := testHandshake(t, ctrl)
	regReq := newBaseRegisterReq("dev-cap-retry", "node-cap-retry")
	packet := newRegistrationPacket(t, regReq)
	if _, err := registerWithHandshake(ctrl, packet, remoteAddr, handshake); err == nil || !strings.Contains(err.Error(), "not_auth") {
		t.Fatalf("first registration should fail due to missing authorization, got %v", err)
	}
	ensureAuthed(t, ctrl, regReq.GetToken(), regReq.GetDeviceId(), regReq.GetDevicePubKey())
	if _, err := registerWithHandshake(ctrl, packet, remoteAddr, handshake); err != nil {
		t.Fatalf("registration retry should accept the current handshake, got %v", err)
	}
}

func TestRegistrationWithExplicitCapabilitiesAllowsSessionScopedHandshakeState(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	regReq := newBaseRegisterReq("dev-cap-host-fallback", "node-cap-host-fallback")
	ensureAuthed(t, ctrl, regReq.GetToken(), regReq.GetDeviceId(), regReq.GetDevicePubKey())
	registrationRemote := &net.UDPAddr{IP: net.ParseIP("1.1.1.12"), Port: 1113}
	sessionNonce := make([]byte, 32)
	copy(sessionNonce, []byte("explicit-session-nonce-123456789"))
	_, priv := testDeviceKeypair(regReq.GetDeviceId())
	signRegistrationRequestWithKey(regReq, sessionNonce, priv)
	if _, _, _, err := ctrl.HandleRegistrationPacketWithSession(
		newRegistrationPacket(t, regReq),
		registrationRemote,
		allModernTestClientCaps(),
		sessionNonce,
	); err != nil {
		t.Fatalf("HandleRegistrationPacketWithSession should accept explicit session capabilities and nonce, got %v", err)
	}
}

func TestListDevicesIncludesOnlineState(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	userA, err := ctrl.UMCreateUserWithID("user-a", "ms.net", "ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID user-a failed: %v", err)
	}
	userATicket, err := ctrl.UMIssueDeviceTicket(userA.UserID, "ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket user-a failed: %v", err)
	}
	pubA, _ := testDeviceKeypair("dev-a")
	if _, err := ctrl.UMAuthDevice(userA.UserID, "ms.net", "dev-a", userATicket.Ticket, pubA); err != nil {
		t.Fatalf("UMAuthDevice user-a failed: %v", err)
	}
	userB, err := ctrl.UMCreateUserWithID("user-b", "ms.net", "ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID user-b failed: %v", err)
	}
	userBTicket, err := ctrl.UMIssueDeviceTicket(userB.UserID, "ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket user-b failed: %v", err)
	}
	pubB, _ := testDeviceKeypair("dev-b")
	if _, err := ctrl.UMAuthDevice(userB.UserID, "ms.net", "dev-b", userBTicket.Ticket, pubB); err != nil {
		t.Fatalf("UMAuthDevice user-b failed: %v", err)
	}
	srcReg := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	dstReg := mustRegister(t, ctrl, newBaseRegisterReq("dev-b", "node-b"), &net.UDPAddr{IP: net.ParseIP("1.1.1.2"), Port: 2222})

	srcStatus := &pb.ClientStatusInfo{
		Source:  srcReg.GetVirtualIp(),
		NatType: pb.PunchNatType_Cone,
		PublicUdpEndpoints: []*pb.PunchEndpoint{
			{Ip: util.IpToUint32(net.ParseIP("8.8.8.8")), Port: 30001},
		},
	}
	srcPayload, err := proto.Marshal(srcStatus)
	if err != nil {
		t.Fatalf("marshal src status failed: %v", err)
	}
	if _, err := ctrl.HandleClientStatusInfoPacket(&protocol.Packet{Proto: protocol.ProtocolService, AppProto: protocol.AppProtoClientStatusInfo, SrcIP: util.Uint32ToIP(srcReg.GetVirtualIp()), Payload: srcPayload}); err != nil {
		t.Fatalf("update src status failed: %v", err)
	}

	devices := ctrl.ListDevices("user-a")
	if len(devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(devices))
	}
	device := devices[0]
	if device.UserID != "user-a" || device.DeviceID != "dev-a" {
		t.Fatalf("unexpected listed device: %+v", device)
	}
	if device.VirtualIP != util.Uint32ToIP(srcReg.GetVirtualIp()).String() {
		t.Fatalf("unexpected src virtual ip: %+v", device)
	}
	if !device.ControlOnline {
		t.Fatalf("expected src device control-online: %+v", device)
	}
	if other := ctrl.ListDevices("user-b"); len(other) != 1 || other[0].VirtualIP != util.Uint32ToIP(dstReg.GetVirtualIp()).String() || !other[0].ControlOnline {
		t.Fatalf("unexpected user-b device list: %+v", other)
	}
	if device.AuthExpireAtUnix == 0 || device.AuthExpired {
		t.Fatalf("expected auth expiry info on listed device: %+v", device)
	}
}

func TestPersonalSDLUsersInSameGroupAreIsolated(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain:             "ms.net",
		DefaultGatewayID:          "gw-default",
		GatewayTicketSecret:       testGatewayTicketSecret,
		DNSServiceAddr:            "127.0.0.1:53",
		DebugCollectKeepPerDevice: 20,
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"user": {
						Gateway: net.ParseIP("10.26.0.1"),
						Netmask: "255.255.255.0",
					},
				},
			},
		},
	})
	defer ctrl.Stop()

	authPersonalDevice := func(userID, deviceID string, pubKey []byte) {
		t.Helper()
		user, err := ctrl.UMCreateUserWithID(userID, "user.ms.net", "ms.net")
		if err != nil {
			t.Fatalf("UMCreateUserWithID %s failed: %v", userID, err)
		}
		ticket, err := ctrl.UMIssueDeviceTicket(user.UserID, "user.ms.net", time.Minute)
		if err != nil {
			t.Fatalf("UMIssueDeviceTicket %s failed: %v", userID, err)
		}
		if _, err := ctrl.UMAuthDevice(user.UserID, "user.ms.net", deviceID, ticket.Ticket, pubKey); err != nil {
			t.Fatalf("UMAuthDevice %s/%s failed: %v", userID, deviceID, err)
		}
	}

	reqA := newBaseRegisterReq("dev-personal-a", "node-a")
	reqA.Token = "user.ms.net"
	authPersonalDevice("sdl-alpha", reqA.GetDeviceId(), reqA.GetDevicePubKey())
	respA := mustRegister(t, ctrl, reqA, &net.UDPAddr{IP: net.ParseIP("1.1.1.10"), Port: 1010})
	alphaNetworkKey := NewNetworkIdentity("user.ms.net", "sdl-alpha").Key()

	reqB := newBaseRegisterReq("dev-personal-b", "node-b")
	reqB.Token = "user.ms.net"
	authPersonalDevice("sdl-beta", reqB.GetDeviceId(), reqB.GetDevicePubKey())
	respB := mustRegister(t, ctrl, reqB, &net.UDPAddr{IP: net.ParseIP("1.1.1.11"), Port: 1111})
	betaNetworkKey := NewNetworkIdentity("user.ms.net", "sdl-beta").Key()

	if respA.GetVirtualIp() != respB.GetVirtualIp() {
		t.Fatalf("personal users should be able to reuse isolated virtual ip, got %s and %s", util.Uint32ToIP(respA.GetVirtualIp()), util.Uint32ToIP(respB.GetVirtualIp()))
	}
	if len(respA.GetDeviceInfoList()) != 0 {
		t.Fatalf("sdl-alpha should not see sdl-beta at registration: %+v", respA.GetDeviceInfoList())
	}
	if len(respB.GetDeviceInfoList()) != 0 {
		t.Fatalf("sdl-beta should not see sdl-alpha at registration: %+v", respB.GetDeviceInfoList())
	}

	betaStatus := &pb.ClientStatusInfo{
		Source:  respB.GetVirtualIp(),
		NatType: pb.PunchNatType_Cone,
		P2PList: []*pb.RouteItem{
			{NextIp: respB.GetVirtualGateway()},
		},
	}
	betaStatusPayload, err := proto.Marshal(betaStatus)
	if err != nil {
		t.Fatalf("marshal beta status failed: %v", err)
	}
	if _, err := ctrl.HandleClientStatusInfoPacketInNetwork(&protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoClientStatusInfo,
		SrcIP:    util.Uint32ToIP(respB.GetVirtualIp()),
		Payload:  betaStatusPayload,
	}, betaNetworkKey); err != nil {
		t.Fatalf("HandleClientStatusInfoPacketInNetwork beta failed: %v", err)
	}
	alphaClient, ok := ctrl.nc.FindClientByVirtualIPInNetwork(alphaNetworkKey, respA.GetVirtualIp())
	if !ok {
		t.Fatalf("alpha client not found")
	}
	betaClient, ok := ctrl.nc.FindClientByVirtualIPInNetwork(betaNetworkKey, respB.GetVirtualIp())
	if !ok {
		t.Fatalf("beta client not found")
	}
	if alphaClient.DataPlaneReachable || betaClient.DataPlaneReachable != true {
		t.Fatalf("status update crossed personal network: alpha=%+v beta=%+v", alphaClient, betaClient)
	}

	listPacket, err := ctrl.HandlePullDeviceListPacketInNetwork(&protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoPullDeviceList,
		SrcIP:    util.Uint32ToIP(respB.GetVirtualIp()),
		DstIP:    net.ParseIP("0.0.0.1"),
	}, betaNetworkKey)
	if err != nil {
		t.Fatalf("HandlePullDeviceListPacket failed: %v", err)
	}
	var pulled pb.DeviceList
	if err := proto.Unmarshal(listPacket.Payload, &pulled); err != nil {
		t.Fatalf("unmarshal pulled device list failed: %v", err)
	}
	if len(pulled.GetDeviceInfoList()) != 0 {
		t.Fatalf("sdl-beta should not pull sdl-alpha device list: %+v", pulled.GetDeviceInfoList())
	}

	devices := ctrl.ListDevices("sdl-alpha")
	if len(devices) != 1 {
		t.Fatalf("expected one listed device for sdl-alpha, got %+v", devices)
	}
	if devices[0].Group != "user.ms.net" || devices[0].VirtualIP != util.Uint32ToIP(respA.GetVirtualIp()).String() {
		t.Fatalf("unexpected sdl-alpha device view: %+v", devices[0])
	}

	snapshot, err := ctrl.BuildDNSSnapshot("ms.net", "user")
	if err != nil {
		t.Fatalf("BuildDNSSnapshot failed: %v", err)
	}
	if len(snapshot.Records) != 0 {
		t.Fatalf("personal user records must not be exposed through shared DNS snapshot: %+v", snapshot.Records)
	}
}

func TestListDevicesIncludesOfflineAuthedDevices(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	user, err := ctrl.UMCreateUserWithID("user-offline", "ms.net", "ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID failed: %v", err)
	}
	ticket, err := ctrl.UMIssueDeviceTicket(user.UserID, "ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket failed: %v", err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, "ms.net", "dev-offline", ticket.Ticket, []byte("pk-dev-offline")); err != nil {
		t.Fatalf("UMAuthDevice failed: %v", err)
	}

	devices := ctrl.ListDevices(user.UserID)
	if len(devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(devices))
	}
	device := devices[0]
	if device.DeviceID != "dev-offline" {
		t.Fatalf("unexpected device: %+v", device)
	}
	if device.ControlOnline || device.DataPlaneReachable {
		t.Fatalf("expected offline device state: %+v", device)
	}
	if device.AuthExpireAtUnix == 0 || device.AuthExpired {
		t.Fatalf("expected valid auth expiry on offline device: %+v", device)
	}
}

func TestHandleRegistrationPacketConflictAndAllowIpChange(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	pubA, _ := testDeviceKeypair("dev-a")
	pubB, _ := testDeviceKeypair("dev-b")
	resp1 := mustRegister(t, ctrl, &pb.RegistrationRequest{
		Token:        "ms.net",
		DeviceId:     "dev-a",
		Name:         "node-a",
		DevicePubKey: append([]byte(nil), pubA...),
		OnlineKxPub:  testOnlineKxPub("dev-a-v1"),
	}, &net.UDPAddr{IP: net.ParseIP("1.2.3.4"), Port: 3456})
	if resp1.GetVirtualIp() == 0 {
		t.Fatalf("virtual ip should not be zero")
	}
	if resp1.GetEpoch() != 1 {
		t.Fatalf("unexpected epoch: %d", resp1.GetEpoch())
	}
	if len(resp1.GetDeviceInfoList()) != 0 {
		t.Fatalf("unexpected device list length: %d", len(resp1.GetDeviceInfoList()))
	}
	if resp1.GetPublicIp() != util.IpToUint32(net.ParseIP("1.2.3.4")) {
		t.Fatalf("unexpected public ip: %d", resp1.GetPublicIp())
	}
	if resp1.GetPublicPort() != 3456 {
		t.Fatalf("unexpected public port: %d", resp1.GetPublicPort())
	}

	_, err := registerWithHandshake(ctrl, newRegistrationPacket(t, &pb.RegistrationRequest{
		Token:         "ms.net",
		DeviceId:      "dev-b",
		Name:          "node-b",
		VirtualIp:     resp1.GetVirtualIp(),
		AllowIpChange: false,
		DevicePubKey:  append([]byte(nil), pubB...),
		OnlineKxPub:   testOnlineKxPub("dev-b-v1"),
	}), &net.UDPAddr{IP: net.ParseIP("5.6.7.8"), Port: 7788}, testHandshake(t, ctrl))
	if err == nil {
		t.Fatalf("expected conflict error")
	}

	resp2 := mustRegister(t, ctrl, &pb.RegistrationRequest{
		Token:         "ms.net",
		DeviceId:      "dev-b",
		Name:          "node-b",
		VirtualIp:     resp1.GetVirtualIp(),
		AllowIpChange: true,
		DevicePubKey:  append([]byte(nil), pubB...),
		OnlineKxPub:   testOnlineKxPub("dev-b-v2"),
	}, &net.UDPAddr{IP: net.ParseIP("5.6.7.8"), Port: 7788})
	if resp2.GetVirtualIp() == resp1.GetVirtualIp() {
		t.Fatalf("allow_ip_change should allocate a different ip")
	}
	if resp2.GetEpoch() != 2 {
		t.Fatalf("unexpected epoch after second registration: %d", resp2.GetEpoch())
	}
	if len(resp2.GetDeviceInfoList()) != 1 {
		t.Fatalf("unexpected device list length: %d", len(resp2.GetDeviceInfoList()))
	}
}

func TestHandleRegistrationPacketReuseSameDeviceIP(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	pubA, _ := testDeviceKeypair("dev-a")
	resp1 := mustRegister(t, ctrl, &pb.RegistrationRequest{
		Token:        "ms.net",
		DeviceId:     "dev-a",
		Name:         "node-a",
		DevicePubKey: append([]byte(nil), pubA...),
		OnlineKxPub:  testOnlineKxPub("dev-a-v1"),
	}, &net.UDPAddr{IP: net.ParseIP("10.10.10.10"), Port: 10000})
	resp2 := mustRegister(t, ctrl, &pb.RegistrationRequest{
		Token:        "ms.net",
		DeviceId:     "dev-a",
		Name:         "node-a-updated",
		DevicePubKey: append([]byte(nil), pubA...),
		OnlineKxPub:  testOnlineKxPub("dev-a-v2"),
	}, &net.UDPAddr{IP: net.ParseIP("10.10.10.11"), Port: 10001})

	if resp1.GetVirtualIp() != resp2.GetVirtualIp() {
		t.Fatalf("same device should reuse virtual ip: %d != %d", resp1.GetVirtualIp(), resp2.GetVirtualIp())
	}
	if resp2.GetEpoch() != 2 {
		t.Fatalf("unexpected epoch after re-register: %d", resp2.GetEpoch())
	}
}

func TestHandleRegistrationPacketInvalidRequestedIP(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	_, err := registerWithHandshake(ctrl, newRegistrationPacket(t, &pb.RegistrationRequest{
		Token:        "ms.net",
		DeviceId:     "dev-a",
		Name:         "node-a",
		VirtualIp:    util.IpToUint32(net.ParseIP("10.27.0.1")),
		DevicePubKey: []byte("pk-dev-a"),
		OnlineKxPub:  testOnlineKxPub("dev-a-v1"),
	}), &net.UDPAddr{IP: net.ParseIP("9.9.9.9"), Port: 9999}, testHandshake(t, ctrl))
	if err == nil {
		t.Fatalf("expected invalid requested ip error")
	}
}

func TestHandlePullDeviceListPacket(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	resp1 := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	resp2 := mustRegister(t, ctrl, newBaseRegisterReq("dev-b", "node-b"), &net.UDPAddr{IP: net.ParseIP("1.1.1.2"), Port: 2222})
	req := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoPullDeviceList,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     util.Uint32ToIP(resp2.GetVirtualIp()),
		DstIP:     util.Uint32ToIP(resp2.GetVirtualGateway()),
	}
	rs, err := ctrl.HandlePullDeviceListPacket(req)
	if err != nil {
		t.Fatalf("HandlePullDeviceListPacket failed: %v", err)
	}
	if rs.AppProto != protocol.AppProtoPushDeviceList {
		t.Fatalf("unexpected app proto: %v", rs.AppProto)
	}
	var list pb.DeviceList
	if err := proto.Unmarshal(rs.Payload, &list); err != nil {
		t.Fatalf("unmarshal device list failed: %v", err)
	}
	if list.GetEpoch() != resp2.GetEpoch() {
		t.Fatalf("unexpected epoch: %d", list.GetEpoch())
	}
	if len(list.GetDeviceInfoList()) != 1 || list.GetDeviceInfoList()[0].GetVirtualIp() != resp1.GetVirtualIp() {
		t.Fatalf("unexpected device list response: %+v", list.GetDeviceInfoList())
	}
	if list.GetDeviceInfoList()[0].GetDeviceId() != "dev-a" {
		t.Fatalf("unexpected device id in list: %+v", list.GetDeviceInfoList()[0])
	}
	expectedPubA, _ := testDeviceKeypair("dev-a")
	if !bytes.Equal(list.GetDeviceInfoList()[0].GetDevicePubKey(), expectedPubA) {
		t.Fatalf("unexpected device pub key in list: %+v", list.GetDeviceInfoList()[0])
	}
	if len(list.GetDeviceInfoList()[0].GetOnlineKxPub()) != 0 {
		t.Fatalf("expected empty online kx pub in P5-03 device list, got %d bytes", len(list.GetDeviceInfoList()[0].GetOnlineKxPub()))
	}
}

func TestBuildPushDeviceListPacketsForPeerChange(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	resp1 := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	resp2 := mustRegister(t, ctrl, newBaseRegisterReq("dev-b", "node-b"), &net.UDPAddr{IP: net.ParseIP("1.1.1.2"), Port: 2222})

	packets, err := ctrl.BuildPushDeviceListPacketsForPeerChange(resp2.GetVirtualIp())
	if err != nil {
		t.Fatalf("BuildPushDeviceListPacketsForPeerChange failed: %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("expected 1 push packet, got %d", len(packets))
	}
	packet := packets[0]
	if packet.AppProto != protocol.AppProtoPushDeviceList {
		t.Fatalf("unexpected app proto: %v", packet.AppProto)
	}
	if !packet.DstIP.Equal(util.Uint32ToIP(resp1.GetVirtualIp())) {
		t.Fatalf("unexpected dst ip: %v", packet.DstIP)
	}
	if !packet.SrcIP.Equal(net.ParseIP("0.0.0.1")) {
		t.Fatalf("unexpected src ip: %v", packet.SrcIP)
	}

	var list pb.DeviceList
	if err := proto.Unmarshal(packet.Payload, &list); err != nil {
		t.Fatalf("unmarshal device list failed: %v", err)
	}
	if list.GetEpoch() != 2 {
		t.Fatalf("unexpected epoch: %d", list.GetEpoch())
	}
	if len(list.GetDeviceInfoList()) != 1 {
		t.Fatalf("unexpected device list length: %d", len(list.GetDeviceInfoList()))
	}
	item := list.GetDeviceInfoList()[0]
	if item.GetVirtualIp() != resp2.GetVirtualIp() || item.GetDeviceId() != "dev-b" {
		t.Fatalf("unexpected device info item: %+v", item)
	}
}

func TestBuildPushDeviceListPacketsForAuthedDeviceChange(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	respA := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	respB := mustRegister(t, ctrl, newBaseRegisterReq("dev-b", "node-b"), &net.UDPAddr{IP: net.ParseIP("1.1.1.2"), Port: 2222})

	record, ok := ctrl.UMGetAuthedDevice("ms.net", "dev-a")
	if !ok {
		t.Fatalf("authed device not found")
	}
	ctrl.exitNodeMu.Lock()
	ctrl.exitNodeApproved[record.UserID] = map[string]bool{"dev-a": true}
	ctrl.exitNodeMu.Unlock()

	packets, err := ctrl.BuildPushDeviceListPacketsForAuthedDeviceChange(record.UserID, "dev-a")
	if err != nil {
		t.Fatalf("BuildPushDeviceListPacketsForAuthedDeviceChange failed: %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("expected 1 push packet, got %d", len(packets))
	}
	packet := packets[0]
	if !packet.DstIP.Equal(util.Uint32ToIP(respB.GetVirtualIp())) {
		t.Fatalf("unexpected dst ip: %v", packet.DstIP)
	}

	var list pb.DeviceList
	if err := proto.Unmarshal(packet.Payload, &list); err != nil {
		t.Fatalf("unmarshal device list failed: %v", err)
	}
	if len(list.GetDeviceInfoList()) != 1 {
		t.Fatalf("unexpected device list length: %d", len(list.GetDeviceInfoList()))
	}
	item := list.GetDeviceInfoList()[0]
	if item.GetVirtualIp() != respA.GetVirtualIp() || !item.GetExitNodeApproved() {
		t.Fatalf("unexpected exit-node view: %+v", item)
	}
}

func TestHandleDeviceRenamePacket(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	resp2 := mustRegister(t, ctrl, newBaseRegisterReq("dev-b", "node-b"), &net.UDPAddr{IP: net.ParseIP("1.1.1.2"), Port: 2222})

	req := &pb.DeviceRenameRequest{
		RequestId: 7,
		DeviceId:  "dev-b",
		NewName:   "renamed-node",
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal rename request failed: %v", err)
	}
	packet := &protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoDeviceRenameRequest,
		SrcIP:    util.Uint32ToIP(resp2.GetVirtualIp()),
		DstIP:    net.ParseIP("0.0.0.1"),
		Payload:  payload,
	}
	respPacket, changedIP, err := ctrl.HandleDeviceRenamePacket(packet)
	if err != nil {
		t.Fatalf("HandleDeviceRenamePacket failed: %v", err)
	}
	if changedIP != 0 {
		t.Fatalf("unexpected changed ip: %v", changedIP)
	}
	var ack pb.DeviceRenameResponse
	if err := proto.Unmarshal(respPacket.Payload, &ack); err != nil {
		t.Fatalf("unmarshal rename response failed: %v", err)
	}
	if !ack.GetOk() || ack.GetPendingApproval() || ack.GetRequestId() != 7 || ack.GetAppliedName() != "renamed-node" {
		t.Fatalf("unexpected rename response: %+v", ack)
	}

	client, ok := ctrl.nc.FindClientByVirtualIP(resp2.GetVirtualIp())
	if !ok {
		t.Fatalf("renamed client not found")
	}
	if client.Name != "node-b" {
		t.Fatalf("unexpected client name before restart: %+v", client)
	}
	record, ok := ctrl.UMGetAuthedDevice("ms.net", "dev-b")
	if !ok {
		t.Fatalf("authed device not found after rename")
	}
	if record.DisplayName != "renamed-node" {
		t.Fatalf("unexpected persisted display name after rename request: %+v", record)
	}
}

func TestHandleDeviceRenamePacketRejectsDuplicateName(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	resp2 := mustRegister(t, ctrl, newBaseRegisterReq("dev-b", "node-b"), &net.UDPAddr{IP: net.ParseIP("1.1.1.2"), Port: 2222})

	req := &pb.DeviceRenameRequest{
		RequestId: 8,
		DeviceId:  "dev-b",
		NewName:   " NODE-A ",
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal rename request failed: %v", err)
	}
	packet := &protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoDeviceRenameRequest,
		SrcIP:    util.Uint32ToIP(resp2.GetVirtualIp()),
		DstIP:    net.ParseIP("0.0.0.1"),
		Payload:  payload,
	}
	respPacket, _, err := ctrl.HandleDeviceRenamePacket(packet)
	if err != nil {
		t.Fatalf("HandleDeviceRenamePacket failed: %v", err)
	}
	var ack pb.DeviceRenameResponse
	if err := proto.Unmarshal(respPacket.Payload, &ack); err != nil {
		t.Fatalf("unmarshal rename response failed: %v", err)
	}
	if ack.GetOk() || ack.GetReason() != "device name already exists" {
		t.Fatalf("expected duplicate-name rejection, got %+v", ack)
	}
	record, ok := ctrl.UMGetAuthedDevice("ms.net", "dev-b")
	if !ok {
		t.Fatalf("authed device not found after rename")
	}
	if record.DisplayName != "node-b" {
		t.Fatalf("duplicate rename should not persist display name: %+v", record)
	}
}

func TestRegistrationAssignsUniqueDisplayName(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	resp1 := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "aliyun-jp"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	resp2 := mustRegister(t, ctrl, newBaseRegisterReq("dev-b", "aliyun-jp"), &net.UDPAddr{IP: net.ParseIP("1.1.1.2"), Port: 2222})

	client1, ok := ctrl.nc.FindClientByVirtualIP(resp1.GetVirtualIp())
	if !ok {
		t.Fatalf("client dev-a not found")
	}
	client2, ok := ctrl.nc.FindClientByVirtualIP(resp2.GetVirtualIp())
	if !ok {
		t.Fatalf("client dev-b not found")
	}
	if client1.Name != "aliyun-jp" || client2.Name != "aliyun-jp-1" {
		t.Fatalf("unexpected client names: %q %q", client1.Name, client2.Name)
	}
	record1, ok := ctrl.UMGetAuthedDevice("ms.net", "dev-a")
	if !ok {
		t.Fatalf("authed dev-a missing")
	}
	record2, ok := ctrl.UMGetAuthedDevice("ms.net", "dev-b")
	if !ok {
		t.Fatalf("authed dev-b missing")
	}
	if record1.DisplayName != "aliyun-jp" || record2.DisplayName != "aliyun-jp-1" {
		t.Fatalf("unexpected persisted names: %q %q", record1.DisplayName, record2.DisplayName)
	}
}

func TestDeleteAuthedDeviceRemovesRuntimeClient(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	resp := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	if _, ok := ctrl.nc.FindClientByVirtualIP(resp.GetVirtualIp()); !ok {
		t.Fatalf("client not found before delete")
	}
	record, ok := ctrl.UMGetAuthedDevice("ms.net", "dev-a")
	if !ok {
		t.Fatalf("authed device not found before delete")
	}
	deleted, err := ctrl.DeleteAuthedDevice(record.UserID, "ms.net", "dev-a")
	if err != nil {
		t.Fatalf("DeleteAuthedDevice failed: %v", err)
	}
	if len(deleted) != 1 || deleted[0].DeviceID != "dev-a" {
		t.Fatalf("unexpected deleted devices: %+v", deleted)
	}
	if _, ok := ctrl.UMGetAuthedDevice("ms.net", "dev-a"); ok {
		t.Fatalf("authed device still exists after delete")
	}
	if _, ok := ctrl.nc.FindClientByVirtualIP(resp.GetVirtualIp()); ok {
		t.Fatalf("runtime client still exists after delete")
	}
}

func TestPersonalUsersCanShareDeviceDisplayName(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	userA, err := ctrl.UMCreateUserWithID("sdl-alpha", "user.ms.net", "ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID sdl-alpha failed: %v", err)
	}
	userB, err := ctrl.UMCreateUserWithID("sdl-beta", "user.ms.net", "ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID sdl-beta failed: %v", err)
	}
	ticketA, err := ctrl.UMIssueDeviceTicket(userA.UserID, "user.ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket sdl-alpha failed: %v", err)
	}
	ticketB, err := ctrl.UMIssueDeviceTicket(userB.UserID, "user.ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket sdl-beta failed: %v", err)
	}
	if _, err := ctrl.UMAuthDevice(userA.UserID, "user.ms.net", "dev-a", ticketA.Ticket, []byte("pk-dev-a")); err != nil {
		t.Fatalf("UMAuthDevice sdl-alpha failed: %v", err)
	}
	if _, err := ctrl.UMAuthDevice(userB.UserID, "user.ms.net", "dev-b", ticketB.Ticket, []byte("pk-dev-b")); err != nil {
		t.Fatalf("UMAuthDevice sdl-beta failed: %v", err)
	}
	if err := ctrl.UMSetAuthedDeviceDisplayName("user.ms.net", "dev-a", "macbook"); err != nil {
		t.Fatalf("UMSetAuthedDeviceDisplayName dev-a failed: %v", err)
	}
	if err := ctrl.UMSetAuthedDeviceDisplayName("user.ms.net", "dev-b", "MACBOOK"); err != nil {
		t.Fatalf("personal users should be allowed to share display names: %v", err)
	}
}

func TestRegistrationUsesPersistedDisplayName(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	user, err := ctrl.UMCreateUser("alice")
	if err != nil {
		t.Fatalf("UMCreateUser failed: %v", err)
	}
	tk, err := ctrl.UMIssueDeviceTicket(user.UserID, "ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket failed: %v", err)
	}
	deviceID := "dev-persisted-name"
	req := newBaseRegisterReq(deviceID, "runtime-name")
	if _, err := ctrl.UMAuthDevice(user.UserID, "ms.net", deviceID, tk.Ticket, req.GetDevicePubKey()); err != nil {
		t.Fatalf("UMAuthDevice failed: %v", err)
	}
	if err := ctrl.UMSetAuthedDeviceDisplayName("ms.net", deviceID, "persisted-name"); err != nil {
		t.Fatalf("UMSetAuthedDeviceDisplayName failed: %v", err)
	}

	resp := mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.9"), Port: 9999})
	client, ok := ctrl.nc.FindClientByVirtualIP(resp.GetVirtualIp())
	if !ok {
		t.Fatalf("client not found")
	}
	if client.Name != "persisted-name" {
		t.Fatalf("expected persisted display name, got %+v", client)
	}
}

func TestHandleClientStatusInfoPacket(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	resp := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	status := &pb.ClientStatusInfo{
		Source:     resp.GetVirtualIp(),
		UpStream:   10,
		DownStream: 20,
		NatType:    pb.PunchNatType_Cone,
		LocalUdpEndpoints: []*pb.PunchEndpoint{
			{Ip: util.IpToUint32(net.ParseIP("192.168.10.2")), Port: 12345},
		},
		PublicUdpEndpoints: []*pb.PunchEndpoint{
			{Ip: util.IpToUint32(net.ParseIP("8.8.8.8")), Port: 54321},
			{Ipv6: net.ParseIP("2606:4700:4700::1111"), Port: 12345},
		},
		P2PList: []*pb.RouteItem{
			{NextIp: util.IpToUint32(net.ParseIP("10.26.0.3"))},
		},
	}
	payload, err := proto.Marshal(status)
	if err != nil {
		t.Fatalf("marshal client status failed: %v", err)
	}
	_, err = ctrl.HandleClientStatusInfoPacket(&protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoClientStatusInfo,
		SrcIP:    util.Uint32ToIP(resp.GetVirtualIp()),
		Payload:  payload,
	})
	if err != nil {
		t.Fatalf("HandleClientStatusInfoPacket failed: %v", err)
	}
	client, ok := ctrl.nc.FindClientByVirtualIP(resp.GetVirtualIp())
	if !ok {
		t.Fatalf("client not found")
	}
	if client.ClientStatus == nil || client.ClientStatus.UpStream != 10 || client.ClientStatus.DownStream != 20 {
		t.Fatalf("unexpected client status: %+v", client.ClientStatus)
	}
	if !client.DataPlaneReachable {
		t.Fatalf("data plane should be reachable when p2p list is non-empty")
	}
}

func TestHandleClientStatusInfoPacketNoP2PRoute(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	resp := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
	status := &pb.ClientStatusInfo{
		Source:     resp.GetVirtualIp(),
		UpStream:   10,
		DownStream: 20,
		NatType:    pb.PunchNatType_Symmetric,
	}
	payload, err := proto.Marshal(status)
	if err != nil {
		t.Fatalf("marshal client status failed: %v", err)
	}
	_, err = ctrl.HandleClientStatusInfoPacket(&protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoClientStatusInfo,
		SrcIP:    util.Uint32ToIP(resp.GetVirtualIp()),
		Payload:  payload,
	})
	if err != nil {
		t.Fatalf("HandleClientStatusInfoPacket failed: %v", err)
	}
	client, ok := ctrl.nc.FindClientByVirtualIP(resp.GetVirtualIp())
	if !ok {
		t.Fatalf("client not found")
	}
	if client.DataPlaneReachable {
		t.Fatalf("data plane should be unreachable when p2p list is empty")
	}
}

func TestLeaveByRemoteAddrMarksControlOffline(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111}
	resp := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), remoteAddr)
	ctrl.LeaveByRemoteAddr(remoteAddr)
	client, ok := ctrl.nc.FindClientByVirtualIP(resp.GetVirtualIp())
	if !ok {
		t.Fatalf("client not found")
	}
	if client.ControlOnline {
		t.Fatalf("control should be offline after leave")
	}
}

func TestRegistrationUsesOnlyItsOwnHandshakeCapabilities(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.13"), Port: 1114}
	handshake := testHandshake(t, ctrl, "unknown_capability")
	// An unrelated session negotiating full modern capabilities must not bleed into this one.
	_ = testHandshake(t, ctrl, allModernTestClientCaps()...)

	regReq := newBaseRegisterReq("dev-cap-clear-a", "node-cap-clear-a")
	ensureAuthed(t, ctrl, regReq.GetToken(), regReq.GetDeviceId(), regReq.GetDevicePubKey())
	if _, err := registerWithHandshake(ctrl, newRegistrationPacket(t, regReq), remoteAddr, handshake); err == nil {
		t.Fatalf("expected registration with empty negotiated capabilities to fail even after another session negotiated modern caps")
	}
}

func TestGenerateIPReusesOfflineIPAfterSessionExpiry(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111}
	resp1 := mustRegister(t, ctrl, newBaseRegisterReq("dev-a", "node-a"), remoteAddr)
	ctrl.LeaveByRemoteAddr(remoteAddr)
	ctrl.nc.IPSessions.Delete(NewIpSessionKey("ms.net", util.Uint32ToIP(resp1.GetVirtualIp())))
	resp2 := mustRegister(t, ctrl, newBaseRegisterReq("dev-b", "node-b"), &net.UDPAddr{IP: net.ParseIP("1.1.1.2"), Port: 2222})
	if resp2.GetVirtualIp() != resp1.GetVirtualIp() {
		t.Fatalf("expected reuse ip %v, got %v", resp1.GetVirtualIp(), resp2.GetVirtualIp())
	}
}

func TestRegistrationRequiresAuthedDeviceWhenTicketIssued(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	deviceID := fmt.Sprintf("dev-preauth-%d", time.Now().UnixNano())
	user, err := ctrl.UMCreateUser("alice")
	if err != nil {
		t.Fatalf("UMCreateUser failed: %v", err)
	}
	tk, err := ctrl.UMIssueDeviceTicket(user.UserID, "ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket failed: %v", err)
	}
	req := newBaseRegisterReq(deviceID, "node-a")
	_, err = registerWithHandshake(ctrl, newRegistrationPacket(t, req), &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111}, testHandshake(t, ctrl))
	if err == nil {
		t.Fatalf("expected registration rejected before certification")
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, "ms.net", deviceID, tk.Ticket, req.GetDevicePubKey()); err != nil {
		t.Fatalf("UMAuthDevice failed: %v", err)
	}
	_ = mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 1111})
}

func TestHandleDeviceAuthPacket(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	user, err := ctrl.UMCreateUser("alice")
	if err != nil {
		t.Fatalf("UMCreateUser failed: %v", err)
	}
	tk, err := ctrl.UMIssueDeviceTicket(user.UserID, "ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket failed: %v", err)
	}
	req := &pb.DeviceAuthRequest{UserId: user.UserID, Group: "ms.net", DeviceId: "dev-x", Ticket: tk.Ticket, DevicePubKey: []byte("pk-dev-x")}
	b, _ := proto.Marshal(req)
	packet := &protocol.Packet{Proto: protocol.ProtocolService, AppProto: protocol.AppProtoDeviceAuthRequest, SrcIP: net.ParseIP("10.0.0.2"), DstIP: net.ParseIP("0.0.0.1"), Payload: b}
	resp, err := ctrl.HandleDeviceAuthPacket(packet)
	if err != nil {
		t.Fatalf("HandleDeviceAuthPacket failed: %v", err)
	}
	var challenge pb.DeviceAuthChallenge
	if err := proto.Unmarshal(resp.Payload, &challenge); err != nil {
		t.Fatalf("unmarshal challenge failed: %v", err)
	}
	if challenge.GetChallengeId() == "" || len(challenge.GetNonce()) == 0 {
		t.Fatalf("expected challenge response, got %+v", challenge)
	}
}

func TestHandleDeviceAuthProofExpiredChallengeSetsMachineReadableReason(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	req := &pb.DeviceAuthProof{
		ChallengeId:  "missing-challenge",
		DeviceId:     "dev-x",
		DevicePubKey: []byte("pk-dev-x"),
		Signature:    []byte("bad-signature"),
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal auth proof failed: %v", err)
	}
	packet := &protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoDeviceAuthProof,
		SrcIP:    net.ParseIP("10.0.0.2"),
		DstIP:    net.ParseIP("0.0.0.1"),
		Payload:  payload,
	}
	resp, err := ctrl.HandleDeviceAuthProofPacket(packet)
	if err != nil {
		t.Fatalf("HandleDeviceAuthProofPacket failed: %v", err)
	}
	var ack pb.DeviceAuthAck
	if err := proto.Unmarshal(resp.Payload, &ack); err != nil {
		t.Fatalf("unmarshal auth ack failed: %v", err)
	}
	if ack.GetOk() || ack.GetReason() != "challenge_expired" {
		t.Fatalf("expected challenge_expired reject, ack=%+v", ack)
	}
	if ack.GetErrorReason() != pb.DeviceAuthErrorReason_DEVICE_AUTH_ERROR_REASON_CHALLENGE_EXPIRED {
		t.Fatalf("expected machine-readable challenge-expired reason, ack=%+v", ack)
	}
}

func TestBuildRegistrationErrorPacketSetsMachineReadableReason(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	req := &protocol.Packet{
		Proto: protocol.ProtocolService,
		SrcIP: net.ParseIP("10.0.0.2"),
		DstIP: net.ParseIP("0.0.0.1"),
	}
	resp, err := ctrl.BuildRegistrationErrorPacket(
		req,
		fmt.Errorf("client 203.0.113.10:443 missing required handshake capability %q", capabilityUDPEndpointReportV1),
	)
	if err != nil {
		t.Fatalf("BuildRegistrationErrorPacket failed: %v", err)
	}
	var registration pb.RegistrationResponse
	if err := proto.Unmarshal(resp.Payload, &registration); err != nil {
		t.Fatalf("unmarshal registration response failed: %v", err)
	}
	if registration.GetErrorCode() != 1004 {
		t.Fatalf("expected error code 1004, got %+v", registration)
	}
	if registration.GetErrorReason() != pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY {
		t.Fatalf("expected machine-readable missing-handshake-capability reason, got %+v", registration)
	}
	if !strings.Contains(registration.GetErrorMessage(), "missing required handshake capability") {
		t.Fatalf("expected original reason to be preserved, got %+v", registration)
	}
}

func TestGatewayDelistDefaultGatewayRejected(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Domain:              "ms.net",
		Netmask:             "255.255.255.0",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()
	if err := ctrl.DelistGatewayNodeByID("gw-default"); err == nil {
		t.Fatalf("expected default gateway delist to fail")
	}
}

func TestListGatewaysDoesNotSynthesizeDefaultRow(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Domain:              "ms.net",
		Netmask:             "255.255.255.0",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	if got := ctrl.ListGateways(); len(got) != 0 {
		t.Fatalf("expected no synthetic default gateway row, got %+v", got)
	}
}

func TestCloneGatewayChannelsNormalizesHttpsGatewayPath(t *testing.T) {
	channels := cloneGatewayChannels([]*pb.GatewayChannel{{
		Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS,
		Addr:       "https://gateway.example.com:443",
		ServerName: "gateway.example.com",
	}})
	if len(channels) != 1 {
		t.Fatalf("expected one normalized channel, got %d", len(channels))
	}
	if got := channels[0].GetAddr(); got != "https://gateway.example.com:443/gateway" {
		t.Fatalf("unexpected normalized addr: %s", got)
	}
}

func TestCloneGatewayChannelsDropsUnsupportedHttpsPath(t *testing.T) {
	channels := cloneGatewayChannels([]*pb.GatewayChannel{{
		Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS,
		Addr:       "https://gateway.example.com:443/custom",
		ServerName: "gateway.example.com",
	}})
	if len(channels) != 0 {
		t.Fatalf("expected invalid https path to be dropped, got %+v", channels)
	}
}

func TestGatewayApprovalPersistsAcrossControllerRestart(t *testing.T) {
	stateDir := t.TempDir()
	ctrl := newControllerWithStateDir(t, &config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Domain:           "ms.net",
		Netmask:          "255.255.255.0",
		DefaultGatewayID: "gw-default",
	}, stateDir)
	ctrl.ApproveGatewayNode("gw-persist", "127.0.0.1:51821")
	ctrl.Stop()

	reloaded := newControllerWithStateDir(t, &config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Domain:           "ms.net",
		Netmask:          "255.255.255.0",
		DefaultGatewayID: "gw-default",
	}, stateDir)
	defer reloaded.Stop()
	if !reloaded.isGatewayAllowed("gw-persist", "127.0.0.1:51821") {
		t.Fatalf("expected approved gateway to persist across restart")
	}
}

func TestExitNodeApprovalRequiresDatabase(t *testing.T) {
	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Domain:              "ms.net",
		Netmask:             "255.255.255.0",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	}
	ctrl := newControllerWithConfig(t, cfg)
	defer ctrl.Stop()
	user, err := ctrl.UMCreateUserWithID("sdl-user-a", "default.ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID failed: %v", err)
	}
	ticket, err := ctrl.UMIssueDeviceTicket(user.UserID, "default.ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket failed: %v", err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, "default.ms.net", "dev-exit", ticket.Ticket, []byte("pk-dev-exit")); err != nil {
		t.Fatalf("UMAuthDevice failed: %v", err)
	}
	if err := ctrl.ApproveExitNode(user.UserID, "dev-exit"); err == nil || !strings.Contains(err.Error(), "requires DATABASE_URL") {
		t.Fatalf("expected DATABASE_URL error, got %v", err)
	}
	list := ctrl.ListExitNodes(user.UserID)
	if len(list) != 0 {
		t.Fatalf("expected no exit-node records before advertise or approval, got %+v", list)
	}
}

func TestExitNodeStatusMarksAdminViewAndDeviceListUsable(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"default": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	user, err := ctrl.UMCreateUserWithID("sdl-exit-user", "default.ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID failed: %v", err)
	}
	for _, deviceID := range []string{"dev-a", "dev-b"} {
		ticket, err := ctrl.UMIssueDeviceTicket(user.UserID, "default.ms.net", time.Minute)
		if err != nil {
			t.Fatalf("UMIssueDeviceTicket failed: %v", err)
		}
		pub, _ := testDeviceKeypair(deviceID)
		if _, err := ctrl.UMAuthDevice(user.UserID, "default.ms.net", deviceID, ticket.Ticket, pub); err != nil {
			t.Fatalf("UMAuthDevice failed: %v", err)
		}
	}

	pubA, _ := testDeviceKeypair("dev-a")
	pubB, _ := testDeviceKeypair("dev-b")
	regA := mustRegister(t, ctrl, &pb.RegistrationRequest{
		Token:        "default.ms.net",
		Name:         "node-a",
		DeviceId:     "dev-a",
		DevicePubKey: append([]byte(nil), pubA...),
		OnlineKxPub:  testOnlineKxPub("dev-a"),
	}, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12001})
	regB := mustRegister(t, ctrl, &pb.RegistrationRequest{
		Token:        "default.ms.net",
		Name:         "node-b",
		DeviceId:     "dev-b",
		DevicePubKey: append([]byte(nil), pubB...),
		OnlineKxPub:  testOnlineKxPub("dev-b"),
	}, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12002})

	ctrl.exitNodeMu.Lock()
	ctrl.exitNodeApproved[user.UserID] = map[string]bool{"dev-b": true}
	ctrl.exitNodeMu.Unlock()
	status := &pb.ClientStatusInfo{
		Source:               regB.GetVirtualIp(),
		PreferredChannelMode: pb.ChannelMode_CHANNEL_MODE_AUTO,
		ExitNodeAdvertised:   true,
		ExitNodeLocalReady:   true,
	}
	payload, err := proto.Marshal(status)
	if err != nil {
		t.Fatalf("marshal ClientStatusInfo failed: %v", err)
	}
	changed, err := ctrl.HandleClientStatusInfoPacket(&protocol.Packet{
		AppProto: protocol.AppProtoClientStatusInfo,
		SrcIP:    util.Uint32ToIP(regB.GetVirtualIp()),
		Payload:  payload,
	})
	if err != nil {
		t.Fatalf("HandleClientStatusInfoPacket failed: %v", err)
	}
	if !changed {
		t.Fatalf("expected exit-node status change to request device-list push")
	}

	adminList := ctrl.ListExitNodes(user.UserID)
	if len(adminList) != 1 {
		t.Fatalf("expected user exit-node list to include exit-node records only, got %+v", adminList)
	}
	defaultAdminList := ctrl.ListExitNodes("")
	if len(defaultAdminList) != 1 {
		t.Fatalf("expected default exit-node list to include advertised candidates only, got %+v", defaultAdminList)
	}
	if defaultAdminList[0].DeviceID != "dev-b" || !defaultAdminList[0].Advertised || !defaultAdminList[0].Approved || !defaultAdminList[0].Usable {
		t.Fatalf("expected default list to include usable dev-b candidate, got %+v", defaultAdminList[0])
	}
	var adminB *ExitNodeAdminView
	for i := range adminList {
		if adminList[i].DeviceID == "dev-b" {
			adminB = &adminList[i]
			break
		}
	}
	if adminB == nil || !adminB.Advertised || !adminB.Approved || !adminB.Usable {
		t.Fatalf("expected dev-b to be advertised, approved, and usable, got %+v", adminB)
	}

	packet, err := ctrl.HandlePullDeviceListPacket(&protocol.Packet{
		AppProto: protocol.AppProtoPullDeviceList,
		SrcIP:    util.Uint32ToIP(regA.GetVirtualIp()),
		DstIP:    util.Uint32ToIP(regA.GetVirtualGateway()),
	})
	if err != nil {
		t.Fatalf("HandlePullDeviceListPacket failed: %v", err)
	}
	var list pb.DeviceList
	if err := proto.Unmarshal(packet.Payload, &list); err != nil {
		t.Fatalf("unmarshal device list failed: %v", err)
	}
	if len(list.GetDeviceInfoList()) != 1 {
		t.Fatalf("expected node-a to see node-b only, got %+v", list.GetDeviceInfoList())
	}
	peer := list.GetDeviceInfoList()[0]
	if peer.GetDeviceId() != "dev-b" || !peer.GetExitNodeAdvertised() || !peer.GetExitNodeApproved() || !peer.GetExitNodeUsable() {
		t.Fatalf("expected node-b exit-node flags in device list, got %+v", peer)
	}
}

func TestResolveExitNodeApprovalTarget(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {Groups: map[string]config.GroupConfig{
				"default": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
			}},
		},
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	user, err := ctrl.UMCreateUserWithID("exit-user", "default.ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID failed: %v", err)
	}
	for _, deviceID := range []string{"dev-jp", "dev-hk"} {
		ticket, err := ctrl.UMIssueDeviceTicket(user.UserID, "default.ms.net", time.Minute)
		if err != nil {
			t.Fatalf("UMIssueDeviceTicket failed: %v", err)
		}
		if _, err := ctrl.UMAuthDevice(user.UserID, "default.ms.net", deviceID, ticket.Ticket, []byte("pk-"+deviceID)); err != nil {
			t.Fatalf("UMAuthDevice(%s) failed: %v", deviceID, err)
		}
	}
	if err := ctrl.UMSetAuthedDeviceDisplayName("default.ms.net", "dev-jp", "aliyun-jp"); err != nil {
		t.Fatalf("UMSetAuthedDeviceDisplayName failed: %v", err)
	}

	resolvedUser, resolvedDevice, err := ctrl.resolveExitNodeApprovalTarget("", "dev-hk", "")
	if err != nil || resolvedUser != user.UserID || resolvedDevice != "dev-hk" {
		t.Fatalf("unexpected device-id resolution: user=%q device=%q err=%v", resolvedUser, resolvedDevice, err)
	}
	resolvedUser, resolvedDevice, err = ctrl.resolveExitNodeApprovalTarget(user.UserID, "", "aliyun-jp")
	if err != nil || resolvedUser != user.UserID || resolvedDevice != "dev-jp" {
		t.Fatalf("unexpected name resolution: user=%q device=%q err=%v", resolvedUser, resolvedDevice, err)
	}
	if _, _, err := ctrl.resolveExitNodeApprovalTarget("", "", "aliyun-jp"); err == nil || !strings.Contains(err.Error(), "user_id is required") {
		t.Fatalf("expected name-without-user error, got %v", err)
	}
}

func TestExitNodeListIncludesUnapprovedAdvertisedCandidates(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"default": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	user, err := ctrl.UMCreateUserWithID("sdl-exit-candidate-user", "default.ms.net")
	if err != nil {
		t.Fatalf("UMCreateUserWithID failed: %v", err)
	}
	ticket, err := ctrl.UMIssueDeviceTicket(user.UserID, "default.ms.net", time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket failed: %v", err)
	}
	pubExit, _ := testDeviceKeypair("dev-exit")
	if _, err := ctrl.UMAuthDevice(user.UserID, "default.ms.net", "dev-exit", ticket.Ticket, pubExit); err != nil {
		t.Fatalf("UMAuthDevice failed: %v", err)
	}
	reg := mustRegister(t, ctrl, &pb.RegistrationRequest{
		Token:        "default.ms.net",
		Name:         "node-exit",
		DeviceId:     "dev-exit",
		DevicePubKey: append([]byte(nil), pubExit...),
		OnlineKxPub:  testOnlineKxPub("dev-exit"),
	}, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12003})

	status := &pb.ClientStatusInfo{
		Source:               reg.GetVirtualIp(),
		PreferredChannelMode: pb.ChannelMode_CHANNEL_MODE_AUTO,
		ExitNodeAdvertised:   true,
		ExitNodeLocalReady:   true,
	}
	payload, err := proto.Marshal(status)
	if err != nil {
		t.Fatalf("marshal ClientStatusInfo failed: %v", err)
	}
	if _, err := ctrl.HandleClientStatusInfoPacket(&protocol.Packet{
		AppProto: protocol.AppProtoClientStatusInfo,
		SrcIP:    util.Uint32ToIP(reg.GetVirtualIp()),
		Payload:  payload,
	}); err != nil {
		t.Fatalf("HandleClientStatusInfoPacket failed: %v", err)
	}

	adminList := ctrl.ListExitNodes("")
	if len(adminList) != 1 {
		t.Fatalf("expected default list to include unapproved exit-node candidate, got %+v", adminList)
	}
	candidate := adminList[0]
	if candidate.UserID != user.UserID || candidate.DeviceID != "dev-exit" || !candidate.Advertised || !candidate.LocalReady {
		t.Fatalf("unexpected candidate view: %+v", candidate)
	}
	if candidate.Approved || candidate.Usable {
		t.Fatalf("unapproved candidate should not be approved or usable: %+v", candidate)
	}
}

func TestBuildDNSSnapshotReturnsRecords(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"default": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
					"ops":     {Gateway: net.ParseIP("10.26.1.1"), Netmask: "255.255.255.0"},
				},
			},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()
	ctrl.RegisterGatewayNode("gw-default", "127.0.0.1:51820", []string{"quic_stream_relay_v1"}, "", nil)

	req := newBaseRegisterReq("dev-dns-a", "laptop")
	req.Token = "default.ms.net"
	req.Name = "laptop"
	resp := mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.50"), Port: 5050})

	snapshot, err := ctrl.BuildDNSSnapshot("ms.net", "default")
	if err != nil {
		t.Fatalf("BuildDNSSnapshot failed: %v", err)
	}
	if snapshot.Domain != "ms.net" || snapshot.GroupFilter != "default" {
		t.Fatalf("unexpected snapshot scope: %+v", snapshot)
	}
	if snapshot.Epoch == 0 {
		t.Fatalf("expected non-zero epoch")
	}
	if len(snapshot.Networks) != 1 || snapshot.Networks[0].Group != "default" || snapshot.Networks[0].GatewayIP != "10.26.0.1" {
		t.Fatalf("unexpected networks: %+v", snapshot.Networks)
	}
	if len(snapshot.Records) != 1 {
		t.Fatalf("unexpected records: %+v", snapshot.Records)
	}
	record := snapshot.Records[0]
	if record.FQDN != "laptop.default.ms.net" {
		t.Fatalf("unexpected fqdn: %+v", record)
	}
	if record.VirtualIP != util.Uint32ToIP(resp.GetVirtualIp()).String() {
		t.Fatalf("unexpected virtual ip: %+v", record)
	}
	if len(snapshot.Gateways) == 0 || snapshot.Gateways[0].GatewayID != "gw-default" || !snapshot.Gateways[0].Default {
		t.Fatalf("unexpected gateways: %+v", snapshot.Gateways)
	}
}

func TestBuildDNSSnapshotEpochIgnoresReachabilityState(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"default": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	req := newBaseRegisterReq("dev-dns-epoch", "epoch-node")
	req.Token = "default.ms.net"
	req.Name = "epoch-node"
	resp := mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.51"), Port: 5151})

	before, err := ctrl.BuildDNSSnapshot("ms.net", "default")
	if err != nil {
		t.Fatalf("BuildDNSSnapshot before failed: %v", err)
	}

	ctrl.nc.VirtualNetwork.mutex.Lock()
	network, ok := ctrl.nc.VirtualNetwork.data["default.ms.net"]
	if !ok || network == nil {
		ctrl.nc.VirtualNetwork.mutex.Unlock()
		t.Fatalf("expected network for default.ms.net")
	}
	client := network.Clients[resp.GetVirtualIp()]
	client.ControlOnline = !client.ControlOnline
	client.DataPlaneReachable = !client.DataPlaneReachable
	client.ControlLastSeen++
	client.DataPlaneLastSeen++
	network.Clients[resp.GetVirtualIp()] = client
	ctrl.nc.VirtualNetwork.mutex.Unlock()

	after, err := ctrl.BuildDNSSnapshot("ms.net", "default")
	if err != nil {
		t.Fatalf("BuildDNSSnapshot after failed: %v", err)
	}
	if before.Epoch != after.Epoch {
		t.Fatalf("expected epoch unchanged for reachability-only update: before=%d after=%d", before.Epoch, after.Epoch)
	}
}

func TestRegistrationUsesConfiguredGroupNetwork(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		Groups: map[string]config.GroupConfig{
			"g1.net": {Gateway: net.ParseIP("10.26.1.1"), Netmask: "255.255.255.0"},
			"g2.net": {Gateway: net.ParseIP("10.27.0.1"), Netmask: "255.255.0.0"},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()
	req := newBaseRegisterReq("dev-g1-a", "node-g1-a")
	req.Token = "g1.net"
	resp := mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.10"), Port: 1112})
	if resp.GetVirtualGateway() != util.IpToUint32(net.ParseIP("10.26.1.1")) {
		t.Fatalf("unexpected g1 gateway: %s", util.Uint32ToIP(resp.GetVirtualGateway()))
	}
	if resp.GetVirtualNetmask() != util.IpToUint32(net.ParseIP("255.255.255.0")) {
		t.Fatalf("unexpected g1 netmask: %s", util.Uint32ToIP(resp.GetVirtualNetmask()))
	}
}

func TestRegistrationResponseIncludesDNSProfile(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain:   "ms.net",
		DNSServers:      []string{"10.26.0.53"},
		DNSMatchDomains: []string{"ms.net"},
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {
						Gateway:         net.ParseIP("10.26.0.1"),
						Netmask:         "255.255.255.0",
						DNSServers:      []string{"10.26.0.54"},
						DNSMatchDomains: []string{"sales.ms.net", "ms.net"},
					},
				},
			},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	req := newBaseRegisterReq("dev-dns-prof-a", "dns-node")
	req.Token = "sales.ms.net"
	resp := mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.70"), Port: 7070})
	if resp.GetDnsProfile() == nil {
		t.Fatalf("expected dns profile in registration response")
	}
	if got, want := resp.GetDnsProfile().GetServers(), []string{"10.26.0.54"}; len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("unexpected dns servers: %v", got)
	}
	if got, want := resp.GetDnsProfile().GetMatchDomains(), []string{"ms.net", "sales.ms.net"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("unexpected dns match domains: %v", got)
	}
	if got, want := resp.GetDnsProfile().GetPeerNameDomain(), "sales.ms.net"; got != want {
		t.Fatalf("unexpected peer name domain: got %q, want %q", got, want)
	}
}

func TestRegistrationResponseAddsGroupQualifiedDNSMatchDomain(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain: "ms.net",
		DNSServers:    []string{"10.26.0.53"},
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"default": {
						Gateway: net.ParseIP("10.26.0.1"),
						Netmask: "255.255.255.0",
					},
				},
			},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	req := newBaseRegisterReq("dev-dns-prof-default-a", "www")
	req.Token = "default.ms.net"
	resp := mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.71"), Port: 7071})
	if resp.GetDnsProfile() == nil {
		t.Fatalf("expected dns profile in registration response")
	}
	if got, want := resp.GetDnsProfile().GetMatchDomains(), []string{"default.ms.net"}; len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("unexpected dns match domains: %v", got)
	}
	if got, want := resp.GetDnsProfile().GetPeerNameDomain(), "default.ms.net"; got != want {
		t.Fatalf("unexpected peer name domain: got %q, want %q", got, want)
	}
}

func TestRegistrationSkipsReservedDNSServiceIPDuringAutoAllocation(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {
						Gateway:      net.ParseIP("10.26.0.1"),
						Netmask:      "255.255.255.0",
						DNSServiceIP: "10.26.0.53",
					},
				},
			},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	req := newBaseRegisterReq("dev-dns-skip-a", "dns-skip-node")
	req.Token = "sales.ms.net"
	resp := mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.71"), Port: 7171})

	if got := util.Uint32ToIP(resp.GetVirtualIp()).String(); got == "10.26.0.53" {
		t.Fatalf("auto allocation should skip reserved dns service ip, got %s", got)
	}
	if resp.GetDnsProfile() == nil {
		t.Fatalf("expected dns profile in registration response")
	}
	if got, want := resp.GetDnsProfile().GetServers(), []string{"10.26.0.53"}; len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("unexpected dns servers: %v", got)
	}
}

func TestRegistrationAcceptsExplicitReservedDNSServiceIP(t *testing.T) {
	ctrl := newControllerWithConfig(t, &config.Config{
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {
						Gateway:      net.ParseIP("10.26.0.1"),
						Netmask:      "255.255.255.0",
						DNSServiceIP: "10.26.0.53",
					},
				},
			},
		},
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	req := newBaseRegisterReq("dev-dns-service", "dns-service")
	req.Token = "sales.ms.net"
	req.VirtualIp = util.IpToUint32(net.ParseIP("10.26.0.53"))
	resp := mustRegister(t, ctrl, req, &net.UDPAddr{IP: net.ParseIP("1.1.1.72"), Port: 7272})

	if got := util.Uint32ToIP(resp.GetVirtualIp()).String(); got != "10.26.0.53" {
		t.Fatalf("expected reserved dns service ip, got %s", got)
	}
}

func TestHandleDNSQueryPacketProxiesToConfiguredServiceAddr(t *testing.T) {
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %v", err)
	}
	ln, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1024)
		n, addr, err := ln.ReadFromUDP(buf)
		if err != nil {
			return
		}
		reply := append([]byte("resp:"), buf[:n]...)
		_, _ = ln.WriteToUDP(reply, addr)
	}()

	ctrl := newControllerWithConfig(t, &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Domain:              "ms.net",
		Netmask:             "255.255.255.0",
		DNSServiceAddr:      ln.LocalAddr().String(),
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
	defer ctrl.Stop()

	query := &pb.DnsQueryRequest{
		RequestId: 42,
		Query:     []byte{0x12, 0x34, 0x01, 0x00},
	}
	payload, err := proto.Marshal(query)
	if err != nil {
		t.Fatalf("marshal dns query failed: %v", err)
	}
	respPacket, err := ctrl.HandleDNSQueryPacket(&protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoDNSQueryRequest,
		SrcIP:    net.ParseIP("10.26.0.2"),
		DstIP:    net.ParseIP("0.0.0.1"),
		Payload:  payload,
	})
	if err != nil {
		t.Fatalf("HandleDNSQueryPacket failed: %v", err)
	}
	var resp pb.DnsQueryResponse
	if err := proto.Unmarshal(respPacket.Payload, &resp); err != nil {
		t.Fatalf("unmarshal dns query response failed: %v", err)
	}
	if resp.GetRequestId() != 42 {
		t.Fatalf("unexpected request id: %d", resp.GetRequestId())
	}
	if got, want := string(resp.GetResponse()), "resp:\x12\x34\x01\x00"; got != want {
		t.Fatalf("unexpected dns proxy response: %q", got)
	}
	if resp.GetError() != "" {
		t.Fatalf("unexpected dns proxy error: %s", resp.GetError())
	}
	<-done
}

func newTestController(t *testing.T) *Controller {
	t.Helper()
	return newControllerWithConfig(t, &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Domain:              "ms.net",
		Netmask:             "255.255.255.0",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: testGatewayTicketSecret,
	})
}

func newControllerWithConfig(t *testing.T, cfg *config.Config) *Controller {
	t.Helper()
	stateDir := t.TempDir()
	return newControllerWithStateDir(t, cfg, stateDir)
}

func newControllerWithStateDir(t *testing.T, cfg *config.Config, stateDir string) *Controller {
	t.Helper()
	t.Setenv("UM_STORE_JSON_PATH", filepath.Join(stateDir, "um.json"))
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(stateDir, "gateways.json"))
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatalf("NewController failed: %v", err)
	}
	return ctrl
}

func mustRegister(t *testing.T, ctrl *Controller, req *pb.RegistrationRequest, remoteAddr net.Addr) *pb.RegistrationResponse {
	t.Helper()
	if len(req.GetDevicePubKey()) == 0 {
		pub, _ := testDeviceKeypair(req.GetDeviceId())
		req.DevicePubKey = append([]byte(nil), pub...)
	}
	ensureAuthed(t, ctrl, req.GetToken(), req.GetDeviceId(), req.GetDevicePubKey())
	respPacket, err := registerWithHandshake(ctrl, newRegistrationPacket(t, req), remoteAddr, testHandshake(t, ctrl))
	if err != nil {
		t.Fatalf("HandleRegistrationPacket failed: %v", err)
	}
	var resp pb.RegistrationResponse
	if err := proto.Unmarshal(respPacket.Payload, &resp); err != nil {
		t.Fatalf("unmarshal registration response failed: %v", err)
	}
	gw, mask, err := ctrl.resolveGroupNetworkConfig(req.GetToken())
	if err != nil {
		t.Fatalf("resolveGroupNetworkConfig failed: %v", err)
	}
	if resp.GetVirtualGateway() != util.IpToUint32(gw) {
		t.Fatalf("unexpected virtual gateway: %d", resp.GetVirtualGateway())
	}
	if resp.GetVirtualNetmask() != util.MaskToUint32(mask) {
		t.Fatalf("unexpected virtual netmask: %d", resp.GetVirtualNetmask())
	}
	virtualIP := resp.GetVirtualIp()
	virtualGateway := resp.GetVirtualGateway()
	virtualNetmask := resp.GetVirtualNetmask()
	if virtualIP&virtualNetmask != virtualGateway&virtualNetmask {
		t.Fatalf("virtual ip %s is not in gateway/netmask network", util.Uint32ToIP(virtualIP))
	}
	broadcast := (virtualGateway & virtualNetmask) | ^virtualNetmask
	if virtualIP == virtualGateway || virtualIP == broadcast {
		t.Fatalf("virtual ip should not be gateway/broadcast: %s", util.Uint32ToIP(virtualIP))
	}
	return &resp
}

func registerWithHandshake(ctrl *Controller, request *protocol.Packet, remoteAddr net.Addr, handshake *pb.HandshakeResponse) (*protocol.Packet, error) {
	nonce := handshake.GetRegistrationNonce()
	var req pb.RegistrationRequest
	if err := proto.Unmarshal(request.Payload, &req); err == nil {
		pub, priv := testDeviceKeypair(req.GetDeviceId())
		if bytes.Equal(req.GetDevicePubKey(), pub) {
			signRegistrationRequestWithKey(&req, nonce, priv)
			if signedPayload, err := proto.Marshal(&req); err == nil {
				cloned := *request
				cloned.Payload = signedPayload
				request = &cloned
			}
		}
	}
	respPacket, _, _, err := ctrl.HandleRegistrationPacketWithSession(
		request,
		remoteAddr,
		handshake.GetCapabilities(),
		nonce,
	)
	return respPacket, err
}

func testHandshake(t *testing.T, ctrl *Controller, capabilities ...string) *pb.HandshakeResponse {
	t.Helper()
	if len(capabilities) == 0 {
		capabilities = allModernTestClientCaps()
	}
	req := &pb.HandshakeRequest{
		Version:      "test-client",
		Capabilities: capabilities,
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal handshake request failed: %v", err)
	}
	respPacket, err := ctrl.HandleHandshakePacket(&protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoHandshakeRequest,
		SrcIP:    net.ParseIP("10.26.0.2"),
		DstIP:    net.ParseIP("0.0.0.1"),
		Payload:  payload,
	})
	if err != nil {
		t.Fatalf("HandleHandshakePacket failed: %v", err)
	}
	var resp pb.HandshakeResponse
	if err := proto.Unmarshal(respPacket.Payload, &resp); err != nil {
		t.Fatalf("unmarshal handshake response failed: %v", err)
	}
	return &resp
}

func TestGatewayGrantRefreshRequiresAuthenticatedNetwork(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	_, err := ctrl.HandleRefreshGatewayGrantPacket(&protocol.Packet{})
	if err == nil || !strings.Contains(err.Error(), "requires an authenticated network") {
		t.Fatalf("expected missing network error, got %v", err)
	}
}

func ensureAuthed(t *testing.T, ctrl *Controller, group, deviceID string, devicePubKey []byte) {
	t.Helper()
	if ctrl.UMIsAuthedDevice(group, deviceID) {
		if err := ctrl.UMCheckAuthedDevice(group, deviceID, devicePubKey); err == nil {
			return
		}
	}
	createArgs := []string{fmt.Sprintf("user-%s-%s", group, deviceID)}
	if domainName, _, ok := matchDomainAndGroup(group, ctrl.cfg.Domains); ok {
		createArgs = append(createArgs, domainName)
	} else if strings.Contains(group, ".") {
		createArgs = append(createArgs, group)
	}
	user, err := ctrl.UMCreateUser(createArgs[0], createArgs[1:]...)
	if err != nil {
		t.Fatalf("UMCreateUser failed: %v", err)
	}
	tk, err := ctrl.UMIssueDeviceTicket(user.UserID, group, time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket failed: %v", err)
	}
	if _, err = ctrl.UMAuthDevice(user.UserID, group, deviceID, tk.Ticket, devicePubKey); err != nil {
		t.Fatalf("UMAuthDevice failed: %v", err)
	}
}

func newRegistrationPacket(t *testing.T, req *pb.RegistrationRequest) *protocol.Packet {
	t.Helper()
	payload, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal registration request failed: %v", err)
	}
	return &protocol.Packet{
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoRegistrationRequest,
		SrcIP:    net.ParseIP("10.26.0.2"),
		Payload:  payload,
	}
}

func TestRegistrationProofRejectsSpoofingTamperingAndReplay(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	victimReq := newBaseRegisterReq("dev-victim", "node-victim")
	victimAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.50"), Port: 5050}
	victimResp := mustRegister(t, ctrl, victimReq, victimAddr)
	victimVIP := victimResp.GetVirtualIp()
	originalKx := append([]byte(nil), victimReq.GetOnlineKxPub()...)
	victimPub, victimPriv := testDeviceKeypair("dev-victim")

	attackerAddr := &net.UDPAddr{IP: net.ParseIP("9.9.9.9"), Port: 9090}
	attackerNonce := testHandshake(t, ctrl).GetRegistrationNonce()
	if len(attackerNonce) != registrationNonceLen {
		t.Fatalf("expected 32-byte registration nonce, got %d", len(attackerNonce))
	}

	// 1. Missing handshake nonce triggers fresh handshake error reason.
	noNonceReq := &pb.RegistrationRequest{
		Token:        "ms.net",
		DeviceId:     "dev-victim",
		Name:         "node-victim",
		DevicePubKey: victimPub,
		OnlineKxPub:  testOnlineKxPub("attacker-kx"),
	}
	_, _, _, err := ctrl.HandleRegistrationPacketWithSession(
		newRegistrationPacket(t, noNonceReq),
		attackerAddr,
		[]string{capabilityUDPEndpointReportV1},
		nil,
	)
	if err == nil {
		t.Fatalf("expected registration without handshake nonce to fail")
	}
	code, reason, _ := classifyRegistrationError(err)
	if code != 1004 || reason != pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY {
		t.Fatalf("expected missing handshake capability error, got code=%d reason=%v err=%v", code, reason, err)
	}

	// 2. Spoofing victim with victim's public key and attacker's online_kx_pub without valid signature fails.
	spoofReq := &pb.RegistrationRequest{
		Token:                 "ms.net",
		DeviceId:              "dev-victim",
		Name:                  "node-victim",
		DevicePubKey:          victimPub,
		OnlineKxPub:           testOnlineKxPub("attacker-kx"),
		RegistrationSignature: make([]byte, ed25519.SignatureSize),
	}
	if _, _, _, err := ctrl.HandleRegistrationPacketWithSession(
		newRegistrationPacket(t, spoofReq),
		attackerAddr,
		[]string{capabilityUDPEndpointReportV1},
		attackerNonce,
	); err == nil {
		t.Fatalf("expected forged registration signature to fail")
	}

	// 3. Valid signature for victim's online_kx_pub cannot be reused with a tampered online_kx_pub.
	tamperedReq := &pb.RegistrationRequest{
		Token:        "ms.net",
		DeviceId:     "dev-victim",
		Name:         "node-victim",
		DevicePubKey: victimPub,
		OnlineKxPub:  originalKx,
	}
	signRegistrationRequestWithKey(tamperedReq, attackerNonce, victimPriv)
	tamperedReq.OnlineKxPub = testOnlineKxPub("attacker-kx-tampered")
	if _, _, _, err := ctrl.HandleRegistrationPacketWithSession(
		newRegistrationPacket(t, tamperedReq),
		attackerAddr,
		[]string{capabilityUDPEndpointReportV1},
		attackerNonce,
	); err == nil {
		t.Fatalf("expected tampered online_kx_pub registration to fail")
	}

	// 4. Replaying a valid signature from a previous handshake nonce against a new handshake nonce fails.
	otherNonce := make([]byte, registrationNonceLen)
	copy(otherNonce, []byte("different-handshake-nonce-123456"))
	replayedReq := &pb.RegistrationRequest{
		Token:        "ms.net",
		DeviceId:     "dev-victim",
		Name:         "node-victim",
		DevicePubKey: victimPub,
		OnlineKxPub:  originalKx,
	}
	signRegistrationRequestWithKey(replayedReq, otherNonce, victimPriv)
	if _, _, _, err := ctrl.HandleRegistrationPacketWithSession(
		newRegistrationPacket(t, replayedReq),
		attackerAddr,
		[]string{capabilityUDPEndpointReportV1},
		attackerNonce,
	); err == nil {
		t.Fatalf("expected replayed registration signature to fail")
	}

	// 5. Attacker signing with their own keypair for victim's device_id is rejected and does NOT evict victim.
	attackerPub, attackerPriv := testDeviceKeypair("dev-attacker")
	evictAttempt := &pb.RegistrationRequest{
		Token:        "ms.net",
		DeviceId:     "dev-victim",
		Name:         "node-victim",
		DevicePubKey: attackerPub,
		OnlineKxPub:  testOnlineKxPub("attacker-kx-own"),
	}
	signRegistrationRequestWithKey(evictAttempt, attackerNonce, attackerPriv)
	if _, _, _, err := ctrl.HandleRegistrationPacketWithSession(
		newRegistrationPacket(t, evictAttempt),
		attackerAddr,
		allModernTestClientCaps(),
		attackerNonce,
	); err == nil || !strings.Contains(err.Error(), "device_key_mismatch") {
		t.Fatalf("expected device_key_mismatch, got %v", err)
	}

	// Victim must still be online.
	victimClient, ok := ctrl.nc.FindClientByVirtualIP(victimVIP)
	if !ok || !victimClient.ControlOnline {
		t.Fatalf("expected victim to remain online after failed spoofing attempts, got ok=%v client=%+v", ok, victimClient)
	}
}

func TestDebugCollectAndWatchBindResponsesToTargetAndNetwork(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()

	devA := mustRegister(t, ctrl, newBaseRegisterReq("dev-debug-a", "debug-a"), &net.UDPAddr{IP: net.ParseIP("1.1.1.71"), Port: 7171})
	devB := mustRegister(t, ctrl, newBaseRegisterReq("dev-debug-b", "debug-b"), &net.UDPAddr{IP: net.ParseIP("1.1.1.72"), Port: 7272})
	netKey := "ms.net"

	// 1. DebugCollect: reject response from wrong device; response arriving BEFORE Await must succeed; duplicate must fail.
	_, _, collectReqID, err := ctrl.PrepareDebugCollectByName("debug-a", "", "ms.net", []string{"runtime"})
	if err != nil {
		t.Fatalf("PrepareDebugCollectByName failed: %v", err)
	}
	spoofCollectPayload, _ := proto.Marshal(&pb.DebugCollectResponse{
		RequestId:    collectReqID,
		Ok:           true,
		SnapshotJson: `{"spoofed":true}`,
	})
	if err := ctrl.HandleDebugCollectResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugCollectResponse,
		SrcIP:           util.Uint32ToIP(devB.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         spoofCollectPayload,
		RouteNetworkKey: netKey,
	}); err == nil {
		t.Fatal("expected DebugCollectResponse from wrong device to be rejected")
	}
	realCollectPayload, _ := proto.Marshal(&pb.DebugCollectResponse{
		RequestId:    collectReqID,
		Ok:           true,
		SnapshotJson: `{"real":true}`,
	})
	// Handle response BEFORE calling AwaitDebugCollect (verifies no early-response race).
	if err := ctrl.HandleDebugCollectResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugCollectResponse,
		SrcIP:           util.Uint32ToIP(devA.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         realCollectPayload,
		RouteNetworkKey: netKey,
	}); err != nil {
		t.Fatalf("expected legitimate DebugCollectResponse from debug-a to succeed, got %v", err)
	}
	// Duplicate response before Await must be rejected.
	if err := ctrl.HandleDebugCollectResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugCollectResponse,
		SrcIP:           util.Uint32ToIP(devA.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         realCollectPayload,
		RouteNetworkKey: netKey,
	}); err == nil {
		t.Fatal("expected duplicate DebugCollectResponse to be rejected")
	}
	collectRes, err := ctrl.AwaitDebugCollect(collectReqID, time.Second)
	if err != nil || collectRes.SnapshotJSON != `{"real":true}` {
		t.Fatalf("expected AwaitDebugCollect after early response to succeed, res=%+v err=%v", collectRes, err)
	}

	// 2. DebugWatchStart: reject unsolicited, wrong device, and wrong watch_id (!= request_id);
	// response arriving BEFORE AwaitDebugWatchStart must succeed.
	unsolicitedWatchStart, _ := proto.Marshal(&pb.DebugWatchStartResponse{
		RequestId: 999999,
		WatchId:   999999,
		Ok:        true,
	})
	if err := ctrl.HandleDebugWatchStartResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStartResponse,
		SrcIP:           util.Uint32ToIP(devB.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         unsolicitedWatchStart,
		RouteNetworkKey: netKey,
	}); err == nil {
		t.Fatal("expected unsolicited DebugWatchStartResponse to be rejected")
	}
	ctrl.debugMu.Lock()
	_, createdUnsolicited := ctrl.activeDebugWatches[999999]
	ctrl.debugMu.Unlock()
	if createdUnsolicited {
		t.Fatal("unsolicited DebugWatchStartResponse must not register an active watch")
	}

	_, _, watchStartReqID, err := ctrl.PrepareDebugWatchStartByName("debug-a", "", "ms.net", []string{"runtime"}, time.Minute)
	if err != nil {
		t.Fatalf("PrepareDebugWatchStartByName failed: %v", err)
	}
	wrongDeviceWatchStart, _ := proto.Marshal(&pb.DebugWatchStartResponse{
		RequestId: watchStartReqID,
		WatchId:   watchStartReqID,
		Ok:        true,
	})
	if err := ctrl.HandleDebugWatchStartResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStartResponse,
		SrcIP:           util.Uint32ToIP(devB.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         wrongDeviceWatchStart,
		RouteNetworkKey: netKey,
	}); err == nil {
		t.Fatal("expected DebugWatchStartResponse from wrong device to be rejected")
	}
	wrongWatchIDStart, _ := proto.Marshal(&pb.DebugWatchStartResponse{
		RequestId: watchStartReqID,
		WatchId:   watchStartReqID + 100,
		Ok:        true,
	})
	if err := ctrl.HandleDebugWatchStartResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStartResponse,
		SrcIP:           util.Uint32ToIP(devA.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         wrongWatchIDStart,
		RouteNetworkKey: netKey,
	}); err == nil {
		t.Fatal("expected DebugWatchStartResponse with mismatched watch_id != request_id to be rejected")
	}
	realWatchStart, _ := proto.Marshal(&pb.DebugWatchStartResponse{
		RequestId: watchStartReqID,
		WatchId:   watchStartReqID,
		Ok:        true,
	})
	if err := ctrl.HandleDebugWatchStartResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStartResponse,
		SrcIP:           util.Uint32ToIP(devA.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         realWatchStart,
		RouteNetworkKey: netKey,
	}); err != nil {
		t.Fatalf("expected legitimate DebugWatchStartResponse to succeed, got %v", err)
	}
	watchStartRes, err := ctrl.AwaitDebugWatchStart(watchStartReqID, time.Second)
	if err != nil || watchStartRes.WatchID != watchStartReqID {
		t.Fatalf("expected AwaitDebugWatchStart after early response to succeed, res=%+v err=%v", watchStartRes, err)
	}

	// 3. DebugWatchEvent & Stop: reject mismatched IP, different network, and wrong watch_id;
	// legitimate Stop arriving BEFORE AwaitDebugWatchStop must succeed.
	eventPayload, _ := proto.Marshal(&pb.DebugWatchEvent{
		WatchId:     watchStartReqID,
		Section:     "runtime",
		EventType:   "spoofed",
		PayloadJson: `{"pwn":true}`,
	})
	if err := ctrl.HandleDebugWatchEvent(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchEvent,
		SrcIP:           util.Uint32ToIP(devB.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         eventPayload,
		RouteNetworkKey: netKey,
	}); err == nil {
		t.Fatal("expected DebugWatchEvent from mismatched SrcIP to be rejected")
	}
	if err := ctrl.HandleDebugWatchEvent(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchEvent,
		SrcIP:           util.Uint32ToIP(devA.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         eventPayload,
		RouteNetworkKey: "personal:other@user.ms.net",
	}); err == nil {
		t.Fatal("expected DebugWatchEvent from different network with same VIP to be rejected")
	}

	_, _, watchStopReqID, err := ctrl.PrepareDebugWatchStopByName("debug-a", "", "ms.net")
	if err != nil {
		t.Fatalf("PrepareDebugWatchStopByName failed: %v", err)
	}
	wrongWatchIDStop, _ := proto.Marshal(&pb.DebugWatchStopResponse{
		RequestId: watchStopReqID,
		WatchId:   watchStartReqID + 999,
		Ok:        true,
	})
	if err := ctrl.HandleDebugWatchStopResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStopResponse,
		SrcIP:           util.Uint32ToIP(devA.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         wrongWatchIDStop,
		RouteNetworkKey: netKey,
	}); err == nil {
		t.Fatal("expected DebugWatchStopResponse with wrong watch_id to be rejected")
	}
	wrongNetStop, _ := proto.Marshal(&pb.DebugWatchStopResponse{
		RequestId: watchStopReqID,
		WatchId:   watchStartReqID,
		Ok:        true,
	})
	if err := ctrl.HandleDebugWatchStopResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStopResponse,
		SrcIP:           util.Uint32ToIP(devA.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         wrongNetStop,
		RouteNetworkKey: "personal:other@user.ms.net",
	}); err == nil {
		t.Fatal("expected DebugWatchStopResponse from different network with same VIP to be rejected")
	}
	ctrl.debugMu.Lock()
	_, stillActive := ctrl.activeDebugWatches[watchStartReqID]
	ctrl.debugMu.Unlock()
	if !stillActive {
		t.Fatal("expected active debug watch session to remain active after spoofed stop attempts")
	}

	realStopPayload, _ := proto.Marshal(&pb.DebugWatchStopResponse{
		RequestId: watchStopReqID,
		WatchId:   watchStartReqID,
		Ok:        true,
	})
	if err := ctrl.HandleDebugWatchStopResponse(&protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStopResponse,
		SrcIP:           util.Uint32ToIP(devA.GetVirtualIp()),
		DstIP:           net.ParseIP("10.26.0.1"),
		Payload:         realStopPayload,
		RouteNetworkKey: netKey,
	}); err != nil {
		t.Fatalf("expected legitimate DebugWatchStopResponse to succeed, got %v", err)
	}
	watchStopRes, err := ctrl.AwaitDebugWatchStop(watchStopReqID, time.Second)
	if err != nil || watchStopRes.WatchID != watchStartReqID {
		t.Fatalf("expected AwaitDebugWatchStop after early response to succeed, res=%+v err=%v", watchStopRes, err)
	}
}
