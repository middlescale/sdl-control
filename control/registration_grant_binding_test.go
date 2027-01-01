package control

import (
	"crypto/ed25519"
	"encoding/hex"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"sdl-control/config"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

func newRegistrationGrantBindingTestController(t *testing.T) (*Controller, ed25519.PrivateKey, ed25519.PublicKey, ed25519.PublicKey) {
	t.Helper()
	ticketPriv := deterministicKey(0x61)
	authPriv := deterministicKey(0x62)
	revPriv := deterministicKey(0x63)
	gwPriv := deterministicKey(0x64)
	devPriv1 := deterministicKey(0x65)
	devPriv2 := deterministicKey(0x66)
	devPub1 := devPriv1.Public().(ed25519.PublicKey)
	devPub2 := devPriv2.Public().(ed25519.PublicKey)

	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-rebind-k1")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(ticketPriv.Seed()))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "auth-rebind-k1")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(authPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "rev-rebind-k1")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(revPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))

	requireProof := true
	cfg := &config.Config{
		Gateway:                  net.ParseIP("10.26.0.1"),
		Netmask:                  "255.255.255.0",
		DefaultDomain:            "ms.net",
		DefaultGatewayID:         "gw-rebind-1",
		GatewayTicketSecret:      "test-secret-rebind",
		RequireRegistrationProof: &requireProof,
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	t.Cleanup(func() { ctrl.Stop() })

	gwCh := &pb.GatewayChannel{
		Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC,
		Addr:       "quic://gw-rebind-1.local:29900",
		ServerName: "gw-rebind-1.local",
	}
	ctrl.ApproveGatewayNode("gw-rebind-1", "quic://gw-rebind-1.local:29900")
	ctrl.RegisterGatewayNodeWithIdentity(
		"gw-rebind-1",
		"quic://gw-rebind-1.local:29900",
		"0.11.4",
		[]string{"quic_stream_relay_v1", GatewayInstanceIsolationCapability},
		[]*pb.GatewayChannel{gwCh},
		gwPriv.Public().(ed25519.PublicKey),
		1,
	)

	if _, err := ctrl.UMCreateUserWithID("u-rebind", "sales.ms.net", "ms.net"); err != nil {
		t.Fatalf("UMCreateUserWithID: %v", err)
	}
	ticket, err := ctrl.UMIssueDeviceTicket("u-rebind", "sales.ms.net", time.Hour)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket: %v", err)
	}
	if _, err := ctrl.UMAuthDevice("u-rebind", "sales.ms.net", "dev-rebind-1", ticket.Ticket, devPub1); err != nil {
		t.Fatalf("UMAuthDevice: %v", err)
	}
	return ctrl, devPriv1, devPub1, devPub2
}

func runSignedRegistrationForBindingTest(t *testing.T, ctrl *Controller, devPriv ed25519.PrivateKey, devPub ed25519.PublicKey) (*pb.RegistrationResponse, uint32) {
	t.Helper()
	nonce := make([]byte, registrationNonceLen)
	for i := range nonce {
		nonce[i] = byte(0x30 + i)
	}
	onlineKx := make([]byte, 32)
	for i := range onlineKx {
		onlineKx[i] = byte(0x70 + i)
	}
	payload := BuildRegistrationSignedPayload(nonce, "sales.ms.net", "dev-rebind-1", devPub, onlineKx)
	sig := ed25519.Sign(devPriv, payload)
	req := &pb.RegistrationRequest{
		Token:                 "sales.ms.net",
		DeviceId:              "dev-rebind-1",
		Name:                  "node-rebind-1",
		DevicePubKey:          devPub,
		OnlineKxPub:           onlineKx,
		RegistrationSignature: sig,
	}
	raw, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal RegistrationRequest: %v", err)
	}
	pkt := &protocol.Packet{
		Ver:      protocol.V3,
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoRegistrationRequest,
		Payload:  raw,
	}
	caps := append([]string{capabilityUDPEndpointReportV1}, requiredModernClientCapabilities...)
	remote := &net.UDPAddr{IP: net.ParseIP("198.51.100.42"), Port: 41000}
	respPkt, vip, _, err := ctrl.HandleRegistrationPacketWithSession(pkt, remote, caps, nonce)
	if err != nil {
		t.Fatalf("HandleRegistrationPacketWithSession: %v", err)
	}
	var resp pb.RegistrationResponse
	if err := proto.Unmarshal(respPkt.Payload, &resp); err != nil {
		t.Fatalf("unmarshal RegistrationResponse: %v", err)
	}
	return &resp, vip
}

func TestRegistrationGrantRefusesStaleIssuanceOnInterleavedVIPRebindOrKeyDrift(t *testing.T) {
	instanceID := make([]byte, 16)
	for i := range instanceID {
		instanceID[i] = byte(i + 1)
	}

	t.Run("matching persisted binding issues v2 grant", func(t *testing.T) {
		ctrl, devPriv, devPub, _ := newRegistrationGrantBindingTestController(t)
		var boundVIP uint32
		ctrl.beforeRegistrationGrantHook = func(_ string, _ string, virtualIP uint32) {
			boundVIP = virtualIP
		}
		ctrl.loadGatewayGrantAuthorityContextHook = func(_, _ string, now time.Time) (gatewayGrantAuthorityContext, bool) {
			return gatewayGrantAuthorityContext{
				issuer:                 "issuer.test",
				instanceIDBytes:        instanceID,
				authorityEnabled:       true,
				legacyTicketsAllowed:   false,
				hasBinding:             true,
				bindingVirtualIP:       boundVIP,
				devicePubKey:           devPub,
				bindingRevision:        1,
				bindingAuthorizedUntil: now.Add(24 * time.Hour),
			}, true
		}
		resp, _ := runSignedRegistrationForBindingTest(t, ctrl, devPriv, devPub)
		if len(resp.GetGatewayAccessGrants()) == 0 || resp.GetGatewayAccessGrant() == nil {
			t.Fatalf("expected gateway grant when binding matches, got %+v", resp.GetGatewayAccessGrants())
		}
	})

	t.Run("interleaved persisted VIP rebind after unlock refuses grant", func(t *testing.T) {
		ctrl, devPriv, devPub, _ := newRegistrationGrantBindingTestController(t)
		var reboundVIP uint32
		ctrl.beforeRegistrationGrantHook = func(_ string, _ string, virtualIP uint32) {
			reboundVIP = virtualIP + 7
		}
		ctrl.loadGatewayGrantAuthorityContextHook = func(_, _ string, now time.Time) (gatewayGrantAuthorityContext, bool) {
			return gatewayGrantAuthorityContext{
				issuer:                 "issuer.test",
				instanceIDBytes:        instanceID,
				authorityEnabled:       true,
				legacyTicketsAllowed:   false,
				hasBinding:             true,
				bindingVirtualIP:       reboundVIP,
				devicePubKey:           devPub,
				bindingRevision:        2,
				bindingAuthorizedUntil: now.Add(24 * time.Hour),
			}, true
		}
		resp, _ := runSignedRegistrationForBindingTest(t, ctrl, devPriv, devPub)
		if len(resp.GetGatewayAccessGrants()) != 0 || resp.GetGatewayAccessGrant() != nil {
			t.Fatalf("expected grant issuance refused on VIP rebind mismatch, got %d grants", len(resp.GetGatewayAccessGrants()))
		}
	})

	t.Run("interleaved persisted pubkey drift after unlock refuses grant", func(t *testing.T) {
		ctrl, devPriv, devPub, devPubOther := newRegistrationGrantBindingTestController(t)
		var boundVIP uint32
		ctrl.beforeRegistrationGrantHook = func(_ string, _ string, virtualIP uint32) {
			boundVIP = virtualIP
		}
		ctrl.loadGatewayGrantAuthorityContextHook = func(_, _ string, now time.Time) (gatewayGrantAuthorityContext, bool) {
			return gatewayGrantAuthorityContext{
				issuer:                 "issuer.test",
				instanceIDBytes:        instanceID,
				authorityEnabled:       true,
				legacyTicketsAllowed:   false,
				hasBinding:             true,
				bindingVirtualIP:       boundVIP,
				devicePubKey:           devPubOther,
				bindingRevision:        2,
				bindingAuthorizedUntil: now.Add(24 * time.Hour),
			}, true
		}
		resp, _ := runSignedRegistrationForBindingTest(t, ctrl, devPriv, devPub)
		if len(resp.GetGatewayAccessGrants()) != 0 || resp.GetGatewayAccessGrant() != nil {
			t.Fatalf("expected grant issuance refused on device_pub_key mismatch, got %d grants", len(resp.GetGatewayAccessGrants()))
		}
	})

	t.Run("interleaved runtime VIP deletion after unlock refuses grant", func(t *testing.T) {
		ctrl, devPriv, devPub, _ := newRegistrationGrantBindingTestController(t)
		var boundVIP uint32
		ctrl.beforeRegistrationGrantHook = func(networkKey string, _ string, virtualIP uint32) {
			boundVIP = virtualIP
			ctrl.nc.VirtualNetwork.mutex.Lock()
			if netInfo, ok := ctrl.nc.VirtualNetwork.data[networkKey]; ok {
				netInfo.DeleteClient(virtualIP)
			}
			ctrl.nc.VirtualNetwork.mutex.Unlock()
		}
		ctrl.loadGatewayGrantAuthorityContextHook = func(_, _ string, now time.Time) (gatewayGrantAuthorityContext, bool) {
			return gatewayGrantAuthorityContext{
				issuer:                 "issuer.test",
				instanceIDBytes:        instanceID,
				authorityEnabled:       true,
				legacyTicketsAllowed:   false,
				hasBinding:             true,
				bindingVirtualIP:       boundVIP,
				devicePubKey:           devPub,
				bindingRevision:        1,
				bindingAuthorizedUntil: now.Add(24 * time.Hour),
			}, true
		}
		resp, _ := runSignedRegistrationForBindingTest(t, ctrl, devPriv, devPub)
		if len(resp.GetGatewayAccessGrants()) != 0 || resp.GetGatewayAccessGrant() != nil {
			t.Fatalf("expected grant issuance refused after concurrent device deletion, got %d grants", len(resp.GetGatewayAccessGrants()))
		}
	})
}

func TestConcurrentRegistrationAndPullOrRefreshNoPubKeyDataRace(t *testing.T) {
	ctrl, devPriv, devPub, _ := newRegistrationGrantBindingTestController(t)
	_, vip := runSignedRegistrationForBindingTest(t, ctrl, devPriv, devPub)

	var vipBytes [4]byte
	vipBytes[0] = byte(vip >> 24)
	vipBytes[1] = byte(vip >> 16)
	vipBytes[2] = byte(vip >> 8)
	vipBytes[3] = byte(vip)
	srcIP := net.IP(vipBytes[:])

	pullPkt := &protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoPullDeviceList,
		SrcIP:           srcIP,
		DstIP:           net.IPv4(0, 0, 0, 1),
		RouteNetworkKey: "sales.ms.net",
	}
	refreshRaw, err := proto.Marshal(&pb.RefreshGatewayGrantRequest{
		VirtualIp: vip,
		DeviceId:  "dev-rebind-1",
	})
	if err != nil {
		t.Fatalf("marshal RefreshGatewayGrantRequest: %v", err)
	}
	refreshPkt := &protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoRefreshGatewayGrantRequest,
		SrcIP:           srcIP,
		DstIP:           net.IPv4(0, 0, 0, 1),
		RouteNetworkKey: "sales.ms.net",
		Payload:         refreshRaw,
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if _, err := ctrl.HandlePullDeviceListPacketInNetwork(pullPkt, "sales.ms.net"); err != nil {
				t.Errorf("HandlePullDeviceListPacketInNetwork: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if _, err := ctrl.HandleRefreshGatewayGrantPacketInNetwork(refreshPkt, "sales.ms.net"); err != nil {
				t.Errorf("HandleRefreshGatewayGrantPacketInNetwork: %v", err)
				return
			}
		}
	}()
	for i := 0; i < 40; i++ {
		runSignedRegistrationForBindingTest(t, ctrl, devPriv, devPub)
	}
	wg.Wait()
}
