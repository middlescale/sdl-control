package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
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
	"sdl-control/util"
)

type phase1BVectorFile struct {
	Issuer                 string `json:"issuer"`
	NetworkKey             string `json:"network_key"`
	NetworkInstanceIDHex   string `json:"network_instance_id_hex"`
	GatewayID              string `json:"gateway_id"`
	DeviceID               string `json:"device_id"`
	VirtualIP              uint32 `json:"virtual_ip"`
	VirtualGateway         uint32 `json:"virtual_gateway"`
	SessionID              uint64 `json:"session_id"`
	BindingRevision        uint64 `json:"binding_revision"`
	TicketID               string `json:"ticket_id"`
	NowUnixMs              int64  `json:"now_unix_ms"`
	TicketKeyID            string `json:"ticket_key_id"`
	TicketPubKeyHex        string `json:"ticket_pub_key_hex"`
	AuthKeyID              string `json:"auth_key_id"`
	AuthPubKeyHex          string `json:"auth_pub_key_hex"`
	RevocationKeyID        string `json:"revocation_key_id"`
	RevocationPubKeyHex    string `json:"revocation_pub_key_hex"`
	DeviceSeedHex          string `json:"device_seed_hex"`
	DevicePubKeyHex        string `json:"device_pub_key_hex"`
	GatewaySeedHex         string `json:"gateway_seed_hex"`
	GatewayPubKeyHex       string `json:"gateway_pub_key_hex"`
	PopNonceHex            string `json:"pop_nonce_hex"`
	UDPClientPubKeyHex     string `json:"udp_client_pub_key_hex"`
	SignedTicketHex        string `json:"signed_ticket_hex"`
	QuicPopSignatureHex    string `json:"quic_pop_signature_hex"`
	UDPPopSignatureHex     string `json:"udp_pop_signature_hex"`
	SignedGatewayAuthHex   string `json:"signed_gateway_auth_hex"`
	SignedRevocationHex    string `json:"signed_revocation_hex"`
	MgmtServerNonceHex     string `json:"mgmt_server_nonce_hex"`
	MgmtClientNonceHex     string `json:"mgmt_client_nonce_hex"`
	MgmtAuthSignatureHex   string `json:"mgmt_auth_signature_hex"`
}

func deterministicKey(seedByte byte) ed25519.PrivateKey {
	seed := bytes.Repeat([]byte{seedByte}, ed25519.SeedSize)
	return ed25519.NewKeyFromSeed(seed)
}

func buildPhase1BVectors(t *testing.T) phase1BVectorFile {
	t.Helper()
	ticketPriv := deterministicKey(0x11)
	authPriv := deterministicKey(0x22)
	revPriv := deterministicKey(0x33)
	devPriv := deterministicKey(0x44)
	gwPriv := deterministicKey(0x55)

	issuer := "ctrl-1b-test"
	networkKey := "sales.ms.net"
	instID := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x47, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01}
	gwID := "gw-alpha"
	devID := "dev-alpha-1"
	vip := uint32(0x0a1a0002) // 10.26.0.2
	vgw := uint32(0x0a1a0001) // 10.26.0.1
	sessID := uint64(987654321)
	bindingRev := uint64(3)
	ticketID := "tkt-vector-01"
	nowMs := int64(1_760_000_000_000)
	popNonce := bytes.Repeat([]byte{0xab}, 12)
	udpClientPub := bytes.Repeat([]byte{0xcd}, 32)
	srvNonce := bytes.Repeat([]byte{0x71}, 24)
	cliNonce := bytes.Repeat([]byte{0x72}, 16)

	ticketWire, err := SignGatewayTicketV2("gw-ticket-k1", ticketPriv, &pb.GatewayTicketClaims{
		TicketId:          ticketID,
		DeviceId:          devID,
		VirtualIp:         vip,
		SessionId:         sessID,
		PolicyRevision:    7,
		GatewayIds:        []string{gwID},
		IssuedAtUnixMs:    nowMs - 10_000,
		NotBeforeUnixMs:   nowMs - 15_000,
		ExpireUnixMs:      nowMs + 3_600_000,
		LeaseCapSecs:      300,
		GraceCapSecs:      45,
		NetworkKey:        networkKey,
		VirtualGateway:    vgw,
		Issuer:            issuer,
		NetworkInstanceId: instID,
		DevicePubKey:      devPriv.Public().(ed25519.PublicKey),
		BindingRevision:   bindingRev,
		Permissions:       []string{"relay"},
	})
	if err != nil {
		t.Fatalf("SignGatewayTicketV2: %v", err)
	}

	quicPopSig, err := SignGatewayConnectPop(devPriv, &pb.GatewayConnectPopProof{
		Issuer:            issuer,
		NetworkInstanceId: instID,
		GatewayId:         gwID,
		DeviceId:          devID,
		VirtualIp:         vip,
		SessionId:         sessID,
		BindingRevision:   bindingRev,
		TicketId:          ticketID,
		Nonce:             popNonce,
		ClientTimeUnixMs:  nowMs,
	})
	if err != nil {
		t.Fatalf("SignGatewayConnectPop QUIC: %v", err)
	}
	udpPopSig, err := SignGatewayConnectPop(devPriv, &pb.GatewayConnectPopProof{
		Issuer:             issuer,
		NetworkInstanceId:  instID,
		GatewayId:          gwID,
		DeviceId:           devID,
		VirtualIp:          vip,
		SessionId:          sessID,
		BindingRevision:    bindingRev,
		TicketId:           ticketID,
		Nonce:              popNonce,
		ClientTimeUnixMs:   nowMs,
		UdpClientPublicKey: udpClientPub,
	})
	if err != nil {
		t.Fatalf("SignGatewayConnectPop UDP: %v", err)
	}

	gwAuthWire, err := SignGatewayAuthorization("gw-auth-k1", authPriv, &pb.GatewayAuthorizationPayload{
		SchemaVersion:   1,
		Issuer:          issuer,
		GatewayId:       gwID,
		GatewayPubKey:   gwPriv.Public().(ed25519.PublicKey),
		UdpPublicKey:    bytes.Repeat([]byte{0x66}, 32),
		UdpKeyId:        "gw-alpha:udp-static",
		Capabilities:    []string{GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability},
		AuthSeq:         1,
		IssuedAtUnixMs:  nowMs - 10_000,
		NotBeforeUnixMs: nowMs - 15_000,
		ExpiresAtUnixMs: nowMs + 86_400_000,
	})
	if err != nil {
		t.Fatalf("SignGatewayAuthorization: %v", err)
	}

	_, revWire, err := SignGatewayRevocation("rev-k1", revPriv, &pb.GatewayRevocationRecord{
		SchemaVersion:        1,
		Issuer:               issuer,
		RevocationSeq:        5,
		NetworkInstanceId:    instID,
		Kind:                 pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_VIP_REBIND,
		DeviceId:             "dev-old-1",
		DevicePubKey:         bytes.Repeat([]byte{0x99}, 32),
		VirtualIp:            vip,
		MinBindingRevision:   bindingRev,
		EffectiveUntilUnixMs: nowMs + 86_400_000,
		CreatedAtUnixMs:      nowMs - 5_000,
	})
	if err != nil {
		t.Fatalf("SignGatewayRevocation: %v", err)
	}

	mgmtSig, err := SignGatewayMgmtAuth(gwPriv, &pb.GatewayMgmtAuthProof{
		GatewayId:     gwID,
		GatewayPubKey: gwPriv.Public().(ed25519.PublicKey),
		ServerNonce:   srvNonce,
		ClientNonce:   cliNonce,
		AuthUnixMs:    nowMs,
		Capabilities:  []string{GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability},
		GatewayChannel: &pb.GatewayChannel{
			Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC,
			Addr:       "quic://127.0.0.1:4443",
			ServerName: "gw-alpha.local",
		},
		GatewayVersion: "0.4.1",
	})
	if err != nil {
		t.Fatalf("SignGatewayMgmtAuth: %v", err)
	}

	return phase1BVectorFile{
		Issuer:               issuer,
		NetworkKey:           networkKey,
		NetworkInstanceIDHex: hex.EncodeToString(instID),
		GatewayID:            gwID,
		DeviceID:             devID,
		VirtualIP:            vip,
		VirtualGateway:       vgw,
		SessionID:            sessID,
		BindingRevision:      bindingRev,
		TicketID:             ticketID,
		NowUnixMs:            nowMs,
		TicketKeyID:          "gw-ticket-k1",
		TicketPubKeyHex:      hex.EncodeToString(ticketPriv.Public().(ed25519.PublicKey)),
		AuthKeyID:            "gw-auth-k1",
		AuthPubKeyHex:        hex.EncodeToString(authPriv.Public().(ed25519.PublicKey)),
		RevocationKeyID:      "rev-k1",
		RevocationPubKeyHex:  hex.EncodeToString(revPriv.Public().(ed25519.PublicKey)),
		DeviceSeedHex:        hex.EncodeToString(devPriv.Seed()),
		DevicePubKeyHex:      hex.EncodeToString(devPriv.Public().(ed25519.PublicKey)),
		GatewaySeedHex:       hex.EncodeToString(gwPriv.Seed()),
		GatewayPubKeyHex:     hex.EncodeToString(gwPriv.Public().(ed25519.PublicKey)),
		PopNonceHex:          hex.EncodeToString(popNonce),
		UDPClientPubKeyHex:   hex.EncodeToString(udpClientPub),
		SignedTicketHex:      hex.EncodeToString(ticketWire),
		QuicPopSignatureHex:  hex.EncodeToString(quicPopSig),
		UDPPopSignatureHex:   hex.EncodeToString(udpPopSig),
		SignedGatewayAuthHex: hex.EncodeToString(gwAuthWire),
		SignedRevocationHex:  hex.EncodeToString(revWire),
		MgmtServerNonceHex:   hex.EncodeToString(srvNonce),
		MgmtClientNonceHex:   hex.EncodeToString(cliNonce),
		MgmtAuthSignatureHex: hex.EncodeToString(mgmtSig),
	}
}

func TestPhase1BCredentialsPurposeSeparationAndVectors(t *testing.T) {
	v := buildPhase1BVectors(t)
	if os.Getenv("SDL_UPDATE_PHASE1B_VECTORS") == "1" {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, '\n')
		path := filepath.Join("testdata", "phase1b_authority_vectors.json")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(filepath.Join("testdata", "phase1b_authority_vectors.json"))
	if err != nil {
		t.Fatalf("read phase1b_authority_vectors.json: %v", err)
	}
	var disk phase1BVectorFile
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}

	ticketPub, _ := hex.DecodeString(disk.TicketPubKeyHex)
	authPub, _ := hex.DecodeString(disk.AuthPubKeyHex)
	revPub, _ := hex.DecodeString(disk.RevocationPubKeyHex)
	gwPub, _ := hex.DecodeString(disk.GatewayPubKeyHex)
	ticketWire, _ := hex.DecodeString(disk.SignedTicketHex)
	authWire, _ := hex.DecodeString(disk.SignedGatewayAuthHex)
	revWire, _ := hex.DecodeString(disk.SignedRevocationHex)

	// 1. Valid verification with matching purpose key succeeds.
	claims, err := VerifyGatewayTicketV2(ticketWire, map[string]ed25519.PublicKey{disk.TicketKeyID: ticketPub}, disk.NowUnixMs)
	if err != nil || claims.DeviceId != disk.DeviceID || claims.BindingRevision != disk.BindingRevision {
		t.Fatalf("VerifyGatewayTicketV2 failed: err=%v claims=%+v", err, claims)
	}
	if _, err := VerifyGatewayAuthorization(authWire, map[string]ed25519.PublicKey{disk.AuthKeyID: authPub}, disk.Issuer, disk.GatewayID, gwPub, disk.NowUnixMs); err != nil {
		t.Fatalf("VerifyGatewayAuthorization failed: %v", err)
	}
	var signedRev pb.SignedGatewayRevocation
	if err := proto.Unmarshal(revWire, &signedRev); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyGatewayRevocation(&signedRev, map[string]ed25519.PublicKey{disk.RevocationKeyID: revPub}, disk.Issuer); err != nil {
		t.Fatalf("VerifyGatewayRevocation failed: %v", err)
	}

	// 2. Strict purpose separation: wrong purpose key MUST fail even under same key_id.
	if _, err := VerifyGatewayTicketV2(ticketWire, map[string]ed25519.PublicKey{disk.TicketKeyID: authPub}, disk.NowUnixMs); err == nil {
		t.Fatal("gateway_auth key wrongly verified gateway_ticket")
	}
	if _, err := VerifyGatewayAuthorization(authWire, map[string]ed25519.PublicKey{disk.AuthKeyID: ticketPub}, disk.Issuer, disk.GatewayID, gwPub, disk.NowUnixMs); err == nil {
		t.Fatal("gateway_ticket key wrongly verified gateway_auth")
	}
	if _, err := VerifyGatewayRevocation(&signedRev, map[string]ed25519.PublicKey{disk.RevocationKeyID: ticketPub}, disk.Issuer); err == nil {
		t.Fatal("gateway_ticket key wrongly verified revocation")
	}
}

func TestPhase1BPersistentVIPCooldownRebindAndMgmtStreamPostgres(t *testing.T) {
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
	resetPhase1BTestTables := func() {
		if _, err := db.DB().ExecContext(ctx, `
			TRUNCATE TABLE
				um_vip_rebind_operations,
				um_gateway_revocation_cursors,
				um_revocation_retention,
				um_revocations,
				um_gateway_authorizations,
				um_network_retired_bindings,
				um_network_members,
				um_network_instances,
				um_certified_devices,
				um_device_tickets,
				um_enrollments,
				um_policies,
				um_devices,
				um_users
			CASCADE
		`); err != nil {
			t.Errorf("resetPhase1BTestTables failed: %v", err)
		}
	}
	resetPhase1BTestTables()
	t.Cleanup(resetPhase1BTestTables)

	manifestPriv := deterministicKey(0x01)
	ticketPriv := deterministicKey(0x11)
	authPriv := deterministicKey(0x22)
	revPriv := deterministicKey(0x33)

	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "phase1b-pg")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "sales.ms.net")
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

	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		DefaultGatewayID:    "default",
		GatewayTicketSecret: "legacy-shared-secret",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}
	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	if _, err := ctrl.UMCreateUserWithID("u-1b", "sales.ms.net", "ms.net"); err != nil {
		t.Fatalf("UMCreateUserWithID: %v", err)
	}
	instID, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, "sales.ms.net", "")
	if err != nil {
		t.Fatalf("ProvisionShadowNetworkInstance: %v", err)
	}

	// Register 4 certified devices.
	devKeys := make([]ed25519.PrivateKey, 4)
	devIDs := []string{"dev-1", "dev-2", "dev-3", "dev-4"}
	for i := range devKeys {
		devKeys[i] = deterministicKey(byte(0x61 + i))
		pub := devKeys[i].Public().(ed25519.PublicKey)
		tk, err := ctrl.UMIssueDeviceTicket("u-1b", "sales.ms.net", time.Hour)
		if err != nil {
			t.Fatalf("UMIssueDeviceTicket %s: %v", devIDs[i], err)
		}
		if _, err := ctrl.UMAuthDevice("u-1b", "sales.ms.net", devIDs[i], tk.Ticket, pub); err != nil {
			t.Fatalf("UMAuthDevice %s: %v", devIDs[i], err)
		}
		if _, err := ctrl.UMExtendAuthedDeviceExpiry("u-1b", "sales.ms.net", devIDs[i], 30*24*time.Hour, false); err != nil {
			t.Fatalf("UMExtendAuthedDeviceExpiry %s: %v", devIDs[i], err)
		}
	}

	gw, mask, _ := ctrl.resolveGroupNetworkConfig("sales.ms.net")
	authRec1, _ := ctrl.UMGetAuthedDevice("sales.ms.net", "dev-1")
	authRec2, _ := ctrl.UMGetAuthedDevice("sales.ms.net", "dev-2")
	authRec3, _ := ctrl.UMGetAuthedDevice("sales.ms.net", "dev-3")
	// Allocate dev-1 -> 10.26.0.2, dev-2 -> 10.26.0.3.
	vip1, _, used1, err := ctrl.allocatePersistentVIPIfProvisioned(ctx, "sales.ms.net", "sales.ms.net", gw, mask, "dev-1", devKeys[0].Public().(ed25519.PublicKey), authRec1.AuthExpireAt, 0, true)
	if err != nil || !used1 || vip1 != binary.BigEndian.Uint32([]byte{10, 26, 0, 2}) {
		t.Fatalf("alloc dev-1: vip=%x used=%v err=%v", vip1, used1, err)
	}
	vip2, _, used2, err := ctrl.allocatePersistentVIPIfProvisioned(ctx, "sales.ms.net", "sales.ms.net", gw, mask, "dev-2", devKeys[1].Public().(ed25519.PublicKey), authRec2.AuthExpireAt, 0, true)
	if err != nil || !used2 || vip2 != binary.BigEndian.Uint32([]byte{10, 26, 0, 3}) {
		t.Fatalf("alloc dev-2: vip=%x used=%v err=%v", vip2, used2, err)
	}

	// Retire dev-1 into cooldown; dev-3 auto-alloc must skip 10.26.0.2 and get 10.26.0.4.
	if _, err := ctrl.pgStore.RetireShadowBinding(ctx, "phase1b-pg", instID, "dev-1", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("RetireShadowBinding: %v", err)
	}
	// Fixed IP request for cooling VIP without fallback must be rejected.
	if _, _, _, err := ctrl.allocatePersistentVIPIfProvisioned(ctx, "sales.ms.net", "sales.ms.net", gw, mask, "dev-3", devKeys[2].Public().(ed25519.PublicKey), authRec3.AuthExpireAt, vip1, false); err == nil {
		t.Fatal("expected fixed IP request for cooling VIP to fail")
	}
	vip3, _, _, err := ctrl.allocatePersistentVIPIfProvisioned(ctx, "sales.ms.net", "sales.ms.net", gw, mask, "dev-3", devKeys[2].Public().(ed25519.PublicKey), authRec3.AuthExpireAt, 0, true)
	if err != nil || vip3 != binary.BigEndian.Uint32([]byte{10, 26, 0, 4}) {
		t.Fatalf("expected dev-3 to skip cooling 10.26.0.2 and get 10.26.0.4, got %x err=%v", vip3, err)
	}

	// Approve two gateways (gw-1 and gw-2) with gateway_instance_isolation_v1.
	gw1Priv := deterministicKey(0x81)
	gw2Priv := deterministicKey(0x82)
	gw1Ch := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://127.0.0.1:4441", ServerName: "gw1.local"}
	gw2Ch := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://127.0.0.1:4442", ServerName: "gw2.local"}
	ctrl.ApproveGatewayNode("gw-1", "127.0.0.1:4441")
	ctrl.ApproveGatewayNode("gw-2", "127.0.0.1:4442")

	// Authenticate gw-1 via persistent GatewayMgmt stream.
	var pushedToGW1 []*protocol.Packet
	gw1State := &GatewayMgmtConnState{StreamKey: "stream-gw1"}
	runMgmtHandshake := func(gwID string, priv ed25519.PrivateKey, ch *pb.GatewayChannel, state *GatewayMgmtConnState, ackedSeq uint64, sink *[]*protocol.Packet) (*pb.GatewayMgmtWelcome, []*protocol.Packet) {
		cliNonce := bytes.Repeat([]byte{0x3a}, 16)
		helloBytes, _ := proto.Marshal(&pb.GatewayMgmtHello{
			GatewayId:          gwID,
			GatewayPubKey:      priv.Public().(ed25519.PublicKey),
			Capabilities:       requiredModernGatewayCapabilities,
			GatewayChannel:     ch,
			GatewayVersion:     "0.4.1",
			ClientNonce:        cliNonce,
			ClientTimeUnixMs:   time.Now().UnixMilli(),
			AckedRevocationSeq: ackedSeq,
		})
		chalPkt, err := ctrl.HandleGatewayMgmtHelloPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtHello,
			SrcIP: []byte{0, 0, 0, 2}, DstIP: []byte{0, 0, 0, 1}, Payload: helloBytes,
		}, state)
		if err != nil {
			t.Fatalf("HandleGatewayMgmtHelloPacket %s: %v", gwID, err)
		}
		var chal pb.GatewayMgmtChallenge
		if err := proto.Unmarshal(chalPkt.Payload, &chal); err != nil {
			t.Fatal(err)
		}
		authMs := time.Now().UnixMilli()
		sig, err := SignGatewayMgmtAuth(priv, &pb.GatewayMgmtAuthProof{
			GatewayId:      gwID,
			GatewayPubKey:  priv.Public().(ed25519.PublicKey),
			ServerNonce:    chal.ServerNonce,
			ClientNonce:    cliNonce,
			AuthUnixMs:     authMs,
			Capabilities:   requiredModernGatewayCapabilities,
			GatewayChannel: ch,
			GatewayVersion: "0.4.1",
		})
		if err != nil {
			t.Fatal(err)
		}
		authBytes, _ := proto.Marshal(&pb.GatewayMgmtAuth{Signature: sig, AuthUnixMs: authMs})
		welPkt, followups, err := ctrl.HandleGatewayMgmtAuthPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtAuth,
			SrcIP: []byte{0, 0, 0, 2}, DstIP: []byte{0, 0, 0, 1}, Payload: authBytes,
		}, state, func(p *protocol.Packet) error {
			*sink = append(*sink, p)
			return nil
		})
		if err != nil {
			t.Fatalf("HandleGatewayMgmtAuthPacket %s: %v", gwID, err)
		}
		var wel pb.GatewayMgmtWelcome
		if err := proto.Unmarshal(welPkt.Payload, &wel); err != nil {
			t.Fatal(err)
		}
		return &wel, followups
	}

	wel1, _ := runMgmtHandshake("gw-1", gw1Priv, gw1Ch, gw1State, 0, &pushedToGW1)
	if !wel1.Ok || len(wel1.SignedGatewayAuth) == 0 {
		t.Fatalf("expected gw-1 welcome ok with signed_gateway_auth, got %+v", wel1)
	}
	var pushedToGW2 []*protocol.Packet
	gw2State := &GatewayMgmtConnState{StreamKey: "stream-gw2"}
	wel2, _ := runMgmtHandshake("gw-2", gw2Priv, gw2Ch, gw2State, 0, &pushedToGW2)
	if !wel2.Ok {
		t.Fatalf("expected gw-2 welcome ok, got %+v", wel2)
	}

	// Publish initial manifest (drop un-bound dev-1 and dev-4 first from authority? No: bind dev-4? Wait: test rebind of 10.26.0.3 -> dev-4!).
	// Remove dev-1 from UM so manifest publish only needs bound members (dev-2, dev-3) before rebind.
	_, _ = ctrl.UMDeleteAuthedDevice("u-1b", "sales.ms.net", "dev-1")
	// Bind dev-4 temporarily? No, ExecuteFixedVIPRebind requires dev-4 not bound yet.
	// Publish manifest after rebinding 10.26.0.3 from dev-2 -> dev-4, AND verify authority mode + v2 ticket gating!
	rebindOp, err := ctrl.RebindFixedVIP(
		ctx,
		"sales.ms.net",
		"10.26.0.3",
		"dev-4",
		hex.EncodeToString(devKeys[3].Public().(ed25519.PublicKey)),
		2*time.Hour,
	)
	if err != nil {
		t.Fatalf("RebindFixedVIP: %v", err)
	}
	if rebindOp.Status != "pending" || rebindOp.RevocationSeq == 0 {
		t.Fatalf("expected pending rebind with revocation_seq > 0, got %+v", rebindOp)
	}
	// Remove old dev-2 from UM and publish manifest, then enable authority mode with legacy tickets disabled.
	_, _ = ctrl.UMDeleteAuthedDevice("u-1b", "sales.ms.net", "dev-2")
	if _, err := ctrl.PublishShadowManifest(ctx, "sales.ms.net", false); err != nil {
		t.Fatalf("PublishShadowManifest: %v", err)
	}
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, "sales.ms.net", true, false); err != nil {
		t.Fatalf("SetNetworkAuthorityMode: %v", err)
	}

	// Before ANY gateway confirms rebindOp.RevocationSeq, dev-4 must get ZERO gateway grants!
	clientCaps := []string{GatewayTicketV2Capability, ManifestAuthorityCapability, ManifestShadowCapability}
	grantsBeforeAck, _ := ctrl.buildGatewayAccessGrantsForExistingClient("sales.ms.net", vip2, "dev-4", clientCaps)
	if len(grantsBeforeAck) != 0 {
		t.Fatalf("expected 0 grants before gateway revocation ack, got %d", len(grantsBeforeAck))
	}

	// Old legacy GatewayReportRequest MUST be explicitly rejected and NEVER confirm revocation.
	repReq := &pb.GatewayReportRequest{
		GatewayId:      "gw-1",
		Capabilities:   []string{GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability},
		ReportUnixMs:   time.Now().UnixMilli(),
		Nonce:          bytes.Repeat([]byte{0x42}, 16),
		GatewayChannel: gw1Ch,
	}
	repPayload, _ := proto.Marshal(repReq)
	repAckPkt, err := ctrl.HandleGatewayReportPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRetiredGatewayReportRequest,
		SrcIP: []byte{0, 0, 0, 2}, DstIP: []byte{0, 0, 0, 1}, Payload: repPayload,
	})
	if err != nil {
		t.Fatalf("legacy HandleGatewayReportPacket failed: %v", err)
	}
	var repAck pb.GatewayReportAck
	if err := proto.Unmarshal(repAckPkt.Payload, &repAck); err != nil || repAck.Ok || !strings.Contains(repAck.Reason, "legacy_gateway_report_retired") {
		t.Fatalf("expected legacy_gateway_report_retired ack, got ok=%v reason=%q err=%v", repAck.Ok, repAck.Reason, err)
	}
	grantsAfterLegacyReport, _ := ctrl.buildGatewayAccessGrantsForExistingClient("sales.ms.net", vip2, "dev-4", clientCaps)
	if len(grantsAfterLegacyReport) != 0 {
		t.Fatalf("legacy report must NOT confirm revocation; expected 0 grants, got %d", len(grantsAfterLegacyReport))
	}

	// Now gw-1 sends GatewayMgmtRevocationAck for rebindOp.RevocationSeq; gw-2 does NOT.
	idBytes, _ := decodeInstanceUUIDBytes(instID)
	ackBytes, _ := proto.Marshal(&pb.GatewayMgmtRevocationAck{
		GatewayId:   "gw-1",
		AckedSeq:    rebindOp.RevocationSeq,
		BaselineSeq: 1,
		AppliedOk:   true,
		InstanceCursors: []*pb.GatewayRevocationCursor{{
			Issuer:            "phase1b-pg",
			NetworkInstanceId: idBytes,
			AckedSeq:          rebindOp.RevocationSeq,
		}},
	})
	if err := ctrl.HandleGatewayMgmtRevocationAckPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtRevocationAck,
		SrcIP: []byte{0, 0, 0, 2}, DstIP: []byte{0, 0, 0, 1}, Payload: ackBytes,
	}, gw1State); err != nil {
		t.Fatalf("HandleGatewayMgmtRevocationAckPacket: %v", err)
	}

	grantsAfterGW1Ack, _ := ctrl.buildGatewayAccessGrantsForExistingClient("sales.ms.net", vip2, "dev-4", clientCaps)
	if len(grantsAfterGW1Ack) != 1 || grantsAfterGW1Ack[0].GatewayId != "gw-1" {
		t.Fatalf("expected ONLY confirmed gw-1 in dev-4 grants, got %+v", grantsAfterGW1Ack)
	}
	// Verify issued ticket is Ed25519 v2 with binding_revision == rebindOp.TargetBindingRevision!
	claims, err := VerifyGatewayTicketV2(
		grantsAfterGW1Ack[0].Ticket,
		map[string]ed25519.PublicKey{"tkt-k1": ticketPriv.Public().(ed25519.PublicKey)},
		time.Now().UnixMilli(),
	)
	if err != nil {
		t.Fatalf("VerifyGatewayTicketV2 on issued grant: %v", err)
	}
	if claims.BindingRevision != rebindOp.TargetBindingRevision || claims.DeviceId != "dev-4" {
		t.Fatalf("unexpected v2 ticket claims: %+v", claims)
	}

	// Test cursor gap -> full baseline sync on gw-2 reconnect after retention floor advances.
	if err := ctrl.SetRevocationRetentionFloor(ctx, rebindOp.RevocationSeq+5); err != nil {
		t.Fatalf("SetRevocationRetentionFloor: %v", err)
	}
	ctrl.CloseGatewayMgmtStream(gw2State)
	gw2ReconnectState := &GatewayMgmtConnState{StreamKey: "stream-gw2-reconnect"}
	wel2Reconnect, followups := runMgmtHandshake("gw-2", gw2Priv, gw2Ch, gw2ReconnectState, 0, &pushedToGW2)
	if !wel2Reconnect.Ok {
		t.Fatalf("expected gw-2 reconnect welcome ok, got %+v", wel2Reconnect)
	}
	if len(followups) != 1 || followups[0].AppProto != protocol.AppProtoGatewayMgmtRevocationBatch {
		t.Fatalf("expected 1 full-baseline revocation batch on cursor gap reconnect, got %d", len(followups))
	}
	var batch pb.GatewayMgmtRevocationBatch
	if err := proto.Unmarshal(followups[0].Payload, &batch); err != nil {
		t.Fatal(err)
	}
	if !batch.FullBaseline || len(batch.Records) == 0 {
		t.Fatalf("expected full_baseline=true with active records, got full=%v records=%d", batch.FullBaseline, len(batch.Records))
	}
	_ = netip.Addr{}
}

func TestPhase1BAuthorityLookupFailureFailsClosedPostgres(t *testing.T) {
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

	manifestPriv := deterministicKey(0x01)
	ticketPriv := deterministicKey(0x11)
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "phase1b-failclosed")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-k1")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(ticketPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))

	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		DefaultGatewayID:    "legacy-gw",
		GatewayTicketSecret: "legacy-shared-secret",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}
	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	legacyCh := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://legacy-gw.local:29900"}
	ctrl.ApproveGatewayNode("legacy-gw", "legacy-gw.local:29900")
	ctrl.RegisterGatewayNodeWithTransportVersion("legacy-gw", "0.4.0", []string{"quic_stream_relay_v1"}, []*pb.GatewayChannel{legacyCh})

	// 1. Network with no instance row (sql.ErrNoRows) gets ZERO grants in P5-03 (legacy HMAC tickets retired).
	authCtx := ctrl.loadGatewayGrantAuthorityContext("sales.ms.net", "dev-1", time.Now())
	if authCtx.lookupErr != nil || authCtx.authorityEnabled {
		t.Fatalf("expected unprovisioned network to have no authority context without error, got %+v", authCtx)
	}
	if grants, _, _ := ctrl.buildGatewayAccessGrantsLocked("sales.ms.net", 0x0a1a0002, "dev-1", gatewayGrantBuildOptions{}); len(grants) != 0 {
		t.Fatalf("expected 0 grants for unprovisioned network (legacy HMAC tickets retired), got %d", len(grants))
	}

	// 2. Simulate DB outage by closing the pool -> MUST fail closed (no grant).
	if err := db.DB().Close(); err != nil {
		t.Fatal(err)
	}
	errCtx := ctrl.loadGatewayGrantAuthorityContext("sales.ms.net", "dev-1", time.Now())
	if errCtx.lookupErr == nil || errCtx.authorityEnabled {
		t.Fatalf("expected DB failure to fail closed with lookupErr!=nil, got %+v", errCtx)
	}
	if grants, _, _ := ctrl.buildGatewayAccessGrantsLocked("sales.ms.net", 0x0a1a0002, "dev-1", gatewayGrantBuildOptions{retainExisting: true}); len(grants) != 0 {
		t.Fatalf("expected 0 grants on DB lookup failure even with retainExisting=true, got %+v", grants)
	}
}

func TestPhase1BRebindLookupFailureFailsClosedPostgres(t *testing.T) {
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

	manifestPriv := deterministicKey(0x01)
	ticketPriv := deterministicKey(0x11)
	authPriv := deterministicKey(0x22)
	revPriv := deterministicKey(0x33)
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "phase1b-rebind-fail")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "sales.ms.net")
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

	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		DefaultGatewayID:    "gw-1",
		GatewayTicketSecret: "legacy-shared-secret",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}
	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, "sales.ms.net", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetNetworkAuthorityMode(ctx, "phase1b-rebind-fail", "sales.ms.net", true, false); err != nil {
		t.Fatal(err)
	}
	gw1Priv := deterministicKey(0x41)
	gw1Ch := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://gw1.local:29900"}
	ctrl.ApproveGatewayNode("gw-1", "gw1.local:29900")
	ctrl.RegisterGatewayNodeWithIdentity("gw-1", "gw1.local:29900", "0.4.1", []string{
		"quic_stream_relay_v1", GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability,
	}, []*pb.GatewayChannel{gw1Ch}, gw1Priv.Public().(ed25519.PublicKey), 1)

	devPub := deterministicKey(0x51).Public().(ed25519.PublicKey)
	instID, err := db.ActiveNetworkInstanceID(ctx, "phase1b-rebind-fail", "sales.ms.net")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RecordShadowBinding(ctx, "phase1b-rebind-fail", instID, "dev-1", netip.MustParseAddr("10.26.0.2"), devPub, time.Now().Add(time.Hour), 1); err != nil {
		t.Fatal(err)
	}

	// Break ONLY the rebind table so authority state + member binding succeed while rebind lookup fails.
	if _, err := db.DB().ExecContext(ctx, `ALTER TABLE um_vip_rebind_operations RENAME TO um_vip_rebind_operations_hidden`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.DB().ExecContext(context.Background(), `ALTER TABLE um_vip_rebind_operations_hidden RENAME TO um_vip_rebind_operations`)
	})

	errCtx := ctrl.loadGatewayGrantAuthorityContext("sales.ms.net", "dev-1", time.Now())
	if errCtx.lookupErr == nil {
		t.Fatalf("expected rebind lookup error to fail closed, got %+v", errCtx)
	}
	clientCaps := []string{GatewayTicketV2Capability, ManifestAuthorityCapability}
	if grants, _, _ := ctrl.buildGatewayAccessGrantsLocked("sales.ms.net", 0x0a1a0002, "dev-1", gatewayGrantBuildOptions{
		clientCapabilities: clientCaps,
		retainExisting:     true,
	}); len(grants) != 0 {
		t.Fatalf("expected 0 grants when rebind lookup fails, got %+v", grants)
	}
}

func TestP503RetainsApprovedV2GatewayGrantAcrossLeaseExpiryUntilDelisted(t *testing.T) {
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))
	cfg := &config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Netmask:          "255.255.255.0",
		DefaultDomain:    "ms.net",
		DefaultGatewayID: "gw-1",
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
		t.Fatal(err)
	}
	gw1Priv := deterministicKey(0x71)
	gw2Priv := deterministicKey(0x72)
	gw1Ch := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://gw1.local:29900"}
	gw2Ch := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://gw2.local:29900"}
	gwCaps := []string{"quic_stream_relay_v1", GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability}
	ctrl.ApproveGatewayNode("gw-1", "gw1.local:29900")
	ctrl.ApproveGatewayNode("gw-2", "gw2.local:29900")
	ctrl.RegisterGatewayNodeWithIdentity("gw-1", "gw1.local:29900", "0.4.1", gwCaps, []*pb.GatewayChannel{gw1Ch}, gw1Priv.Public().(ed25519.PublicKey), 1)
	ctrl.RegisterGatewayNodeWithIdentity("gw-2", "gw2.local:29900", "0.4.1", gwCaps, []*pb.GatewayChannel{gw2Ch}, gw2Priv.Public().(ed25519.PublicKey), 1)

	now := time.Now()
	const ticketMode = "v2:3"

	ctrl.gatewayMu.Lock()
	node2 := ctrl.gatewayNodes["gw-2"]
	cacheKey := gatewayGrantCacheKey("sales.ms.net", 0x0a1a0002, "dev-1", "gw-2") + "|" + ticketMode
	ctrl.gatewayGrantCache[cacheKey] = cachedGatewayGrant{
		gatewayID:       "gw-2",
		nodeFingerprint: gatewayGrantNodeFingerprint(node2) + "|" + ticketMode,
		expireUnixMs:    now.Add(5 * time.Minute).UnixMilli(),
		grant: &pb.GatewayAccessGrant{
			GatewayId:          "gw-2",
			TicketExpireUnixMs: now.Add(5 * time.Minute).UnixMilli(),
			HardExpireUnixMs:   now.Add(5 * time.Minute).UnixMilli(),
			GatewayChannel:     cloneGatewayChannel(gw2Ch),
		},
	}
	// Expire gw-2's report lease while keeping it approved.
	node2.UpdatedAt = now.Add(-gatewayNodeLease - time.Minute)
	ctrl.gatewayNodes["gw-2"] = node2
	alive := ctrl.approvedAliveGatewayNodesLocked(now)
	if len(alive) != 1 || alive[0].GatewayID != "gw-1" {
		ctrl.gatewayMu.Unlock()
		t.Fatalf("expected only gw-1 alive after lease expiry, got %+v", alive)
	}
	retained := ctrl.retainedGatewayAccessGrantsLocked("sales.ms.net", 0x0a1a0002, "dev-1", ticketMode, alive, 9, now)
	if len(retained) != 1 || retained[0].GetGatewayId() != "gw-2" || retained[0].GetPolicyRev() != 9 {
		ctrl.gatewayMu.Unlock()
		t.Fatalf("expected gw-2 V2 grant to be retained across report lease expiry, got %+v", retained)
	}
	// Different binding revision MUST NOT retain old cached grant.
	wrongBinding := ctrl.retainedGatewayAccessGrantsLocked("sales.ms.net", 0x0a1a0002, "dev-1", "v2:4", alive, 9, now)
	ctrl.gatewayMu.Unlock()
	if len(wrongBinding) != 0 {
		t.Fatalf("expected 0 retained grants for newer binding revision, got %+v", wrongBinding)
	}

	// Delisting gw-2 MUST immediately stop retaining it.
	if err := ctrl.DelistGatewayNodeByID("gw-2"); err != nil {
		t.Fatalf("DelistGatewayNodeByID: %v", err)
	}
	ctrl.gatewayMu.Lock()
	afterDelist := ctrl.retainedGatewayAccessGrantsLocked("sales.ms.net", 0x0a1a0002, "dev-1", ticketMode, alive, 10, now)
	ctrl.gatewayMu.Unlock()
	if len(afterDelist) != 0 {
		t.Fatalf("expected 0 retained grants after delisting gw-2, got %+v", afterDelist)
	}
}

func TestRestoredChannelsFromAuthorizationPreservesTransportKinds(t *testing.T) {
	udpKey := make([]byte, 32)
	udpKey[0] = 0x55
	origUDP := &pb.GatewayChannel{
		Kind:         pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP,
		Addr:         "udp://gateway2.middlescale.net:29901",
		UdpPublicKey: udpKey,
		UdpKeyId:     "k-udp-1",
	}
	udpCh := restoredChannelsFromAuthorization(store.GatewayAuthorizationRecord{
		GatewayID:    "gw-udp",
		Endpoint:     primaryGatewayEndpoint([]*pb.GatewayChannel{origUDP}),
		UDPPublicKey: udpKey,
		UDPKeyID:     "k-udp-1",
		Capabilities: []string{capabilityGatewayUDPV2},
		Channels:     persistedChannelsFromProto([]*pb.GatewayChannel{origUDP}),
		Approved:     true,
	})
	if len(udpCh) != 1 || udpCh[0].GetKind() != pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP || udpCh[0].GetAddr() != "udp://gateway2.middlescale.net:29901" || udpCh[0].GetUdpKeyId() != "k-udp-1" {
		t.Fatalf("unexpected restored UDP channel: %+v", udpCh)
	}

	// Real database rows store primaryGatewayEndpoint() ("gw.example.com:443"),
	// which strips https:// and the /gateway path. Persisted Channels must still
	// restore the full HTTPS transport, path, and ServerName across Control restarts
	// (rather than mis-restoring the gateway as QUIC).
	origHTTPS := &pb.GatewayChannel{
		Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS,
		Addr:       "https://gw.example.com:443/gateway",
		ServerName: "edge-sni.example.com",
	}
	simplifiedEndpoint := primaryGatewayEndpoint([]*pb.GatewayChannel{origHTTPS})
	if simplifiedEndpoint != "gw.example.com:443" {
		t.Fatalf("expected simplified endpoint gw.example.com:443, got %q", simplifiedEndpoint)
	}
	persistedHTTPS := persistedChannelsFromProto([]*pb.GatewayChannel{origHTTPS})
	httpsCh := restoredChannelsFromAuthorization(store.GatewayAuthorizationRecord{
		GatewayID: "gw-https",
		Endpoint:  simplifiedEndpoint,
		Channels:  persistedHTTPS,
		Approved:  true,
	})
	if len(httpsCh) != 1 ||
		httpsCh[0].GetKind() != pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS ||
		httpsCh[0].GetAddr() != "https://gw.example.com:443/gateway" ||
		httpsCh[0].GetServerName() != "edge-sni.example.com" {
		t.Fatalf("unexpected restored HTTPS channel from simplified DB endpoint: %+v", httpsCh)
	}

	// Simulate Control restart hydrating the restored HTTPS GatewayNodeInfo with
	// UpdatedAt == zero (not yet reconnected) and verify V2 grant issuance retains
	// the exact HTTPS channel instead of falling back to QUIC.
	ticketPriv := deterministicKey(0x61)
	gwPriv := deterministicKey(0x62)
	devPriv := deterministicKey(0x63)
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "control.test")
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tk-1")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(ticketPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))

	ctrl, err := NewController(&config.Config{
		Gateway:       net.ParseIP("10.26.0.1"),
		Netmask:       "255.255.255.0",
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Stop()

	now := time.Now()
	restoredNode := GatewayNodeInfo{
		GatewayID:     "gw-https",
		Endpoint:      simplifiedEndpoint,
		Capabilities:  []string{"https_tunnel_relay_v1", GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability},
		Channels:      httpsCh,
		GatewayPubKey: gwPriv.Public().(ed25519.PublicKey),
		AuthSeq:       1,
		UpdatedAt:     time.Time{}, // restored from DB after restart, mgmt stream not yet reconnected
	}
	authCtx := gatewayGrantAuthorityContext{
		authorityEnabled:       true,
		issuer:                 "control.test",
		instanceIDBytes:        bytes.Repeat([]byte{0x42}, 16),
		hasBinding:             true,
		bindingRevision:        1,
		bindingAuthorizedUntil: now.Add(time.Hour),
		devicePubKey:           devPriv.Public().(ed25519.PublicKey),
	}
	ctrl.gatewayMu.Lock()
	grant, _ := ctrl.gatewayAccessGrantForNodeLocked(
		"sales.ms.net",
		util.IpToUint32(net.ParseIP("10.26.0.2")),
		"dev-https-restart",
		restoredNode,
		1,
		now.Add(time.Hour).UnixMilli(),
		now.Add(30*time.Minute).UnixMilli(),
		3600,
		300,
		1,
		gatewayGrantBuildOptions{
			retainExisting:     true,
			clientCapabilities: []string{GatewayTicketV2Capability},
		},
		authCtx,
		now,
	)
	ctrl.gatewayMu.Unlock()
	if grant == nil {
		t.Fatalf("expected retained HTTPS gateway grant after restart, got nil")
	}
	gotCh := grant.GetGatewayChannel()
	if gotCh == nil ||
		gotCh.GetKind() != pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS ||
		gotCh.GetAddr() != "https://gw.example.com:443/gateway" ||
		gotCh.GetServerName() != "edge-sni.example.com" {
		t.Fatalf("expected retained grant to keep HTTPS channel, got %+v", gotCh)
	}
}

func TestGatewayHeartbeatDoesNotResurrectDelistedGateway(t *testing.T) {
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))
	ctrl, err := NewController(&config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Netmask:          "255.255.255.0",
		DefaultDomain:    "ms.net",
		DefaultGatewayID: "gw-default",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Stop()

	gwPriv := deterministicKey(0x81)
	gwPub := gwPriv.Public().(ed25519.PublicKey)
	ch := &pb.GatewayChannel{
		Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS,
		Addr:       "https://gw-hb.example.com:443/gateway",
		ServerName: "gw-hb.example.com",
	}
	caps := []string{"https_tunnel_relay_v1", GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability}
	endpoint := primaryGatewayEndpoint([]*pb.GatewayChannel{ch})
	ctrl.ApproveGatewayNode("gw-hb", endpoint)
	if !ctrl.registerApprovedGatewayNodeWithIdentity("gw-hb", endpoint, "1.0.0", caps, []*pb.GatewayChannel{ch}, gwPub, 1) {
		t.Fatalf("expected approved gateway registration to succeed")
	}

	// Simulate admin delist removing gw-hb from gatewayAllow/gatewayNodes.
	if err := ctrl.DelistGatewayNodeByID("gw-hb"); err != nil {
		t.Fatalf("DelistGatewayNodeByID: %v", err)
	}
	// Re-enlisting a revoked gateway_id must be rejected cleanly.
	if err := ctrl.ApproveGatewayNodeByID("gw-hb"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected ApproveGatewayNodeByID on revoked gateway to fail with revoked error, got %v", err)
	}

	// Direct guard: registerApprovedGatewayNodeWithIdentity must NOT re-add to gatewayAllow or gatewayNodes.
	if ctrl.registerApprovedGatewayNodeWithIdentity("gw-hb", endpoint, "1.0.0", caps, []*pb.GatewayChannel{ch}, gwPub, 1) {
		t.Fatalf("expected delisted gateway registration to be rejected")
	}
	ctrl.gatewayMu.RLock()
	_, inAllow := ctrl.gatewayAllow["gw-hb"]
	_, inNodes := ctrl.gatewayNodes["gw-hb"]
	ctrl.gatewayMu.RUnlock()
	if inAllow || inNodes {
		t.Fatalf("delisted gateway was resurrected in memory: allow=%v nodes=%v", inAllow, inNodes)
	}

	// Heartbeat on an existing stream for the delisted gateway must return Ok=false and keep it out of memory.
	hbPayload, err := proto.Marshal(&pb.GatewayMgmtHeartbeat{
		GatewayId:      "gw-hb",
		GatewayChannel: ch,
		Capabilities:   caps,
		GatewayVersion: "1.0.0",
	})
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	state := &GatewayMgmtConnState{
		StreamKey: "stream-hb-1",
		GatewayID: "gw-hb",
		Session: &gatewayMgmtSession{
			gatewayID:     "gw-hb",
			gatewayPubKey: gwPub,
		},
	}
	ackPkt, _, err := ctrl.HandleGatewayMgmtHeartbeatPacket(&protocol.Packet{
		Ver:      protocol.V3,
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoGatewayMgmtHeartbeat,
		SrcIP:    net.ParseIP("127.0.0.1"),
		DstIP:    net.ParseIP("127.0.0.1"),
		Payload:  hbPayload,
	}, state)
	if err != nil {
		t.Fatalf("HandleGatewayMgmtHeartbeatPacket: %v", err)
	}
	var ack pb.GatewayMgmtHeartbeatAck
	if err := proto.Unmarshal(ackPkt.Payload, &ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if ack.GetOk() {
		t.Fatalf("expected delisted gateway heartbeat to be rejected, got ok=true reason=%q", ack.GetReason())
	}
	ctrl.gatewayMu.RLock()
	_, inAllow = ctrl.gatewayAllow["gw-hb"]
	_, inNodes = ctrl.gatewayNodes["gw-hb"]
	ctrl.gatewayMu.RUnlock()
	if inAllow || inNodes {
		t.Fatalf("heartbeat resurrected delisted gateway in memory: allow=%v nodes=%v", inAllow, inNodes)
	}
}

func TestDelistGatewayNodeByIDFailsOnDBPersistenceErrorPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}

	manifestPriv := deterministicKey(0x21)
	ticketPriv := deterministicKey(0x22)
	gwAuthPriv := deterministicKey(0x23)
	revPriv := deterministicKey(0x24)
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "delist-persist-test")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-k1")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(ticketPriv.Seed()))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "gwa-k1")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(gwAuthPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "rev-k1")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(revPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))

	ctrl, err := NewController(&config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Netmask:          "255.255.255.0",
		DefaultDomain:    "ms.net",
		DefaultGatewayID: "gw-default",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Stop()

	gwPriv := deterministicKey(0x25)
	gwPub := gwPriv.Public().(ed25519.PublicKey)
	ch := &pb.GatewayChannel{
		Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS,
		Addr:       "https://gw-delist.example.com:443/gateway",
		ServerName: "gw-delist.example.com",
	}
	endpoint := primaryGatewayEndpoint([]*pb.GatewayChannel{ch})
	ctrl.ApproveGatewayNode("gw-delist-ok", endpoint)
	ctrl.ApproveGatewayNode("gw-delist-fail", "gw-fail.example.com:443")
	ctx := context.Background()
	for _, item := range []struct {
		id string
		ep string
	}{
		{"gw-delist-ok", endpoint},
		{"gw-delist-fail", "gw-fail.example.com:443"},
	} {
		if _, err := db.UpsertGatewayAuthorization(ctx, store.GatewayAuthorizationRecord{
			Issuer:        "delist-persist-test",
			GatewayID:     item.id,
			Endpoint:      item.ep,
			GatewayPubKey: gwPub,
			Capabilities:  []string{"https_tunnel_relay_v1"},
			AuthSeq:       1,
			Approved:      true,
		}); err != nil {
			t.Fatalf("seed %s: %v", item.id, err)
		}
	}

	// 1. Healthy DB delist must persist approved=false and revoked_at!=nil.
	if err := ctrl.DelistGatewayNodeByID("gw-delist-ok"); err != nil {
		t.Fatalf("DelistGatewayNodeByID(gw-delist-ok) failed: %v", err)
	}
	rec, err := db.GetGatewayAuthorization(ctx, "delist-persist-test", "gw-delist-ok")
	if err != nil {
		t.Fatalf("GetGatewayAuthorization: %v", err)
	}
	if rec.Approved || rec.RevokedAt == nil {
		t.Fatalf("expected DB row to be revoked, got approved=%v revoked_at=%v", rec.Approved, rec.RevokedAt)
	}
	// Re-enlisting a DB-revoked gateway must be rejected even if in-memory cache was cleared (e.g. after restart).
	ctrl.gatewayMu.Lock()
	delete(ctrl.gatewayRevoked, "gw-delist-ok")
	ctrl.gatewaySeen["gw-delist-ok"] = GatewayNodeInfo{GatewayID: "gw-delist-ok", Endpoint: endpoint}
	ctrl.gatewayMu.Unlock()
	if err := ctrl.ApproveGatewayNodeByID("gw-delist-ok"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected ApproveGatewayNodeByID on DB-revoked gateway to fail with revoked error, got %v", err)
	}

	// Simulate stale gateways.json retaining gw-delist-ok across Control restart:
	// startup reconciliation MUST scrub it using PostgreSQL revocation state.
	staleJSONPath := filepath.Join(t.TempDir(), "stale-gateways.json")
	if err := os.WriteFile(staleJSONPath, []byte(`{"approved":{"gw-delist-ok":"`+endpoint+`"}}`), 0o600); err != nil {
		t.Fatalf("write stale gateways.json: %v", err)
	}
	t.Setenv("GATEWAY_STORE_JSON_PATH", staleJSONPath)
	restarted, err := NewController(&config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Netmask:          "255.255.255.0",
		DefaultDomain:    "ms.net",
		DefaultGatewayID: "gw-default",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}, db.DB())
	if err != nil {
		t.Fatalf("NewController(restarted): %v", err)
	}
	defer restarted.Stop()
	restarted.gatewayMu.RLock()
	_, staleAllowed := restarted.gatewayAllow["gw-delist-ok"]
	_, staleRevoked := restarted.gatewayRevoked["gw-delist-ok"]
	restarted.gatewayMu.RUnlock()
	if staleAllowed || !staleRevoked {
		t.Fatalf("expected restart to reconcile DB revocation over stale gateways.json: allowed=%v revoked=%v", staleAllowed, staleRevoked)
	}
	if err := restarted.ApproveGatewayNodeByID("gw-delist-ok"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected restarted ApproveGatewayNodeByID on DB-revoked gateway to fail, got %v", err)
	}

	// Reconfiguring a previously revoked gateway as default_gateway_id MUST be rejected on startup.
	if _, err := NewController(&config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Netmask:          "255.255.255.0",
		DefaultDomain:    "ms.net",
		DefaultGatewayID: "gw-delist-ok",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}, db.DB()); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected startup with revoked default_gateway_id to fail, got %v", err)
	}

	// 1b. Delisting a gateway that has never connected yet must write a revoked
	// tombstone in DB so racing first-time auth cannot insert approved=true.
	ctrl.ApproveGatewayNode("gw-never-authed", "never.example.com:443")
	if err := ctrl.DelistGatewayNodeByID("gw-never-authed"); err != nil {
		t.Fatalf("DelistGatewayNodeByID(gw-never-authed) failed: %v", err)
	}
	tombstone, err := db.GetGatewayAuthorization(ctx, "delist-persist-test", "gw-never-authed")
	if err != nil {
		t.Fatalf("GetGatewayAuthorization(gw-never-authed): %v", err)
	}
	if tombstone.Approved || tombstone.RevokedAt == nil {
		t.Fatalf("expected revoked tombstone for never-authed gateway, got %+v", tombstone)
	}
	inserted, err := db.InsertGatewayAuthorizationIfAbsent(ctx, store.GatewayAuthorizationRecord{
		Issuer:        "delist-persist-test",
		GatewayID:     "gw-never-authed",
		Endpoint:      "never.example.com:443",
		GatewayPubKey: gwPub,
		Capabilities:  []string{"https_tunnel_relay_v1"},
		AuthSeq:       1,
		Approved:      true,
	})
	if err != nil || inserted {
		t.Fatalf("racing first-time auth must be blocked by tombstone: inserted=%v err=%v", inserted, err)
	}

	// 2. Step-2 revocation table failure MUST roll back step-1 DB write AND fail delist.
	if _, err := db.DB().ExecContext(ctx, `ALTER TABLE um_revocations RENAME TO um_revocations_hidden`); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.DelistGatewayNodeByID("gw-delist-fail"); err == nil {
		t.Fatalf("expected DelistGatewayNodeByID to fail when um_revocations write fails, got nil")
	}
	if _, err := db.DB().ExecContext(ctx, `ALTER TABLE um_revocations_hidden RENAME TO um_revocations`); err != nil {
		t.Fatal(err)
	}
	rolledBack, err := db.GetGatewayAuthorization(ctx, "delist-persist-test", "gw-delist-fail")
	if err != nil {
		t.Fatalf("GetGatewayAuthorization(gw-delist-fail): %v", err)
	}
	if !rolledBack.Approved || rolledBack.RevokedAt != nil {
		t.Fatalf("expected transactional rollback to keep gw-delist-fail approved in DB, got %+v", rolledBack)
	}
	ctrl.gatewayMu.RLock()
	_, stillAllowed := ctrl.gatewayAllow["gw-delist-fail"]
	ctrl.gatewayMu.RUnlock()
	if !stillAllowed {
		t.Fatalf("expected memory gatewayAllow to stay consistent with rolled-back DB")
	}

	// 3. Full DB outage during delist MUST also return an error.
	if err := db.DB().Close(); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.DelistGatewayNodeByID("gw-delist-fail"); err == nil {
		t.Fatalf("expected DelistGatewayNodeByID to return error when DB is closed, got nil")
	}
}

func TestHandshakeAdvertisesManifestTrustRoots(t *testing.T) {
	manPriv := deterministicKey(0x91)
	manPub := manPriv.Public().(ed25519.PublicKey)
	extraPub := deterministicKey(0x92).Public().(ed25519.PublicKey)

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "control.example.test")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "man-k2")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manPriv.Seed()))
	t.Setenv("SDL_MANIFEST_SHADOW_TRUSTED_KEYS", "man-k1="+hex.EncodeToString(extraPub))
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(deterministicKey(0x94).Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", filepath.Join(t.TempDir(), "gateways.json"))

	ctrl, err := NewController(&config.Config{
		Gateway:       net.ParseIP("10.26.0.1"),
		Netmask:       "255.255.255.0",
		DefaultDomain: "ms.net",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Stop()
	reqPayload, err := proto.Marshal(&pb.HandshakeRequest{
		Version:      "1.0.0",
		Capabilities: []string{ManifestShadowCapability},
	})
	if err != nil {
		t.Fatalf("marshal HandshakeRequest: %v", err)
	}
	reqPkt := &protocol.Packet{
		Ver:      protocol.V3,
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoHandshakeRequest,
		SrcIP:    net.ParseIP("127.0.0.1"),
		DstIP:    net.ParseIP("127.0.0.1"),
		Payload:  reqPayload,
	}
	rspPkt, err := ctrl.HandleHandshakePacket(reqPkt)
	if err != nil {
		t.Fatalf("HandleHandshakePacket (no pg): %v", err)
	}
	var rspNoPG pb.HandshakeResponse
	if err := proto.Unmarshal(rspPkt.Payload, &rspNoPG); err != nil {
		t.Fatalf("unmarshal HandshakeResponse: %v", err)
	}
	if rspNoPG.GetManifestIssuer() != "" || len(rspNoPG.GetManifestPublicKeys()) != 0 {
		t.Fatalf("expected no manifest trust roots when pgStore is nil, got issuer=%q keys=%d", rspNoPG.GetManifestIssuer(), len(rspNoPG.GetManifestPublicKeys()))
	}

	ctrl.pgStore = &store.Store{}
	defer func() { ctrl.pgStore = nil }()
	rspPkt2, err := ctrl.HandleHandshakePacket(reqPkt)
	if err != nil {
		t.Fatalf("HandleHandshakePacket (pg enabled): %v", err)
	}
	var rsp pb.HandshakeResponse
	if err := proto.Unmarshal(rspPkt2.Payload, &rsp); err != nil {
		t.Fatalf("unmarshal HandshakeResponse: %v", err)
	}
	if rsp.GetManifestIssuer() != "control.example.test" {
		t.Fatalf("expected manifest_issuer=control.example.test, got %q", rsp.GetManifestIssuer())
	}
	keys := rsp.GetManifestPublicKeys()
	if len(keys) != 2 || keys[0].GetKeyId() != "man-k1" || keys[1].GetKeyId() != "man-k2" {
		t.Fatalf("expected sorted [man-k1, man-k2], got %+v", keys)
	}
	if !bytes.Equal(keys[0].GetPublicKey(), extraPub) || !bytes.Equal(keys[1].GetPublicKey(), manPub) {
		t.Fatalf("advertised public keys mismatch")
	}
}
