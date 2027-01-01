package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

func TestGatewayMgmtPriorityQueueRevocationBeforeHintsAndMinimalPayload(t *testing.T) {
	gate := make(chan struct{})
	var mu sync.Mutex
	var observed []protocol.AppProtocol
	var hintPayloads []*pb.GatewayMgmtManifestHint

	firstWriteStarted := make(chan struct{}, 1)
	var firstOnce sync.Once
	sess := newGatewayMgmtSession(
		"gw-prio-1",
		make([]byte, ed25519.PublicKeySize),
		[]string{GatewayMgmtStreamCapability, ManifestNotifyCapability},
		&pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "127.0.0.1:4443"},
		"dev",
		func(pkt *protocol.Packet) error {
			firstOnce.Do(func() {
				firstWriteStarted <- struct{}{}
				<-gate
			})
			mu.Lock()
			observed = append(observed, pkt.AppProto)
			if pkt.AppProto == protocol.AppProtoGatewayMgmtManifestHint {
				var msg pb.GatewayMgmtManifestHint
				if err := proto.Unmarshal(pkt.Payload, &msg); err == nil {
					hintPayloads = append(hintPayloads, &msg)
				}
			}
			mu.Unlock()
			return nil
		},
		time.Now(),
		false,
	)
	defer sess.close()

	instA := bytes.Repeat([]byte{0x11}, 16)
	instB := bytes.Repeat([]byte{0x22}, 16)

	// Trigger first write and hold it at the gate.
	sess.enqueueMinimalHint(&pb.GatewayManifestHint{
		Issuer: "issuer.test", NetworkInstanceId: instA, Revision: 1, IssuanceSeq: 1, PolicyEpoch: 1,
	})
	<-firstWriteStarted

	// While writer is busy, enqueue multiple hints for instB (should coalesce
	// component-wise max) AND a high-priority revocation batch.
	sess.enqueueMinimalHint(&pb.GatewayManifestHint{
		Issuer: "issuer.test", NetworkInstanceId: instB, Revision: 3, IssuanceSeq: 4, PolicyEpoch: 2,
	})
	sess.enqueueMinimalHint(&pb.GatewayManifestHint{
		Issuer: "issuer.test", NetworkInstanceId: instB, Revision: 2, IssuanceSeq: 9, PolicyEpoch: 5,
	})
	revPayload, _ := proto.Marshal(&pb.GatewayMgmtRevocationBatch{Issuer: "issuer.test", FromSeq: 1, ToSeq: 1})
	sess.enqueueHighPriority(protocol.AppProtoGatewayMgmtRevocationBatch, revPayload)

	close(gate)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(observed)
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(observed) != 3 {
		t.Fatalf("expected 3 writes (first hint + revocation + coalesced hint), got %d: %v", len(observed), observed)
	}
	if observed[1] != protocol.AppProtoGatewayMgmtRevocationBatch {
		t.Fatalf("expected revocation batch strictly before queued hint, got order %v", observed)
	}
	if len(hintPayloads) != 2 {
		t.Fatalf("expected 2 hint messages, got %d", len(hintPayloads))
	}
	// Verify minimal payload: field 1 (ManifestShadowHint with network_key) MUST be nil.
	for i, msg := range hintPayloads {
		if msg.GetHint() != nil {
			t.Fatalf("hint[%d] leaked legacy ManifestShadowHint (with network_key)", i)
		}
		if msg.GetMinimalHint() == nil {
			t.Fatalf("hint[%d] missing minimal_hint", i)
		}
	}
	coalesced := hintPayloads[1].GetMinimalHint()
	if coalesced.GetRevision() != 3 || coalesced.GetIssuanceSeq() != 4 || coalesced.GetPolicyEpoch() != 5 {
		t.Fatalf("unexpected component-wise coalesced hint: rev=%d seq=%d epoch=%d",
			coalesced.GetRevision(), coalesced.GetIssuanceSeq(), coalesced.GetPolicyEpoch())
	}
}

func TestOnDemandPolicyGateAutoDowngradeAndRollbackWakeup(t *testing.T) {
	ctrl := newTestController(t)
	defer ctrl.Stop()
	netKey := "ms.net"

	// Set up mock connected gateway supporting manifest_notify_v1.
	var gwMu sync.Mutex
	var gwHints []*pb.GatewayManifestHint
	gwSess := newGatewayMgmtSession(
		"gw-od-1",
		make([]byte, ed25519.PublicKeySize),
		[]string{GatewayMgmtStreamCapability, ManifestNotifyCapability},
		&pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "127.0.0.1:4443"},
		"dev",
		func(pkt *protocol.Packet) error {
			if pkt.AppProto == protocol.AppProtoGatewayMgmtManifestHint {
				var msg pb.GatewayMgmtManifestHint
				if err := proto.Unmarshal(pkt.Payload, &msg); err == nil && msg.GetMinimalHint() != nil {
					gwMu.Lock()
					gwHints = append(gwHints, msg.GetMinimalHint())
					gwMu.Unlock()
				}
			}
			return nil
		},
		time.Now(),
		false,
	)
	defer gwSess.close()
	ctrl.gatewayMgmt.mu.Lock()
	ctrl.gatewayMgmt.sessions["gw-od-1"] = gwSess
	ctrl.gatewayMgmt.mu.Unlock()

	// Seed cached manifest hint so BuildMinimalManifestHint has issuer + 16B instance ID.
	instID := bytes.Repeat([]byte{0x42}, 16)
	ctrl.manifestShadow.mu.Lock()
	ctrl.manifestShadow.enabled = true
	ctrl.manifestShadow.issuer = "issuer.test"
	ctrl.manifestShadow.allowAllNetworks = true
	ctrl.manifestShadow.mu.Unlock()
	ctrl.manifestShadow.setCachedHint(netKey, &pb.ManifestShadowHint{
		Issuer:            "issuer.test",
		NetworkKey:        netKey,
		NetworkInstanceId: instID,
		Revision:          7,
		IssuanceSeq:       12,
		AuthorityEnabled:  true,
	})

	// Enabling OnDemand before autonomous punch must be rejected.
	if _, err := ctrl.SetNetworkOnDemandControl(context.Background(), netKey, true, 0, 0, 0); err == nil {
		t.Fatal("expected error enabling ondemand before autonomous punch")
	}

	// Enable autonomous punch first, then OnDemand.
	if _, err := ctrl.SetNetworkAutonomousPunch(context.Background(), netKey, true); err != nil {
		t.Fatalf("SetNetworkAutonomousPunch: %v", err)
	}
	st, err := ctrl.SetNetworkOnDemandControl(context.Background(), netKey, true, 21600, 43200, 604800)
	if err != nil {
		t.Fatalf("SetNetworkOnDemandControl(true): %v", err)
	}
	if !st.OnDemandControlEnabled || !st.EffectiveOnDemandAllowed {
		t.Fatalf("expected effective ondemand enabled, got %+v", st)
	}
	epochAfterEnable := st.SyncPolicyEpoch

	// Register two full-capability clients (A and B).
	fullCaps := []string{
		"udp_endpoint_report_v1",
		"punch_coord_v1",
		"gateway_ticket_v1",
		PeerPunchCoordCapability,
		PeerManifestSyncCapability,
		OnDemandControlCapability,
	}
	respA := mustRegisterWithCaps(t, ctrl, "dev-od-a", "node-a", &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 10001}, fullCaps)
	if !respA.GetOndemandControlEffective() || respA.GetSyncPolicyEpoch() != epochAfterEnable {
		t.Fatalf("expected A effective=true epoch=%d, got effective=%t epoch=%d", epochAfterEnable, respA.GetOndemandControlEffective(), respA.GetSyncPolicyEpoch())
	}
	respB := mustRegisterWithCaps(t, ctrl, "dev-od-b", "node-b", &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 10002}, fullCaps)
	if !respB.GetOndemandControlEffective() {
		t.Fatal("expected B effective=true")
	}
	// When OnDemand is effective, normal peer check-in must suppress PushDeviceList broadcasts.
	pushes, err := ctrl.BuildPushDeviceListPacketsForPeerChangeInNetwork(netKey, respB.GetVirtualIp())
	if err != nil {
		t.Fatalf("BuildPushDeviceListPacketsForPeerChangeInNetwork: %v", err)
	}
	if len(pushes) != 0 {
		t.Fatalf("expected 0 PushDeviceList broadcasts under effective OnDemand, got %d", len(pushes))
	}

	// Legacy client C joins WITHOUT ondemand_control_v1 -> automatic downgrade + policy_epoch bump + Gateway wakeup hint!
	legacyCaps := []string{"udp_endpoint_report_v1", "punch_coord_v1", "gateway_ticket_v1"}
	respC := mustRegisterWithCaps(t, ctrl, "dev-od-c", "node-c", &net.UDPAddr{IP: net.ParseIP("198.51.100.3"), Port: 10003}, legacyCaps)
	if respC.GetOndemandControlEffective() {
		t.Fatal("expected legacy client join to auto-downgrade effective_ondemand_allowed to false")
	}
	if respC.GetSyncPolicyEpoch() <= epochAfterEnable {
		t.Fatalf("expected sync_policy_epoch to bump on auto-downgrade (was %d, got %d)", epochAfterEnable, respC.GetSyncPolicyEpoch())
	}
	downgradedEpoch := respC.GetSyncPolicyEpoch()

	// Now PushDeviceList broadcasts must be restored because effective_ondemand_allowed == false.
	pushesAfterDowngrade, err := ctrl.BuildPushDeviceListPacketsForPeerChangeInNetwork(netKey, respC.GetVirtualIp())
	if err != nil {
		t.Fatalf("BuildPushDeviceListPacketsForPeerChangeInNetwork after downgrade: %v", err)
	}
	if len(pushesAfterDowngrade) == 0 {
		t.Fatal("expected PushDeviceList broadcasts restored after auto-downgrade")
	}

	// Re-seed cached manifest hint after client auth mutations (which clear the
	// in-memory shadow hint cache in non-DB test mode).
	ctrl.manifestShadow.setCachedHint(netKey, &pb.ManifestShadowHint{
		Issuer:            "issuer.test",
		NetworkKey:        netKey,
		NetworkInstanceId: instID,
		Revision:          7,
		IssuanceSeq:       12,
		AuthorityEnabled:  true,
	})

	// Explicit rollback (disable-ondemand-control) increments sync_policy_epoch
	// WITHOUT modifying Manifest (revision=7, issuance_seq=12) and pushes a
	// Gateway wakeup hint.
	stRollback, err := ctrl.SetNetworkOnDemandControl(context.Background(), netKey, false, 0, 0, 0)
	if err != nil {
		t.Fatalf("SetNetworkOnDemandControl(false): %v", err)
	}
	if stRollback.OnDemandControlEnabled || stRollback.EffectiveOnDemandAllowed {
		t.Fatalf("expected disabled after rollback, got %+v", stRollback)
	}
	if stRollback.SyncPolicyEpoch <= downgradedEpoch {
		t.Fatalf("expected rollback to bump sync_policy_epoch past %d, got %d", downgradedEpoch, stRollback.SyncPolicyEpoch)
	}

	// Verify Gateway received wakeup hint carrying the rollback policy_epoch
	// while Manifest revision/issuance_seq remained unchanged (7, 12).
	deadline := time.Now().Add(2 * time.Second)
	var sawRollbackHint bool
	for time.Now().Before(deadline) {
		gwMu.Lock()
		for _, h := range gwHints {
			if h.GetPolicyEpoch() == stRollback.SyncPolicyEpoch && h.GetRevision() == 7 && h.GetIssuanceSeq() == 12 {
				sawRollbackHint = true
			}
		}
		gwMu.Unlock()
		if sawRollbackHint {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawRollbackHint {
		t.Fatalf("expected Gateway wakeup hint with policy_epoch=%d rev=7 seq=12", stRollback.SyncPolicyEpoch)
	}
}

func TestCoalescedHalfLifeRenewalAndReconnectHintBatchPostgres(t *testing.T) {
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

	issuer := "p4-half-life-" + hex.EncodeToString([]byte{byte(time.Now().UnixNano())})
	netKey := "p4half.ms.net"
	ctx := context.Background()

	_, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwAuthPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwRevPriv, _ := ed25519.GenerateKey(rand.Reader)
	devPub, _, _ := ed25519.GenerateKey(rand.Reader)
	gwPub, gwPriv, _ := ed25519.GenerateKey(rand.Reader)

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "true")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", netKey)
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "k-p4")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_MANIFEST_SHADOW_TTL_SECONDS", "2")
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "gw-auth-p4")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(gwAuthPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "gw-rev-p4")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(gwRevPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret-0123456789abcdef0123456789",
		Groups: map[string]config.GroupConfig{
			netKey: {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	ctrl, err := NewController(cfg, dbStore.DB())
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	// Provision instance and authorize 1 member.
	instID, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, netKey, "")
	if err != nil {
		t.Fatalf("ProvisionShadowNetworkInstance: %v", err)
	}
	ensureAuthed(t, ctrl, netKey, "dev-p4-1", devPub)
	if err := ctrl.RecordAdminShadowBinding(ctx, netKey, "dev-p4-1", "10.26.0.2", hex.EncodeToString(devPub)); err != nil {
		t.Fatalf("RecordAdminShadowBinding: %v", err)
	}

	// Wait until past half-life of the 2s TTL (1.15s), then fire 8 concurrent
	// EnsureManifestRenewedIfHalfLife calls -> must coalesce to ONE issuance_seq+1!
	before := ctrl.buildInstanceStatus(ctx, issuer, instID, netKey)
	if before.Revision != 1 || before.IssuanceSeq != 1 {
		t.Fatalf("expected initial rev=1 seq=1, got rev=%d seq=%d", before.Revision, before.IssuanceSeq)
	}
	time.Sleep(1150 * time.Millisecond)

	var wg sync.WaitGroup
	renewedCount := 0
	var countMu sync.Mutex
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			renewed, err := ctrl.EnsureManifestRenewedIfHalfLife(ctx, netKey)
			if err != nil {
				t.Errorf("EnsureManifestRenewedIfHalfLife: %v", err)
				return
			}
			if renewed {
				countMu.Lock()
				renewedCount++
				countMu.Unlock()
			}
		}()
	}
	wg.Wait()
	after := ctrl.buildInstanceStatus(ctx, issuer, instID, netKey)
	if renewedCount != 1 {
		t.Fatalf("expected exactly 1 coalesced renewal among 8 concurrent callers, got %d", renewedCount)
	}
	if after.Revision != 1 || after.IssuanceSeq != 2 {
		t.Fatalf("expected pure renewal rev=1 seq=2, got rev=%d seq=%d", after.Revision, after.IssuanceSeq)
	}

	// Test Gateway reconnect: seed a revocation so revocation sync is pending,
	// verify initial auth followups ONLY contain RevocationBatch (no HintBatch yet),
	// and AFTER GatewayMgmtRevocationAck the HintBatch is enqueued.
	ctrl.ApproveGatewayNode("gw-batch-1", "127.0.0.1:4443")
	if _, err := ctrl.PublishShadowManifest(ctx, netKey, false); err != nil {
		t.Fatalf("PublishShadowManifest after gateway approve: %v", err)
	}
	_, err = ctrl.RecordDeviceRevocation(ctx, netKey, "dev-revoked-0", make([]byte, 32), "10.26.0.99", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("RecordDeviceRevocation: %v", err)
	}

	state := &GatewayMgmtConnState{StreamKey: "test-stream-p4"}
	clientNonce := []byte("0123456789abcdef")
	gwCh := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://127.0.0.1:4443"}
	helloPayload, _ := proto.Marshal(&pb.GatewayMgmtHello{
		GatewayId:        "gw-batch-1",
		GatewayPubKey:    gwPub,
		Capabilities:     []string{GatewayMgmtStreamCapability, ManifestNotifyCapability},
		GatewayChannel:   gwCh,
		GatewayVersion:   "dev",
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
		GatewayId:      "gw-batch-1",
		GatewayPubKey:  gwPub,
		ServerNonce:    chal.GetServerNonce(),
		ClientNonce:    clientNonce,
		AuthUnixMs:     authNowMs,
		Capabilities:   []string{GatewayMgmtStreamCapability, ManifestNotifyCapability},
		GatewayChannel: gwCh,
		GatewayVersion: "dev",
	})
	if err != nil {
		t.Fatalf("SignGatewayMgmtAuth: %v", err)
	}
	authPayload, _ := proto.Marshal(&pb.GatewayMgmtAuth{Signature: sig, AuthUnixMs: authNowMs})
	var asyncMu sync.Mutex
	var asyncPkts []*protocol.Packet
	_, followups, err := ctrl.HandleGatewayMgmtAuthPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtAuth,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: authPayload,
	}, state, func(pkt *protocol.Packet) error {
		asyncMu.Lock()
		asyncPkts = append(asyncPkts, pkt)
		asyncMu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatalf("HandleGatewayMgmtAuthPacket: %v", err)
	}
	defer ctrl.CloseGatewayMgmtStream(state)

	if len(followups) != 1 || followups[0].AppProto != protocol.AppProtoGatewayMgmtRevocationBatch {
		t.Fatalf("expected ONLY RevocationBatch before RevocationAck, got %d followups", len(followups))
	}
	var revBatch pb.GatewayMgmtRevocationBatch
	_ = proto.Unmarshal(followups[0].Payload, &revBatch)

	// Send RevocationAck -> should now trigger GatewayMgmtManifestHintBatch!
	ackPayload, _ := proto.Marshal(&pb.GatewayMgmtRevocationAck{
		GatewayId:   "gw-batch-1",
		AckedSeq:    revBatch.GetToSeq(),
		BaselineSeq: revBatch.GetBaselineSeq(),
		AppliedOk:   true,
	})
	if err := ctrl.HandleGatewayMgmtRevocationAckPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtRevocationAck,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: ackPayload,
	}, state); err != nil {
		t.Fatalf("HandleGatewayMgmtRevocationAckPacket: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var sawBatch bool
	for time.Now().Before(deadline) {
		asyncMu.Lock()
		for _, p := range asyncPkts {
			if p.AppProto == protocol.AppProtoGatewayMgmtManifestHintBatch {
				var batch pb.GatewayMgmtManifestHintBatch
				if proto.Unmarshal(p.Payload, &batch) == nil && len(batch.GetHints()) > 0 {
					sawBatch = true
				}
			}
		}
		asyncMu.Unlock()
		if sawBatch {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawBatch {
		t.Fatal("expected GatewayMgmtManifestHintBatch after GatewayMgmtRevocationAck")
	}
}

func TestEvaluateEffectiveOnDemandPreservesHydratedDormantPlaceholder(t *testing.T) {
	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret-0123456789abcdef0123456789",
		Groups: map[string]config.GroupConfig{
			"sales.ms.net": {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctx := context.Background()
	if _, err := ctrl.SetNetworkAutonomousPunch(ctx, "sales.ms.net", true); err != nil {
		t.Fatalf("SetNetworkAutonomousPunch: %v", err)
	}
	if _, err := ctrl.SetNetworkOnDemandControl(ctx, "sales.ms.net", true, 0, 0, 0); err != nil {
		t.Fatalf("SetNetworkOnDemandControl: %v", err)
	}

	// Simulate RestorePersistentAddressPools hydrating an offline Dormant member
	// with persisted modern capabilities after a Control restart.
	netInfo := NewNetworkInfo("sales.ms.net", net.IPv4Mask(255, 255, 255, 0), net.IPv4(10, 26, 0, 1), nil)
	netInfo.UpsertClient(0x0a1a0002, ClientInfo{
		DeviceId:      "dev-dormant-modern",
		NetworkKey:    "sales.ms.net",
		AuthGroup:     "sales.ms.net",
		VirtualIp:     0x0a1a0002,
		Capabilities:  []string{PeerPunchCoordCapability, OnDemandControlCapability},
		ControlOnline: false,
	})
	ctrl.nc.VirtualNetwork.mutex.Lock()
	ctrl.nc.VirtualNetwork.data["sales.ms.net"] = netInfo
	ctrl.nc.VirtualNetwork.mutex.Unlock()

	effective, _, missing := ctrl.EvaluateEffectiveOnDemand("sales.ms.net")
	if !effective || len(missing) != 0 {
		t.Fatalf("expected hydrated dormant modern member to keep OnDemand effective, got effective=%v missing=%v", effective, missing)
	}
}

func TestBuildPushDeviceListNoRecursiveRWMutexDeadlock(t *testing.T) {
	cfg := &config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret-deadlock",
		Groups: map[string]config.GroupConfig{
			"sales.ms.net": {Gateway: net.IPv4(10, 26, 0, 1), Netmask: "255.255.255.0"},
		},
	}
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	ctrl, err := NewController(cfg, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctx := context.Background()
	if _, err := ctrl.SetNetworkAutonomousPunch(ctx, "sales.ms.net", true); err != nil {
		t.Fatalf("SetNetworkAutonomousPunch: %v", err)
	}
	if _, err := ctrl.SetNetworkOnDemandControl(ctx, "sales.ms.net", true, 0, 0, 0); err != nil {
		t.Fatalf("SetNetworkOnDemandControl: %v", err)
	}

	netInfo := NewNetworkInfo("sales.ms.net", net.IPv4Mask(255, 255, 255, 0), net.IPv4(10, 26, 0, 1), nil)
	netInfo.UpsertClient(0x0a1a0002, ClientInfo{
		DeviceId:      "dev-1",
		NetworkKey:    "sales.ms.net",
		AuthGroup:     "sales.ms.net",
		VirtualIp:     0x0a1a0002,
		Capabilities:  []string{PeerPunchCoordCapability, OnDemandControlCapability},
		ControlOnline: true,
	})
	netInfo.UpsertClient(0x0a1a0003, ClientInfo{
		DeviceId:      "dev-2",
		NetworkKey:    "sales.ms.net",
		AuthGroup:     "sales.ms.net",
		VirtualIp:     0x0a1a0003,
		Capabilities:  []string{PeerPunchCoordCapability, OnDemandControlCapability},
		ControlOnline: true,
	})
	ctrl.nc.VirtualNetwork.mutex.Lock()
	ctrl.nc.VirtualNetwork.data["sales.ms.net"] = netInfo
	ctrl.nc.VirtualNetwork.mutex.Unlock()

	done := make(chan struct{})
	stop := make(chan struct{})
	// Concurrent writer contending on VirtualNetwork.mutex.Lock(): any recursive
	// RLock inside BuildPushDeviceListPackets* or HandlePullDeviceListPacketInNetwork
	// deadlocks immediately here.
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				ctrl.nc.VirtualNetwork.mutex.Lock()
				ctrl.nc.VirtualNetwork.mutex.Unlock()
			}
		}
	}()

	errCh := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		pullPkt := &protocol.Packet{
			Ver:             protocol.V3,
			Proto:           protocol.ProtocolService,
			AppProto:        protocol.AppProtoPullDeviceList,
			SrcIP:           net.IPv4(10, 26, 0, 2),
			DstIP:           net.IPv4(0, 0, 0, 1),
			RouteNetworkKey: "sales.ms.net",
		}
		for i := 0; i < 200; i++ {
			if _, err := ctrl.BuildPushDeviceListPacketsForPeerChangeInNetwork("sales.ms.net", 0x0a1a0002); err != nil {
				errCh <- err
				return
			}
			if _, err := ctrl.BuildPushDeviceListPacketsForPeerChangeInNetworkWithOptions("sales.ms.net", 0x0a1a0002, true); err != nil {
				errCh <- err
				return
			}
			if _, err := ctrl.BuildPushDeviceListPacketsForGatewayChange(); err != nil {
				errCh <- err
				return
			}
			if _, err := ctrl.BuildPushDeviceListPacketsForNetwork("sales.ms.net"); err != nil {
				errCh <- err
				return
			}
			if _, err := ctrl.HandlePullDeviceListPacketInNetwork(pullPkt, "sales.ms.net"); err != nil {
				errCh <- err
				return
			}
		}
	}()

	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		close(stop)
		t.Fatal("deadlock detected: recursive VirtualNetwork.mutex RLock under concurrent writer contention")
	}
	close(stop)
	<-done
	select {
	case err := <-errCh:
		t.Fatalf("unexpected error: %v", err)
	default:
	}
}
