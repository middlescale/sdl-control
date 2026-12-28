package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

func TestHandshakeNegotiatesNoiseOnlyPeerCryptoV1(t *testing.T) {
	_, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "true")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "p5-hs-issuer")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "k-p5")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("UM_STORE_JSON_PATH", t.TempDir()+"/um.json")
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	ctrl, err := NewController(&config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              "ms.net",
		GatewayTicketSecret: "test-secret",
	}, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Stop()

	// Directly verify supportedHandshakeCapabilities whitelist includes noise_only_peer_crypto_v1.
	negotiated := negotiateHandshakeCapabilities(requiredModernClientCapabilities)
	if !hasCapability(negotiated, NoiseOnlyPeerCryptoCapability) {
		t.Fatalf("expected negotiateHandshakeCapabilities to preserve %q, got %v", NoiseOnlyPeerCryptoCapability, negotiated)
	}
	_ = ctrl
}

func TestPhase5P501LegacyAuditWindowsGapsTelemetryAndNoCircularityPostgres(t *testing.T) {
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
	t.Cleanup(func() { _ = dbStore.Close() })
	if err := dbStore.ApplyMigrations(); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	issuer := "p5-audit-" + hex.EncodeToString(rnd[:])
	netKey := "p5net-" + hex.EncodeToString(rnd[:3]) + ".ms.net"
	ctx := context.Background()
	t.Cleanup(func() { cleanupPhase5AuditTestRows(t, dbStore, issuer, netKey) })

	_, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwAuthPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwRevPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwTicketPriv, _ := ed25519.GenerateKey(rand.Reader)
	devPub, _, _ := ed25519.GenerateKey(rand.Reader)
	gwPub, _, _ := ed25519.GenerateKey(rand.Reader)

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "true")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "k-p5")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-p5")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(gwTicketPriv.Seed()))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "gw-auth-p5")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(gwAuthPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "gw-rev-p5")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(gwRevPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	t.Setenv("SDL_NEW_NETWORKS_MODERN_ONLY", "false")
	t.Setenv("SDL_RETIRE_LEGACY_GATEWAY_REPORT", "false")
	t.Setenv("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY", "false")

	ctrl, err := NewController(&config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              netKey,
		GatewayTicketSecret: "test-secret",
	}, dbStore.DB())
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Stop()

	// Injectable clock starting at baseNow.
	baseNow := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fakeNow := baseNow
	ctrl.legacyAudit.mu.Lock()
	ctrl.legacyAudit.nowFn = func() time.Time { return fakeNow }
	ctrl.legacyAudit.mu.Unlock()

	// Reset initial run started_at to baseNow for deterministic clock arithmetic.
	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_legacy_audit_runs SET started_at = $2, last_flushed_at = $2 WHERE issuer = $1
	`, issuer, baseNow); err != nil {
		t.Fatalf("seed run started_at: %v", err)
	}

	// Verify full HandleHandshakePacket with Postgres enabled echoes noise_only_peer_crypto_v1.
	hsReqBytes, _ := proto.Marshal(&pb.HandshakeRequest{
		Version:      "1.0.1",
		Capabilities: append([]string{}, requiredModernClientCapabilities...),
	})
	hsRespPkt, err := ctrl.HandleHandshakePacket(&protocol.Packet{
		Ver:      protocol.V3,
		Proto:    protocol.ProtocolService,
		AppProto: protocol.AppProtoHandshakeRequest,
		SrcIP:    net.IPv4(0, 0, 0, 2),
		DstIP:    net.IPv4(10, 26, 0, 1),
		Payload:  hsReqBytes,
	})
	if err != nil {
		t.Fatalf("HandleHandshakePacket: %v", err)
	}
	var hsResp pb.HandshakeResponse
	if err := proto.Unmarshal(hsRespPkt.Payload, &hsResp); err != nil {
		t.Fatalf("unmarshal HandshakeResponse: %v", err)
	}
	if !hasCapability(hsResp.GetCapabilities(), NoiseOnlyPeerCryptoCapability) {
		t.Fatalf("expected HandshakeResponse to echo %q, got %v", NoiseOnlyPeerCryptoCapability, hsResp.GetCapabilities())
	}

	// Provision network, seed member & certified device, publish manifest, enable 1B authority + autonomous punch.
	instID, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, netKey, "")
	if err != nil {
		t.Fatalf("ProvisionShadowNetworkInstance: %v", err)
	}
	user, err := ctrl.UMCreateUserWithID("u-p5-1", netKey, netKey)
	if err != nil {
		t.Fatalf("UMCreateUserWithID: %v", err)
	}
	tkt, err := ctrl.UMIssueDeviceTicket(user.UserID, netKey, 5*time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket: %v", err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, netKey, "dev-1", tkt.Ticket, devPub); err != nil {
		t.Fatalf("UMAuthDevice: %v", err)
	}
	if _, err := dbStore.DB().ExecContext(ctx, `
		INSERT INTO um_network_members (
			issuer, network_instance_id, device_id, device_pub_key, virtual_ip,
			binding_revision, authorized_until, last_capabilities, last_checkin_at
		) VALUES ($1, $2, 'dev-1', $3, '10.26.0.2', 1, $4, $5, $6)
	`, issuer, instID, devPub, baseNow.Add(60*24*time.Hour),
		"manifest_shadow_v1,manifest_authority_v1,gateway_ticket_v2,offline_cold_start_v1,peer_handshake_noise_xx_v1,hrw_rendezvous_v1,peer_punch_coord_v1,peer_manifest_sync_v1,ondemand_control_v1",
		baseNow,
	); err != nil {
		t.Fatalf("seed um_network_members: %v", err)
	}
	if _, err := ctrl.PublishShadowManifest(ctx, netKey, false); err != nil {
		t.Fatalf("PublishShadowManifest: %v", err)
	}
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, netKey, true, false); err != nil {
		t.Fatalf("SetNetworkAuthorityMode: %v", err)
	}
	if _, err := ctrl.SetNetworkAutonomousPunch(ctx, netKey, true); err != nil {
		t.Fatalf("SetNetworkAutonomousPunch: %v", err)
	}

	// Seed an approved gateway in um_gateway_authorizations + live mgmt session.
	gwID := "gw-p5-1"
	gwCaps := []string{
		GatewayMgmtStreamCapability,
		GatewayInstanceIsolationCapability,
		GatewayOfflineAuthCapability,
		ManifestNotifyCapability,
	}
	if _, err := dbStore.DB().ExecContext(ctx, `
		INSERT INTO um_gateway_authorizations (
			issuer, gateway_id, endpoint, gateway_pub_key, capabilities, auth_seq, approved
		) VALUES ($1, $2, '127.0.0.1:4443', $3, $4::jsonb, 1, TRUE)
	`, issuer, gwID, gwPub, `["gateway_mgmt_stream_v1","gateway_instance_isolation_v1","gateway_offline_auth_v1","manifest_notify_v1"]`); err != nil {
		t.Fatalf("seed um_gateway_authorizations: %v", err)
	}
	ctrl.ApproveGatewayNode(gwID, "127.0.0.1:4443")
	gwSess := newGatewayMgmtSession(
		gwID,
		gwPub,
		gwCaps,
		&pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://127.0.0.1:4443"},
		"1.0.1",
		func(*protocol.Packet) error { return nil },
		baseNow,
		false,
	)
	defer gwSess.close()
	ctrl.gatewayMgmt.mu.Lock()
	ctrl.gatewayMgmt.sessions[gwID] = gwSess
	ctrl.gatewayMgmt.mu.Unlock()

	sendGwHB := func(runID string, acc, rej uint64, active uint32, final bool) *pb.GatewayMgmtHeartbeatAck {
		t.Helper()
		payload, _ := proto.Marshal(&pb.GatewayMgmtHeartbeat{
			GatewayId:                      gwID,
			ReportUnixMs:                   fakeNow.UnixMilli(),
			Capabilities:                   gwCaps,
			GatewayChannel:                 &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://127.0.0.1:4443"},
			GatewayVersion:                 "1.0.1",
			AckedRevocationSeq:             0,
			ActiveSessions:                 active,
			GatewayRunId:                   runID,
			LegacyHmacTicketsAcceptedTotal: acc,
			LegacyHmacTicketsRejectedTotal: rej,
			LegacyScopeActiveSessions:      active,
			FinalReport:                    final,
		})
		ackPkt, _, err := ctrl.HandleGatewayMgmtHeartbeatPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtHeartbeat,
			SrcIP: net.IPv4(127, 0, 0, 1), DstIP: net.IPv4(10, 26, 0, 1), Payload: payload,
		}, &GatewayMgmtConnState{GatewayID: gwID, Session: gwSess})
		if err != nil {
			t.Fatalf("HandleGatewayMgmtHeartbeatPacket: %v", err)
		}
		var ack pb.GatewayMgmtHeartbeatAck
		if err := proto.Unmarshal(ackPkt.Payload, &ack); err != nil {
			t.Fatalf("unmarshal GatewayMgmtHeartbeatAck: %v", err)
		}
		return &ack
	}

	// 1. Report initial Gateway heartbeat with run_id_1.
	ack1 := sendGwHB("11111111-1111-4111-8111-111111111111", 0, 3, 0, false)
	if !ack1.GetOk() || ack1.GetGatewayRunId() != "11111111-1111-4111-8111-111111111111" || ack1.GetFinalReportAcked() {
		t.Fatalf("unexpected normal heartbeat ack: %+v", ack1)
	}

	// 2. Verify unupgraded device reports missing noise_only_peer_crypto_v1, and
	//    `--window-hours 1` NEVER shortens the 336h formal release gate!
	rep, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{WindowHours: 1})
	if err != nil {
		t.Fatalf("GetLegacyRetirementAudit: %v", err)
	}
	if rep.QueryWindowHours != 1 || rep.RequiredReleaseWindowHours != GlobalRequiredReleaseWindowHours {
		t.Fatalf("expected query=1 required=336, got query=%d required=%d", rep.QueryWindowHours, rep.RequiredReleaseWindowHours)
	}
	if rep.ReadyForP502Enforcement || rep.ReadyForP503CodeRemoval {
		t.Fatalf("audit must NOT be ready after 0h even with --window-hours 1")
	}
	if len(rep.UnupgradedDevices) != 1 || len(rep.UnupgradedDevices[0].MissingCapabilities) != 1 ||
		rep.UnupgradedDevices[0].MissingCapabilities[0] != NoiseOnlyPeerCryptoCapability {
		t.Fatalf("expected dev-1 missing only noise_only_peer_crypto_v1, got %+v", rep.UnupgradedDevices)
	}

	// 3. Upgrade dev-1 to advertise noise_only_peer_crypto_v1 -> missing list clears!
	ctrl.RecordClientRegistrationCapabilities(netKey, "dev-1", requiredModernClientCapabilities, fakeNow)

	// Record `legacy_dynamic_kx_served` (observed) and `rejected` events inside the 336h window:
	// NEITHER may block P5-02 readiness (no circular dependency!).
	fakeNow = baseNow.Add(time.Hour)
	ctrl.RecordLegacyUsage(netKey, LegacyMetricDynamicKxServed, store.LegacyDispositionObserved, 4)
	ctrl.RecordLegacyUsage(netKey, LegacyMetricCapabilityRejected, store.LegacyDispositionRejected, 9)

	// Advance clock by 14 days (336h) and refresh Gateway telemetry so it is fresh (<= 60s).
	fakeNow = baseNow.Add(336*time.Hour + time.Minute)
	sendGwHB("11111111-1111-4111-8111-111111111111", 0, 5, 0, false)
	// Clear the gateway_telemetry_gap created by jumping 336h in one step (simulate continuous heartbeats
	// during the 14 days by deleting only that synthetic test jump gap, then re-testing real gaps below).
	if _, err := dbStore.DB().ExecContext(ctx, `DELETE FROM um_legacy_audit_gaps WHERE issuer = $1`, issuer); err != nil {
		t.Fatalf("clear synthetic jump gap: %v", err)
	}

	rep, err = ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("GetLegacyRetirementAudit after 336h: %v", err)
	}
	if len(rep.UnupgradedDevices) != 0 {
		t.Fatalf("expected 0 unupgraded devices after upgrade, got %+v", rep.UnupgradedDevices)
	}
	if !rep.ReadyForP502Enforcement {
		t.Fatalf("expected ready_for_p5_02_enforcement=true despite legacy_dynamic_kx_served(observed) & rejected, blockers=%v", rep.P502BlockingReasons)
	}
	if rep.LegacyUsageObserved[LegacyMetricDynamicKxServed] != 4 {
		t.Fatalf("expected observed legacy_dynamic_kx_served=4, got %+v", rep.LegacyUsageObserved)
	}
	if rep.LegacyUsageRejected[LegacyMetricCapabilityRejected] != 9 {
		t.Fatalf("expected rejected legacy_capability_rejected=9, got %+v", rep.LegacyUsageRejected)
	}

	// 4. Test unflushed in-memory delta + sync flush failure (fail-closed!).
	ctrl.RecordLegacyUsage(netKey, LegacyMetricPunchStartEmitted, store.LegacyDispositionUsed, 1)
	ctrl.legacyAudit.mu.Lock()
	ctrl.legacyAudit.flushFailFn = func() error { return errors.New("injected db flush failure") }
	ctrl.legacyAudit.mu.Unlock()

	repFail, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("GetLegacyRetirementAudit on flush fail: %v", err)
	}
	if repFail.SyncFlushOK || repFail.ObservationComplete || repFail.ReadyForP502Enforcement {
		t.Fatalf("sync flush failure must fail-closed: %+v", repFail)
	}
	if repFail.LegacyUsageUsed[LegacyMetricPunchStartEmitted] != 1 {
		t.Fatalf("unflushed in-memory delta must still appear in audit report, got %+v", repFail.LegacyUsageUsed)
	}
	ctrl.legacyAudit.mu.Lock()
	ctrl.legacyAudit.flushFailFn = nil
	ctrl.legacyAudit.mu.Unlock()

	// 5. Test GREATEST(last_seen_at) monotonicity on delayed flush of older event.
	laterEventTime := fakeNow
	earlierEventTime := fakeNow.Add(-20 * time.Minute)
	if err := ctrl.FlushLegacyAudit(ctx, false); err != nil {
		t.Fatalf("FlushLegacyAudit: %v", err)
	}
	ctrl.legacyAudit.record(netKey, LegacyMetricPunchStartEmitted, store.LegacyDispositionUsed, 1, earlierEventTime)
	if err := ctrl.FlushLegacyAudit(ctx, false); err != nil {
		t.Fatalf("FlushLegacyAudit delayed older event: %v", err)
	}
	var dbLastSeen time.Time
	if err := dbStore.DB().QueryRowContext(ctx, `
		SELECT last_seen_at FROM um_legacy_usage_buckets
		WHERE issuer = $1 AND network_key = $2 AND metric_kind = $3 AND disposition = 'used'
	`, issuer, netKey, LegacyMetricPunchStartEmitted).Scan(&dbLastSeen); err != nil {
		t.Fatalf("query last_seen_at: %v", err)
	}
	if dbLastSeen.UTC().Before(laterEventTime.Truncate(time.Microsecond)) {
		t.Fatalf("last_seen_at regressed: got %s < %s", dbLastSeen.UTC(), laterEventTime)
	}

	// 6. Test Gateway graceful final_report ACK vs fast unclean restart (3s) vs counter regression vs staleness.
	finalAck := sendGwHB("11111111-1111-4111-8111-111111111111", 0, 5, 0, true)
	if !finalAck.GetOk() || !finalAck.GetFinalReportAcked() || finalAck.GetGatewayRunId() != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("expected correlated final_report_acked=true, got %+v", finalAck)
	}
	// Clean restart 3 seconds later -> NO gap recorded!
	fakeNow = fakeNow.Add(3 * time.Second)
	sendGwHB("22222222-2222-4222-8222-222222222222", 0, 0, 0, false)
	gapsAfterClean, _ := dbStore.ListLegacyAuditGaps(ctx, issuer, baseNow)
	if len(gapsAfterClean) != 0 {
		t.Fatalf("clean gateway restart must not create gap, got %+v", gapsAfterClean)
	}
	// Unclean fast restart 3 seconds later (no final_report) -> MUST record gateway_unclean_restart!
	fakeNow = fakeNow.Add(3 * time.Second)
	sendGwHB("33333333-3333-4333-8333-333333333333", 0, 0, 0, false)
	gapsAfterUnclean, _ := dbStore.ListLegacyAuditGaps(ctx, issuer, baseNow)
	if len(gapsAfterUnclean) != 1 || gapsAfterUnclean[0].Reason != "gateway_unclean_restart" {
		t.Fatalf("expected gateway_unclean_restart gap, got %+v", gapsAfterUnclean)
	}
	// Same gateway_run_id counter regression -> MUST record gateway_counter_regression & untrusted telemetry!
	fakeNow = fakeNow.Add(5 * time.Second)
	sendGwHB("33333333-3333-4333-8333-333333333333", 2, 0, 0, false)
	fakeNow = fakeNow.Add(5 * time.Second)
	sendGwHB("33333333-3333-4333-8333-333333333333", 1, 0, 0, false)
	repReg, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("GetLegacyRetirementAudit regression: %v", err)
	}
	if repReg.GatewayTelemetryComplete {
		t.Fatalf("expected gateway_telemetry_complete=false after counter regression")
	}
	// Stale gateway telemetry (> 60s) -> gateway_telemetry_complete must be false!
	fakeNow = fakeNow.Add(90 * time.Second)
	repStale, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("GetLegacyRetirementAudit stale: %v", err)
	}
	if repStale.GatewayTelemetryComplete {
		t.Fatalf("expected gateway_telemetry_complete=false when last_reported_at > 60s ago")
	}

	// 7. Test single-network pilot scope (48h, no global strict gates) vs global scope (336h + strict gates)
	//    AND sliding effective_window_start self-healing after past gaps/events!
	switchTime := fakeNow
	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_network_instances
		SET retirement_mode = 'modern_only', retirement_mode_changed_at = $2
		WHERE issuer = $1 AND network_key = $3
	`, issuer, switchTime, netKey); err != nil {
		t.Fatalf("set modern_only in DB: %v", err)
	}
	// Advance 49h (> 48h pilot window, < 336h global window) with fresh gateway telemetry and NO global strict gates.
	fakeNow = switchTime.Add(49 * time.Hour)
	sendGwHB("33333333-3333-4333-8333-333333333333", 2, 0, 0, false)
	// Remove synthetic jump gap caused by jumping 49h in test, keeping earlier regression gap (> 48h old!).
	if _, err := dbStore.DB().ExecContext(ctx, `
		DELETE FROM um_legacy_audit_gaps WHERE issuer = $1 AND reason = 'gateway_telemetry_gap'
	`, issuer); err != nil {
		t.Fatalf("cleanup synthetic gap: %v", err)
	}

	pilotRep, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{NetworkKey: netKey})
	if err != nil {
		t.Fatalf("pilot GetLegacyRetirementAudit: %v", err)
	}
	if pilotRep.PilotModernOnlyReady == nil || !*pilotRep.PilotModernOnlyReady {
		t.Fatalf("expected pilot_modern_only_ready=true after 49h clean window without global gates, got %+v", pilotRep)
	}
	if pilotRep.ReadyForP503CodeRemoval {
		t.Fatalf("single-network pilot audit must NEVER authorize ready_for_p5_03_code_removal")
	}

	// Enable all 3 global strict gates at day 13 after switchTime:
	// at day 14 (only 1 day after strict gates!), global ready_for_p5_03_code_removal MUST still be false!
	t.Setenv("SDL_NEW_NETWORKS_MODERN_ONLY", "true")
	t.Setenv("SDL_RETIRE_LEGACY_GATEWAY_REPORT", "true")
	t.Setenv("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY", "true")
	fakeNow = switchTime.Add(13 * 24 * time.Hour)
	if _, err := dbStore.SyncLegacyGlobalGateState(ctx, issuer, true, fakeNow); err != nil {
		t.Fatalf("SyncLegacyGlobalGateState: %v", err)
	}
	fakeNow = switchTime.Add(14*24*time.Hour + time.Hour)
	sendGwHB("33333333-3333-4333-8333-333333333333", 2, 0, 0, false)
	if _, err := dbStore.DB().ExecContext(ctx, `
		DELETE FROM um_legacy_audit_gaps WHERE issuer = $1 AND reason = 'gateway_telemetry_gap'
	`, issuer); err != nil {
		t.Fatalf("cleanup synthetic gap: %v", err)
	}
	globalEarly, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("globalEarly GetLegacyRetirementAudit: %v", err)
	}
	if globalEarly.ReadyForP503CodeRemoval {
		t.Fatalf("global audit must NOT pass when strict gates were active for only 1 day (even though network was ModernOnly for 14 days)")
	}

	// Advance full 14 days AFTER strict gates activation -> self-healed sliding window passes!
	fakeNow = switchTime.Add(27*24*time.Hour + time.Hour)
	sendGwHB("33333333-3333-4333-8333-333333333333", 2, 0, 0, false)
	if _, err := dbStore.DB().ExecContext(ctx, `
		DELETE FROM um_legacy_audit_gaps WHERE issuer = $1 AND reason = 'gateway_telemetry_gap'
	`, issuer); err != nil {
		t.Fatalf("cleanup synthetic gap: %v", err)
	}
	globalReady, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("globalReady GetLegacyRetirementAudit: %v", err)
	}
	if !globalReady.ReadyForP503CodeRemoval {
		t.Fatalf("expected global ready_for_p5_03_code_removal=true after 14d clean window post strict gates, blockers=%v", globalReady.P503BlockingReasons)
	}

	// 8. Regression [P1]: Global P5-03 readiness must enforce the EXACT same network
	//    preconditions as pilot (authority_enabled, !legacy_tickets_allowed, autonomous_punch_enabled).
	type networkFlagCase struct {
		name         string
		setSQL       string
		restoreSQL   string
		expectReason string
	}
	flagCases := []networkFlagCase{
		{
			name:         "legacy_tickets_allowed",
			setSQL:       `UPDATE um_network_instances SET legacy_tickets_allowed = TRUE WHERE issuer = $1 AND network_key = $2`,
			restoreSQL:   `UPDATE um_network_instances SET legacy_tickets_allowed = FALSE WHERE issuer = $1 AND network_key = $2`,
			expectReason: "networks_allowing_legacy_tickets",
		},
		{
			name:         "authority_disabled",
			setSQL:       `UPDATE um_network_instances SET authority_enabled = FALSE WHERE issuer = $1 AND network_key = $2`,
			restoreSQL:   `UPDATE um_network_instances SET authority_enabled = TRUE WHERE issuer = $1 AND network_key = $2`,
			expectReason: "networks_not_authority",
		},
		{
			name:         "autonomous_punch_disabled",
			setSQL:       `UPDATE um_network_instances SET autonomous_punch_enabled = FALSE WHERE issuer = $1 AND network_key = $2`,
			restoreSQL:   `UPDATE um_network_instances SET autonomous_punch_enabled = TRUE WHERE issuer = $1 AND network_key = $2`,
			expectReason: "networks_not_autonomous_punch",
		},
	}
	for _, tc := range flagCases {
		if _, err := dbStore.DB().ExecContext(ctx, tc.setSQL, issuer, netKey); err != nil {
			t.Fatalf("set %s: %v", tc.name, err)
		}
		pilotBlocked, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{NetworkKey: netKey})
		if err != nil {
			t.Fatalf("pilot audit (%s): %v", tc.name, err)
		}
		globalBlocked, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
		if err != nil {
			t.Fatalf("global audit (%s): %v", tc.name, err)
		}
		if pilotBlocked.PilotModernOnlyReady == nil || *pilotBlocked.PilotModernOnlyReady {
			t.Fatalf("%s: expected pilot_modern_only_ready=false", tc.name)
		}
		if globalBlocked.ReadyForP503CodeRemoval {
			t.Fatalf("%s: global ready_for_p5_03_code_removal must be false when pilot is blocked", tc.name)
		}
		if !hasCapability(globalBlocked.P503BlockingReasons, tc.expectReason) {
			t.Fatalf("%s: expected global P503BlockingReasons to contain %q, got %v", tc.name, tc.expectReason, globalBlocked.P503BlockingReasons)
		}
		if _, err := dbStore.DB().ExecContext(ctx, tc.restoreSQL, issuer, netKey); err != nil {
			t.Fatalf("restore %s: %v", tc.name, err)
		}
	}

	// 9. Regression [P1]: ModernOnly observation window must NEVER count time before
	//    actual audit started (`obsStart`), and must never pass when `obsStart` is missing.
	//    Scenario A: mode switch & strict gates were 20 days ago, but audit only started 24h ago.
	twentyDaysAgo := fakeNow.Add(-20 * 24 * time.Hour)
	oneDayAgo := fakeNow.Add(-24 * time.Hour)
	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_network_instances SET retirement_mode_changed_at = $2 WHERE issuer = $1 AND network_key = $3
	`, issuer, twentyDaysAgo, netKey); err != nil {
		t.Fatalf("backdate retirement_mode_changed_at: %v", err)
	}
	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_legacy_global_gate_state SET strict_gates_activated_at = $2 WHERE issuer = $1
	`, issuer, twentyDaysAgo); err != nil {
		t.Fatalf("backdate strict_gates_activated_at: %v", err)
	}
	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_legacy_audit_runs SET started_at = $2 WHERE issuer = $1
	`, issuer, oneDayAgo); err != nil {
		t.Fatalf("set audit started_at to 24h ago: %v", err)
	}
	globalPreAudit, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("globalPreAudit: %v", err)
	}
	if globalPreAudit.ReadyForP503CodeRemoval || globalPreAudit.ModernOnlyObservationComplete {
		t.Fatalf("global P5-03 must NOT count time before audit started: observed=%.2fh ready=%v",
			globalPreAudit.ModernOnlyObservedHours, globalPreAudit.ReadyForP503CodeRemoval)
	}
	if globalPreAudit.ModernOnlyObservedHours > 25.0 {
		t.Fatalf("expected ModernOnlyObservedHours clamped to ~24h (obsStart), got %.2fh", globalPreAudit.ModernOnlyObservedHours)
	}
	pilotPreAudit, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{NetworkKey: netKey})
	if err != nil {
		t.Fatalf("pilotPreAudit: %v", err)
	}
	if pilotPreAudit.PilotModernOnlyReady == nil || *pilotPreAudit.PilotModernOnlyReady {
		t.Fatalf("pilot P5-03 must NOT count time before audit started (24h < 48h): observed=%.2fh", pilotPreAudit.ModernOnlyObservedHours)
	}

	//    Scenario B: no audit run record exists (`obsStart == nil`, e.g., sync flush failed before first run).
	if _, err := dbStore.DB().ExecContext(ctx, `DELETE FROM um_legacy_audit_runs WHERE issuer = $1`, issuer); err != nil {
		t.Fatalf("delete audit runs: %v", err)
	}
	ctrl.legacyAudit.mu.Lock()
	ctrl.legacyAudit.runStarted = false
	ctrl.legacyAudit.flushFailFn = func() error { return errors.New("db unavailable before audit run start") }
	ctrl.legacyAudit.mu.Unlock()
	noObsGlobal, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("noObsGlobal: %v", err)
	}
	if noObsGlobal.ReadyForP503CodeRemoval || noObsGlobal.ModernOnlyObservationComplete ||
		!hasCapability(noObsGlobal.P503BlockingReasons, "observation_start_missing") {
		t.Fatalf("missing obsStart must block global P5-03 with observation_start_missing, got %+v", noObsGlobal)
	}
	noObsPilot, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{NetworkKey: netKey})
	if err != nil {
		t.Fatalf("noObsPilot: %v", err)
	}
	if noObsPilot.PilotModernOnlyReady == nil || *noObsPilot.PilotModernOnlyReady {
		t.Fatalf("missing obsStart must block pilot readiness, got %+v", noObsPilot)
	}
	// Restore audit run started 20 days ago and verify global readiness returns to true.
	ctrl.legacyAudit.mu.Lock()
	ctrl.legacyAudit.flushFailFn = nil
	ctrl.legacyAudit.mu.Unlock()
	if err := ctrl.FlushLegacyAudit(ctx, false); err != nil {
		t.Fatalf("re-start audit run via FlushLegacyAudit: %v", err)
	}
	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_legacy_audit_runs SET started_at = $2 WHERE issuer = $1
	`, issuer, twentyDaysAgo); err != nil {
		t.Fatalf("restore audit started_at: %v", err)
	}
	if _, err := dbStore.DB().ExecContext(ctx, `DELETE FROM um_legacy_audit_gaps WHERE issuer = $1`, issuer); err != nil {
		t.Fatalf("clear gaps: %v", err)
	}
	// Refresh gateway telemetry so it stays fresh, and verify ready again before concurrency test.
	sendGwHB("33333333-3333-4333-8333-333333333333", 2, 0, 0, false)
	restoredReady, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("restoredReady: %v", err)
	}
	if !restoredReady.ReadyForP503CodeRemoval {
		t.Fatalf("expected restored global readiness=true, blockers=%v", restoredReady.P503BlockingReasons)
	}

	// 10. Regression [P2]: Concurrent periodic flush holding a drained blocking event
	//     must serialize with GetLegacyRetirementAudit's synchronous flush (via flushMu)
	//     WITHOUT blocking concurrent RecordLegacyUsage calls!
	ctrl.RecordLegacyUsage(netKey, LegacyMetricHMACTicketIssued, store.LegacyDispositionUsed, 1)

	inFlightEntered := make(chan struct{})
	releasePeriodic := make(chan struct{})
	hookFired := false
	ctrl.legacyAudit.mu.Lock()
	ctrl.legacyAudit.beforeDBFlushFn = func() {
		if !hookFired {
			hookFired = true
			close(inFlightEntered)
			<-releasePeriodic
		}
	}
	ctrl.legacyAudit.mu.Unlock()

	periodicDone := make(chan error, 1)
	go func() {
		periodicDone <- ctrl.FlushLegacyAudit(ctx, false)
	}()

	select {
	case <-inFlightEntered:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for periodic flush to drain pending batch")
	}

	// Verify normal event recording is NOT blocked while flushMu is held!
	recordDone := make(chan struct{})
	go func() {
		ctrl.RecordLegacyUsage(netKey, LegacyMetricCapabilityRejected, store.LegacyDispositionRejected, 1)
		close(recordDone)
	}()
	select {
	case <-recordDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("RecordLegacyUsage blocked on in-flight DB flush!")
	}

	// Start admin audit query while periodic flush has drained the blocking event but not yet committed it.
	type auditRes struct {
		rep *LegacyRetirementAuditReport
		err error
	}
	auditCh := make(chan auditRes, 1)
	go func() {
		r, e := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
		auditCh <- auditRes{rep: r, err: e}
	}()

	// Audit query MUST wait for the in-flight periodic flush instead of racing ahead with an empty batch!
	select {
	case premature := <-auditCh:
		t.Fatalf("audit returned prematurely before in-flight periodic flush committed: ready_p502=%v ready_p503=%v used=%+v err=%v",
			premature.rep != nil && premature.rep.ReadyForP502Enforcement,
			premature.rep != nil && premature.rep.ReadyForP503CodeRemoval,
			premature.rep.LegacyUsageUsed,
			premature.err)
	case <-time.After(100 * time.Millisecond):
	}

	// Release periodic flush; both periodic flush and audit query must complete and observe the blocking event.
	close(releasePeriodic)
	if err := <-periodicDone; err != nil {
		t.Fatalf("periodic flush error: %v", err)
	}
	ctrl.legacyAudit.mu.Lock()
	ctrl.legacyAudit.beforeDBFlushFn = nil
	ctrl.legacyAudit.mu.Unlock()

	res := <-auditCh
	if res.err != nil {
		t.Fatalf("audit query error after serialized flush: %v", res.err)
	}
	if res.rep.ReadyForP502Enforcement || res.rep.ReadyForP503CodeRemoval {
		t.Fatalf("audit must observe the in-flight blocking event and return ready=false, got p502=%v p503=%v used=%+v",
			res.rep.ReadyForP502Enforcement, res.rep.ReadyForP503CodeRemoval, res.rep.LegacyUsageUsed)
	}
	if res.rep.LegacyUsageUsed[LegacyMetricHMACTicketIssued] < 1 {
		t.Fatalf("expected legacy_hmac_ticket_issued >= 1 in audit report, got %+v", res.rep.LegacyUsageUsed)
	}
}

func TestPhase5P501UDPGatewayChannelKindAuditNormalizedEndpointPostgres(t *testing.T) {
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
	t.Cleanup(func() { _ = dbStore.Close() })
	if err := dbStore.ApplyMigrations(); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	issuer := "p5-gwkind-" + hex.EncodeToString(rnd[:])
	netKey := "p5gw-" + hex.EncodeToString(rnd[:3]) + ".ms.net"
	ctx := context.Background()
	t.Cleanup(func() { cleanupPhase5AuditTestRows(t, dbStore, issuer, netKey) })

	_, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwAuthPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwRevPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, gwTicketPriv, _ := ed25519.GenerateKey(rand.Reader)
	devPub, _, _ := ed25519.GenerateKey(rand.Reader)

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "true")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", issuer)
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "k-p5")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(manifestPriv.Seed()))
	t.Setenv("SDL_GATEWAY_TICKET_KEY_ID", "tkt-p5")
	t.Setenv("SDL_GATEWAY_TICKET_PRIVATE_KEY", hex.EncodeToString(gwTicketPriv.Seed()))
	t.Setenv("SDL_GATEWAY_AUTH_KEY_ID", "gw-auth-p5")
	t.Setenv("SDL_GATEWAY_AUTH_PRIVATE_KEY", hex.EncodeToString(gwAuthPriv.Seed()))
	t.Setenv("SDL_REVOCATION_KEY_ID", "gw-rev-p5")
	t.Setenv("SDL_REVOCATION_PRIVATE_KEY", hex.EncodeToString(gwRevPriv.Seed()))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	t.Setenv("SDL_NEW_NETWORKS_MODERN_ONLY", "true")
	t.Setenv("SDL_RETIRE_LEGACY_GATEWAY_REPORT", "true")
	t.Setenv("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY", "true")

	ctrl, err := NewController(&config.Config{
		Gateway:             net.IPv4(10, 26, 0, 1),
		Netmask:             "255.255.255.0",
		Domain:              netKey,
		GatewayTicketSecret: "test-secret",
	}, dbStore.DB())
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Stop()

	// Use real current time (HandleGatewayMgmtHello/Auth verify freshness against time.Now())
	// and backdate audit run, mode switch, and strict gate activation by 15 days.
	now := time.Now().UTC()
	fifteenDaysAgo := now.Add(-15 * 24 * time.Hour)
	ctrl.legacyAudit.mu.Lock()
	ctrl.legacyAudit.nowFn = func() time.Time { return now }
	ctrl.legacyAudit.mu.Unlock()

	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_legacy_audit_runs SET started_at = $2, last_flushed_at = $3 WHERE issuer = $1
	`, issuer, fifteenDaysAgo, now); err != nil {
		t.Fatalf("backdate audit run: %v", err)
	}
	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_legacy_global_gate_state
		SET all_strict_gates_active = TRUE, strict_gates_activated_at = $2
		WHERE issuer = $1
	`, issuer, fifteenDaysAgo); err != nil {
		t.Fatalf("backdate strict gate state: %v", err)
	}

	// Provision a fully modern network with 1 fully upgraded member.
	instID, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, netKey, "")
	if err != nil {
		t.Fatalf("ProvisionShadowNetworkInstance: %v", err)
	}
	user, err := ctrl.UMCreateUserWithID("u-gwkind-1", netKey, netKey)
	if err != nil {
		t.Fatalf("UMCreateUserWithID: %v", err)
	}
	tkt, err := ctrl.UMIssueDeviceTicket(user.UserID, netKey, 5*time.Minute)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket: %v", err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, netKey, "dev-1", tkt.Ticket, devPub); err != nil {
		t.Fatalf("UMAuthDevice: %v", err)
	}
	if _, err := dbStore.DB().ExecContext(ctx, `
		INSERT INTO um_network_members (
			issuer, network_instance_id, device_id, device_pub_key, virtual_ip,
			binding_revision, authorized_until, last_capabilities, last_checkin_at
		) VALUES ($1, $2, 'dev-1', $3, '10.26.0.2', 1, $4, $5, $6)
	`, issuer, instID, devPub, now.Add(60*24*time.Hour), strings.Join(requiredModernClientCapabilities, ","), now); err != nil {
		t.Fatalf("seed member: %v", err)
	}
	if _, err := ctrl.PublishShadowManifest(ctx, netKey, false); err != nil {
		t.Fatalf("PublishShadowManifest: %v", err)
	}
	if _, err := ctrl.SetNetworkAuthorityMode(ctx, netKey, true, false); err != nil {
		t.Fatalf("SetNetworkAuthorityMode: %v", err)
	}
	if _, err := ctrl.SetNetworkAutonomousPunch(ctx, netKey, true); err != nil {
		t.Fatalf("SetNetworkAutonomousPunch: %v", err)
	}
	if _, err := dbStore.DB().ExecContext(ctx, `
		UPDATE um_network_instances
		SET retirement_mode = 'modern_only', retirement_mode_changed_at = $2
		WHERE issuer = $1 AND network_key = $3
	`, issuer, fifteenDaysAgo, netKey); err != nil {
		t.Fatalf("set modern_only: %v", err)
	}

	// Helper driving the REAL GatewayMgmtHello -> GatewayMgmtAuth -> GatewayMgmtHeartbeat
	// flow (which calls validateGatewayReportedChannels & primaryGatewayEndpoint, stripping
	// udp:// and quic:// prefixes before persisting to um_gateway_authorizations).
	connectRealGateway := func(
		streamKey, gwID string,
		gwPub ed25519.PublicKey,
		gwPriv ed25519.PrivateKey,
		ch *pb.GatewayChannel,
		caps []string,
		runID string,
	) *GatewayMgmtConnState {
		t.Helper()
		clientNonce := make([]byte, 16)
		_, _ = rand.Read(clientNonce)
		helloPayload, err := proto.Marshal(&pb.GatewayMgmtHello{
			GatewayId:        gwID,
			GatewayPubKey:    gwPub,
			Capabilities:     caps,
			GatewayChannel:   ch,
			GatewayVersion:   "1.0.1",
			ClientNonce:      clientNonce,
			ClientTimeUnixMs: time.Now().UnixMilli(),
		})
		if err != nil {
			t.Fatalf("marshal GatewayMgmtHello: %v", err)
		}
		st := &GatewayMgmtConnState{StreamKey: streamKey}
		chalPkt, err := ctrl.HandleGatewayMgmtHelloPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtHello,
			SrcIP: net.IPv4(127, 0, 0, 1), DstIP: net.IPv4(10, 26, 0, 1), Payload: helloPayload,
		}, st)
		if err != nil {
			t.Fatalf("HandleGatewayMgmtHelloPacket(%s): %v", gwID, err)
		}
		var chal pb.GatewayMgmtChallenge
		if err := proto.Unmarshal(chalPkt.Payload, &chal); err != nil {
			t.Fatalf("unmarshal GatewayMgmtChallenge: %v", err)
		}
		if !chal.GetApproved() {
			t.Fatalf("gateway %s not approved: %s", gwID, chal.GetReason())
		}
		authUnixMs := time.Now().UnixMilli()
		normalizedChs, _, err := ctrl.validateGatewayReportedChannels(gwID, ch)
		if err != nil {
			t.Fatalf("validateGatewayReportedChannels(%s): %v", gwID, err)
		}
		normCaps := normalizeCapabilities(caps)
		if !hasGatewayChannelKind(normalizedChs, pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP) {
			normCaps = removeCapability(normCaps, capabilityGatewayUDPV2)
		}
		proof := &pb.GatewayMgmtAuthProof{
			GatewayId:      gwID,
			GatewayPubKey:  gwPub,
			ServerNonce:    chal.GetServerNonce(),
			ClientNonce:    clientNonce,
			AuthUnixMs:     authUnixMs,
			Capabilities:   normCaps,
			GatewayChannel: normalizedChs[0],
			GatewayVersion: "1.0.1",
		}
		sig, err := SignGatewayMgmtAuth(gwPriv, proof)
		if err != nil {
			t.Fatalf("SignGatewayMgmtAuth: %v", err)
		}
		authPayload, err := proto.Marshal(&pb.GatewayMgmtAuth{
			Signature:  sig,
			AuthUnixMs: authUnixMs,
		})
		if err != nil {
			t.Fatalf("marshal GatewayMgmtAuth: %v", err)
		}
		welcomePkt, _, err := ctrl.HandleGatewayMgmtAuthPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtAuth,
			SrcIP: net.IPv4(127, 0, 0, 1), DstIP: net.IPv4(10, 26, 0, 1), Payload: authPayload,
		}, st, func(*protocol.Packet) error { return nil })
		if err != nil {
			t.Fatalf("HandleGatewayMgmtAuthPacket(%s): %v", gwID, err)
		}
		var welcome pb.GatewayMgmtWelcome
		if err := proto.Unmarshal(welcomePkt.Payload, &welcome); err != nil {
			t.Fatalf("unmarshal GatewayMgmtWelcome: %v", err)
		}
		if !welcome.GetOk() {
			t.Fatalf("gateway %s welcome failed: %s", gwID, welcome.GetReason())
		}
		hbPayload, _ := proto.Marshal(&pb.GatewayMgmtHeartbeat{
			GatewayId:                      gwID,
			ReportUnixMs:                   time.Now().UnixMilli(),
			Capabilities:                   caps,
			GatewayChannel:                 ch,
			GatewayVersion:                 "1.0.1",
			GatewayRunId:                   runID,
			LegacyHmacTicketsAcceptedTotal: 0,
			LegacyHmacTicketsRejectedTotal: 0,
			LegacyScopeActiveSessions:      0,
		})
		if _, _, err := ctrl.HandleGatewayMgmtHeartbeatPacket(&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtHeartbeat,
			SrcIP: net.IPv4(127, 0, 0, 1), DstIP: net.IPv4(10, 26, 0, 1), Payload: hbPayload,
		}, st); err != nil {
			t.Fatalf("HandleGatewayMgmtHeartbeatPacket(%s): %v", gwID, err)
		}
		return st
	}

	baseGwCaps := []string{
		GatewayMgmtStreamCapability,
		GatewayInstanceIsolationCapability,
		GatewayOfflineAuthCapability,
		ManifestNotifyCapability,
	}

	// 1. QUIC Gateway WITHOUT gateway_observed_addr_v1 or gateway_udp_v2:
	//    endpoint is normalized from "quic://127.0.0.1:4443" -> "127.0.0.1:4443".
	//    Must NOT be blocked for lacking UDP capabilities.
	quicPub, quicPriv, _ := ed25519.GenerateKey(rand.Reader)
	ctrl.ApproveGatewayNode("gw-quic-1", "127.0.0.1:4443")
	quicSt := connectRealGateway(
		"stream-quic-1",
		"gw-quic-1",
		quicPub,
		quicPriv,
		&pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://127.0.0.1:4443"},
		baseGwCaps,
		"aaaa1111-1111-4111-8111-111111111111",
	)
	defer quicSt.Session.close()

	quicRec, err := dbStore.GetGatewayAuthorization(ctx, issuer, "gw-quic-1")
	if err != nil {
		t.Fatalf("GetGatewayAuthorization(gw-quic-1): %v", err)
	}
	if quicRec.Endpoint != "127.0.0.1:4443" {
		t.Fatalf("expected normalized QUIC endpoint 127.0.0.1:4443, got %q", quicRec.Endpoint)
	}
	repQuicOnly, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("audit (QUIC only): %v", err)
	}
	if len(repQuicOnly.UnupgradedGateways) != 0 {
		t.Fatalf("QUIC gateway missing gateway_observed_addr_v1 must NOT be flagged unupgraded, got %+v", repQuicOnly.UnupgradedGateways)
	}
	if !repQuicOnly.ReadyForP502Enforcement || !repQuicOnly.ReadyForP503CodeRemoval {
		t.Fatalf("expected P5-02 & P5-03 ready with QUIC gateway only, p502=%v p503=%v",
			repQuicOnly.P502BlockingReasons, repQuicOnly.P503BlockingReasons)
	}

	// 2. UDP Gateway WITH gateway_udp_v2 (connects cleanly!) but WITHOUT gateway_observed_addr_v1:
	//    endpoint is normalized from "udp://127.0.0.1:4444" -> "127.0.0.1:4444" (no udp:// prefix!).
	//    Audit MUST detect UDP via structured GatewayChannel.kind and block BOTH P5-02 & P5-03!
	udpPub, udpPriv, _ := ed25519.GenerateKey(rand.Reader)
	udpX25519 := make([]byte, 32)
	_, _ = rand.Read(udpX25519)
	ctrl.ApproveGatewayNode("gw-udp-1", "127.0.0.1:4444")
	udpChan := &pb.GatewayChannel{
		Kind:         pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP,
		Addr:         "udp://127.0.0.1:4444",
		UdpPublicKey: udpX25519,
		UdpKeyId:     "udp-k1",
	}
	udpCapsNoObserved := append(append([]string(nil), baseGwCaps...), capabilityGatewayUDPV2)
	// Connect legacy UDP gateway BEFORE the global gateway strict gate
	// (SDL_RETIRE_LEGACY_GATEWAY_REPORT) rejects new unupgraded gateways,
	// then re-enable the gate so audit verifies detection of already-connected
	// unupgraded UDP gateways whose endpoint was normalized without udp://.
	t.Setenv("SDL_RETIRE_LEGACY_GATEWAY_REPORT", "false")
	udpSt1 := connectRealGateway(
		"stream-udp-1",
		"gw-udp-1",
		udpPub,
		udpPriv,
		udpChan,
		udpCapsNoObserved,
		"bbbb2222-2222-4222-8222-222222222222",
	)
	defer udpSt1.Session.close()
	t.Setenv("SDL_RETIRE_LEGACY_GATEWAY_REPORT", "true")

	udpRec, err := dbStore.GetGatewayAuthorization(ctx, issuer, "gw-udp-1")
	if err != nil {
		t.Fatalf("GetGatewayAuthorization(gw-udp-1): %v", err)
	}
	if udpRec.Endpoint != "127.0.0.1:4444" {
		t.Fatalf("expected normalized UDP endpoint without udp:// prefix, got %q", udpRec.Endpoint)
	}

	repUDPMissing, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("audit (UDP missing observed_addr): %v", err)
	}
	if repUDPMissing.ReadyForP502Enforcement || repUDPMissing.ReadyForP503CodeRemoval {
		t.Fatalf("UDP gateway missing gateway_observed_addr_v1 must block P5-02 & P5-03, got p502=%v p503=%v",
			repUDPMissing.ReadyForP502Enforcement, repUDPMissing.ReadyForP503CodeRemoval)
	}
	if len(repUDPMissing.UnupgradedGateways) != 1 || repUDPMissing.UnupgradedGateways[0].GatewayID != "gw-udp-1" {
		t.Fatalf("expected gw-udp-1 in UnupgradedGateways, got %+v", repUDPMissing.UnupgradedGateways)
	}
	if !hasCapability(repUDPMissing.UnupgradedGateways[0].MissingCapabilities, "gateway_observed_addr_v1") {
		t.Fatalf("expected missing gateway_observed_addr_v1, got %v", repUDPMissing.UnupgradedGateways[0].MissingCapabilities)
	}

	// 3. Even when the UDP Gateway disconnects and Control only has DB state
	//    (normalized endpoint "127.0.0.1:4444", no live channels), persisted UDP metadata
	//    must still require gateway_observed_addr_v1.
	ctrl.gatewayMgmt.unregisterSession("gw-udp-1", udpSt1.Session)
	ctrl.gatewayMu.Lock()
	delete(ctrl.gatewayNodes, "gw-udp-1")
	delete(ctrl.gatewaySeen, "gw-udp-1")
	ctrl.gatewayMu.Unlock()
	repUDPOffline, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("audit (UDP offline fallback): %v", err)
	}
	if len(repUDPOffline.UnupgradedGateways) != 1 ||
		!hasCapability(repUDPOffline.UnupgradedGateways[0].MissingCapabilities, "gateway_observed_addr_v1") {
		t.Fatalf("offline UDP gateway persisted with normalized endpoint must still require gateway_observed_addr_v1, got %+v",
			repUDPOffline.UnupgradedGateways)
	}

	// 4. Reconnect UDP Gateway WITH gateway_observed_addr_v1 -> audit passes cleanly!
	udpCapsFull := append(append([]string(nil), udpCapsNoObserved...), "gateway_observed_addr_v1")
	udpSt2 := connectRealGateway(
		"stream-udp-2",
		"gw-udp-1",
		udpPub,
		udpPriv,
		udpChan,
		udpCapsFull,
		"bbbb2222-2222-4222-8222-222222222222",
	)
	defer udpSt2.Session.close()
	// Clear any synthetic gap from reconnect in the test.
	if _, err := dbStore.DB().ExecContext(ctx, `DELETE FROM um_legacy_audit_gaps WHERE issuer = $1`, issuer); err != nil {
		t.Fatalf("clear gaps: %v", err)
	}

	repAllReady, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("audit (QUIC + upgraded UDP): %v", err)
	}
	if len(repAllReady.UnupgradedGateways) != 0 {
		t.Fatalf("expected 0 unupgraded gateways after UDP gateway advertises gateway_observed_addr_v1, got %+v", repAllReady.UnupgradedGateways)
	}
	if !repAllReady.ReadyForP502Enforcement || !repAllReady.ReadyForP503CodeRemoval {
		t.Fatalf("expected P5-02 & P5-03 ready after UDP gateway upgrade, p502=%v p503=%v",
			repAllReady.P502BlockingReasons, repAllReady.P503BlockingReasons)
	}
}

func TestPhase5P501GatewayCounterMixedRegressionPreservesPositiveDeltaPostgres(t *testing.T) {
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
	t.Cleanup(func() { _ = dbStore.Close() })
	if err := dbStore.ApplyMigrations(); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}

	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	issuer := "p5-mixed-cnt-" + hex.EncodeToString(rnd[:])
	gwID := "gw-mixed-1"
	runID := "cccc3333-3333-4333-8333-333333333333"
	ctx := context.Background()
	t.Cleanup(func() { cleanupPhase5AuditTestRows(t, dbStore, issuer, "unused-"+issuer) })

	t0 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	// Initial heartbeat: (accepted=10, rejected=5).
	res1, err := dbStore.RecordGatewayLegacyTelemetry(
		ctx, issuer, gwID, runID,
		10, 5, 0, false, t0, 10*time.Minute,
	)
	if err != nil {
		t.Fatalf("initial telemetry: %v", err)
	}
	if res1.AcceptedDelta != 10 || res1.RejectedDelta != 5 || res1.CounterRegression || res1.RecordedGapReason != "" {
		t.Fatalf("unexpected initial result: %+v", res1)
	}

	// Next heartbeat on SAME run_id: (accepted=11, rejected=4) -> rejected regressed,
	// while accepted increased by +1. Must record BOTH gateway_counter_regression gap
	// AND accepted_delta == 1 in um_legacy_usage_buckets!
	t1 := t0.Add(10 * time.Second)
	res2, err := dbStore.RecordGatewayLegacyTelemetry(
		ctx, issuer, gwID, runID,
		11, 4, 0, false, t1, 10*time.Minute,
	)
	if err != nil {
		t.Fatalf("mixed regression telemetry: %v", err)
	}
	if !res2.CounterRegression || res2.RecordedGapReason != "gateway_counter_regression" {
		t.Fatalf("expected gateway_counter_regression gap, got %+v", res2)
	}
	if res2.AcceptedDelta != 1 || res2.RejectedDelta != 0 {
		t.Fatalf("expected accepted_delta=1 rejected_delta=0, got %+v", res2)
	}

	gaps, err := dbStore.ListLegacyAuditGaps(ctx, issuer, t0.Add(-time.Hour))
	if err != nil {
		t.Fatalf("ListLegacyAuditGaps: %v", err)
	}
	if len(gaps) != 1 || gaps[0].Reason != "gateway_counter_regression" {
		t.Fatalf("expected 1 gateway_counter_regression gap in DB, got %+v", gaps)
	}

	buckets, err := dbStore.ListLegacyUsageBuckets(ctx, issuer, t0.Add(-time.Hour), "")
	if err != nil {
		t.Fatalf("ListLegacyUsageBuckets: %v", err)
	}
	var acceptedUsed, rejectedCount int64
	for _, b := range buckets {
		if b.MetricKind == LegacyMetricGatewayHMACTicketAccepted && b.Disposition == store.LegacyDispositionUsed {
			acceptedUsed += b.Count
		}
		if b.MetricKind == LegacyMetricGatewayHMACTicketRejected && b.Disposition == store.LegacyDispositionRejected {
			rejectedCount += b.Count
		}
	}
	if acceptedUsed != 11 {
		t.Fatalf("expected total gateway_legacy_hmac_ticket_accepted=11 (10+1), got %d", acceptedUsed)
	}
	if rejectedCount != 5 {
		t.Fatalf("expected total gateway_legacy_hmac_ticket_rejected=5, got %d", rejectedCount)
	}

	// Subsequent heartbeat returning to (11, 5) must NOT emit any phantom delta.
	t2 := t1.Add(10 * time.Second)
	res3, err := dbStore.RecordGatewayLegacyTelemetry(
		ctx, issuer, gwID, runID,
		11, 5, 0, false, t2, 10*time.Minute,
	)
	if err != nil {
		t.Fatalf("follow-up telemetry: %v", err)
	}
	if res3.AcceptedDelta != 0 || res3.RejectedDelta != 0 || res3.CounterRegression || res3.RecordedGapReason != "" {
		t.Fatalf("expected zero deltas & no gap on return to high-water mark (11,5), got %+v", res3)
	}
}

func cleanupPhase5AuditTestRows(t *testing.T, dbStore *store.Store, issuer, netKey string) {
	t.Helper()
	ctx := context.Background()
	stmts := []struct {
		query string
		arg   string
	}{
		{`DELETE FROM um_legacy_global_gate_state WHERE issuer = $1`, issuer},
		{`DELETE FROM um_gateway_legacy_telemetry WHERE issuer = $1`, issuer},
		{`DELETE FROM um_legacy_usage_buckets WHERE issuer = $1`, issuer},
		{`DELETE FROM um_legacy_audit_gaps WHERE issuer = $1`, issuer},
		{`DELETE FROM um_legacy_audit_runs WHERE issuer = $1`, issuer},
		{`DELETE FROM um_vip_rebind_operations WHERE issuer = $1`, issuer},
		{`DELETE FROM um_gateway_revocation_cursors WHERE issuer = $1`, issuer},
		{`DELETE FROM um_revocation_retention WHERE issuer = $1`, issuer},
		{`DELETE FROM um_revocations WHERE issuer = $1`, issuer},
		{`DELETE FROM um_gateway_authorizations WHERE issuer = $1`, issuer},
		{`DELETE FROM um_network_retired_bindings WHERE issuer = $1`, issuer},
		{`DELETE FROM um_network_members WHERE issuer = $1`, issuer},
		{`DELETE FROM um_network_instances WHERE issuer = $1`, issuer},
		{`DELETE FROM um_certified_devices WHERE group_name = $1`, netKey},
		{`DELETE FROM um_device_tickets WHERE group_name = $1`, netKey},
		{`DELETE FROM um_users WHERE domain = $1`, netKey},
	}
	for _, st := range stmts {
		if _, err := dbStore.DB().ExecContext(ctx, st.query, st.arg); err != nil {
			t.Errorf("cleanupPhase5AuditTestRows(%s): %v", st.query, err)
		}
	}
}
