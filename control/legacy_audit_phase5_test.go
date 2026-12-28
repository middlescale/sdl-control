package control

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

func TestP503AuditCollectionRetiredAndRejectedCountersInProcessPostgres(t *testing.T) {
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
			um_legacy_audit_runs,
			um_legacy_audit_gaps,
			um_legacy_usage_buckets,
			um_gateway_legacy_telemetry,
			um_legacy_global_gate_state,
			um_gateway_authorizations,
			um_network_instances
		RESTART IDENTITY CASCADE
	`); err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	manifestPriv := deterministicKey(0x61)
	ticketPriv := deterministicKey(0x62)
	authPriv := deterministicKey(0x63)
	revPriv := deterministicKey(0x64)
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "phase5-p503-audit")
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

	cfg := &config.Config{
		Gateway:          net.ParseIP("10.26.0.1"),
		Netmask:          "255.255.255.0",
		DefaultDomain:    "ms.net",
		DefaultGatewayID: "default",
		Domains: map[string]config.DomainConfig{
			"ms.net": {Groups: map[string]config.GroupConfig{
				"sales": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
			}},
		},
	}
	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Stop()

	if err := ctrl.ValidateP503StartupAuthority(); err != nil {
		t.Fatalf("ValidateP503StartupAuthority failed: %v", err)
	}

	// Verify P5-03 does NOT write migration audit runs/gaps/buckets to Postgres.
	var runCount, gapCount, bucketCount int
	_ = db.DB().QueryRowContext(ctx, `SELECT count(*) FROM um_legacy_audit_runs`).Scan(&runCount)
	_ = db.DB().QueryRowContext(ctx, `SELECT count(*) FROM um_legacy_audit_gaps`).Scan(&gapCount)
	_ = db.DB().QueryRowContext(ctx, `SELECT count(*) FROM um_legacy_usage_buckets`).Scan(&bucketCount)
	if runCount != 0 || gapCount != 0 || bucketCount != 0 {
		t.Fatalf("P5-03 must not write new migration audit DB rows, got runs=%d gaps=%d buckets=%d", runCount, gapCount, bucketCount)
	}

	// Record retired punch drop & legacy gateway report rejection in-process.
	ctrl.RecordRetiredPunchPacketDropped("sales.ms.net", &net.UDPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 5555}, "dev-old")
	gwRepPayload, _ := proto.Marshal(&pb.GatewayReportRequest{GatewayId: "spoofed-gw"})
	ackPkt, err := ctrl.HandleGatewayReportPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRetiredGatewayReportRequest,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: gwRepPayload,
	})
	if err != nil {
		t.Fatalf("HandleGatewayReportPacket: %v", err)
	}
	var gwAck pb.GatewayReportAck
	if err := proto.Unmarshal(ackPkt.Payload, &gwAck); err != nil || gwAck.Ok {
		t.Fatalf("expected retired gateway report rejection, got ok=%v err=%v", gwAck.Ok, err)
	}

	// Verify GatewayMgmtHeartbeat preserves 30-day rollback wire compatibility
	// (echoes gateway_run_id + final_report_acked=true) and aggregates rejected
	// HMAC ticket deltas in-process without writing um_gateway_legacy_telemetry.
	gwPriv := deterministicKey(0x65)
	gwPub := gwPriv.Public().(ed25519.PublicKey)
	gwCh := &pb.GatewayChannel{Kind: pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC, Addr: "quic://gw-1.local:29900"}
	ctrl.ApproveGatewayNode("gw-1", "gw-1.local:29900")
	gwState := &GatewayMgmtConnState{StreamKey: "s-gw-1"}
	helloPayload, _ := proto.Marshal(&pb.GatewayMgmtHello{
		GatewayId:       "gw-1",
		GatewayPubKey:   gwPub,
		ClientNonce:     []byte("1234567890abcdef"),
		ClientTimeUnixMs: time.Now().UnixMilli(),
		GatewayChannel:  gwCh,
		Capabilities:    requiredModernGatewayCapabilities,
	})
	chalPkt, err := ctrl.HandleGatewayMgmtHelloPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtHello,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: helloPayload,
	}, gwState)
	if err != nil {
		t.Fatalf("HandleGatewayMgmtHelloPacket: %v", err)
	}
	var chal pb.GatewayMgmtChallenge
	_ = proto.Unmarshal(chalPkt.Payload, &chal)
	authNow := time.Now().UnixMilli()
	proof := &pb.GatewayMgmtAuthProof{
		GatewayId: "gw-1", GatewayPubKey: gwPub,
		ServerNonce: chal.ServerNonce, ClientNonce: []byte("1234567890abcdef"),
		AuthUnixMs: authNow, Capabilities: requiredModernGatewayCapabilities,
		GatewayChannel: gwCh,
	}
	sig, _ := SignGatewayMgmtAuth(gwPriv, proof)
	authPayload, _ := proto.Marshal(&pb.GatewayMgmtAuth{AuthUnixMs: authNow, Signature: sig})
	welPkt, _, err := ctrl.HandleGatewayMgmtAuthPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtAuth,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: authPayload,
	}, gwState, func(*protocol.Packet) error { return nil })
	if err != nil {
		t.Fatalf("HandleGatewayMgmtAuthPacket: %v", err)
	}
	var wel pb.GatewayMgmtWelcome
	_ = proto.Unmarshal(welPkt.Payload, &wel)
	if !wel.Ok {
		t.Fatalf("expected gateway welcome ok, got %+v", wel)
	}

	hbPayload, _ := proto.Marshal(&pb.GatewayMgmtHeartbeat{
		GatewayId:                      "gw-1",
		Capabilities:                   requiredModernGatewayCapabilities,
		GatewayChannel:                 gwCh,
		GatewayRunId:                   "run-p503-1",
		LegacyHmacTicketsRejectedTotal: 3,
		FinalReport:                    true,
	})
	hbAckPkt, _, err := ctrl.HandleGatewayMgmtHeartbeatPacket(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoGatewayMgmtHeartbeat,
		SrcIP: net.IPv4(0, 0, 0, 2), DstIP: net.IPv4(0, 0, 0, 1), Payload: hbPayload,
	}, gwState)
	if err != nil {
		t.Fatalf("HandleGatewayMgmtHeartbeatPacket: %v", err)
	}
	var hbAck pb.GatewayMgmtHeartbeatAck
	_ = proto.Unmarshal(hbAckPkt.Payload, &hbAck)
	if !hbAck.Ok || hbAck.GatewayRunId != "run-p503-1" || !hbAck.FinalReportAcked {
		t.Fatalf("expected echoed gateway_run_id and final_report_acked=true, got %+v", hbAck)
	}

	var gwTelCount int
	_ = db.DB().QueryRowContext(ctx, `SELECT count(*) FROM um_gateway_legacy_telemetry`).Scan(&gwTelCount)
	if gwTelCount != 0 {
		t.Fatalf("P5-03 must not write new um_gateway_legacy_telemetry rows, got %d", gwTelCount)
	}

	report, err := ctrl.GetLegacyRetirementAudit(ctx, LegacyRetirementAuditRequest{})
	if err != nil {
		t.Fatalf("GetLegacyRetirementAudit: %v", err)
	}
	if !report.AuditCollectionRetired || report.RetirementMode != "modern_only" || report.ReadyForP502Enforcement || report.ReadyForP503CodeRemoval {
		t.Fatalf("unexpected P5-03 audit report header: %+v", report)
	}
	if report.LegacyUsageRejected[LegacyMetricRetiredPunchPacketDropped] != 1 ||
		report.LegacyUsageRejected[LegacyMetricGatewayReportRejected] != 1 ||
		report.LegacyUsageRejected[LegacyMetricGatewayHMACTicketRejected] != 3 {
		t.Fatalf("unexpected in-process rejected counters: %+v", report.LegacyUsageRejected)
	}
}
