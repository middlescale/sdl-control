package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/control/store"
	"sdl-control/protocol/pb"
)

func TestShadowPublicationPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.DB().Close()
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const issuer, id = "publisher-test", "00000000-0000-4000-8000-000000000002"
	if err := db.CreateNetworkInstance(ctx, issuer, id, "pilot"); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	vip := netip.MustParseAddr("10.0.0.2")
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(time.Hour)
	if err := db.RecordShadowBinding(ctx, issuer, id, "device", vip, pub, expiry, 1); err != nil {
		t.Fatal(err)
	}
	trusted := map[string]ed25519.PublicKey{"test": pub}
	var first []byte
	for i := uint64(1); i <= 2; i++ {
		err := publishShadowManifest(ctx, db, issuer, id, "test", key, trusted,
			[]manifestAuthorityMember{{deviceID: "device", name: "test", publicKey: pub, expiry: expiry}},
			&pb.ManifestNetworkConfig{}, now.Add(time.Duration(i)*time.Second), expiry)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := db.ReadShadowManifest(ctx, issuer, "pilot", "device", vip, pub)
		if err != nil {
			t.Fatal(err)
		}
		var envelope manifestEnvelope
		var payload pb.NetworkManifest
		if err := proto.Unmarshal(wire, &envelope); err != nil {
			t.Fatal(err)
		}
		if err := verifyManifest(&envelope, trusted); err != nil {
			t.Fatal(err)
		}
		if err := proto.Unmarshal(envelope.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.IssuanceSeq != i || payload.Revision != 1 {
			t.Fatal("wrong version")
		}
		if i == 1 {
			first = payload.ConfigPayload
		} else if !bytes.Equal(first, payload.ConfigPayload) {
			t.Fatal("renewal changed config bytes")
		}
	}
}

func TestControllerShadowLifecycleBackfillRestartAndPrivacyPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.DB().Close()
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}

	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 0x55
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "ctrl-lifecycle-test")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "shadow-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(seed))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		GatewayTicketSecret: "test-ticket-secret-must-not-leak",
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
	// Create a group user and a personal user with authenticated devices.
	groupUser, err := ctrl.UMCreateUserWithID("u-group", "sales.ms.net", "ms.net")
	if err != nil {
		t.Fatal(err)
	}
	personalUser, err := ctrl.UMCreateUserWithID("sdl-personal1", "sales.ms.net", "ms.net")
	if err != nil {
		t.Fatal(err)
	}
	dev1Key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, 32)).Public().(ed25519.PublicKey)
	dev2Key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x02}, 32)).Public().(ed25519.PublicKey)
	devPKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x03}, 32)).Public().(ed25519.PublicKey)

	t1, err := ctrl.UMIssueDeviceTicket(groupUser.UserID, "sales.ms.net", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.UMAuthDevice(groupUser.UserID, "sales.ms.net", "dev-1", t1.Ticket, dev1Key); err != nil {
		t.Fatal(err)
	}
	t2, err := ctrl.UMIssueDeviceTicket(groupUser.UserID, "sales.ms.net", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.UMAuthDevice(groupUser.UserID, "sales.ms.net", "dev-2", t2.Ticket, dev2Key); err != nil {
		t.Fatal(err)
	}
	tp, err := ctrl.UMIssueDeviceTicket(personalUser.UserID, "sales.ms.net", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.UMAuthDevice(personalUser.UserID, "sales.ms.net", "dev-p1", tp.Ticket, devPKey); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// Backfill idempotently discovers both group and personal networks.
	firstBackfill, err := ctrl.BackfillShadowNetworkInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondBackfill, err := ctrl.BackfillShadowNetworkInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	personalKey := NewNetworkIdentity("sales.ms.net", personalUser.UserID).Key()
	if firstBackfill["sales.ms.net"] == "" || firstBackfill[personalKey] == "" {
		t.Fatalf("expected both group and personal networks backfilled: %+v", firstBackfill)
	}
	if firstBackfill["sales.ms.net"] != secondBackfill["sales.ms.net"] || firstBackfill[personalKey] != secondBackfill[personalKey] {
		t.Fatalf("backfill not idempotent: %+v vs %+v", firstBackfill, secondBackfill)
	}

	// Capture only dev-1 first: dev-2 is offline without VIP binding -> must block publish (pending_bindings=1).
	auth1, _ := ctrl.UMGetAuthedDevice("sales.ms.net", "dev-1")
	if hint := ctrl.captureShadowRegistration("sales.ms.net", "dev-1", 0x0a1a0002, dev1Key, auth1.AuthExpireAt); hint != nil {
		t.Fatalf("expected publication blocked while dev-2 lacks binding, got hint=%+v", hint)
	}
	status := ctrl.ManifestShadowStatus(ctx)
	var groupStat ManifestShadowInstanceStatus
	for _, inst := range status.Instances {
		if inst.NetworkKey == "sales.ms.net" {
			groupStat = inst
		}
	}
	if !groupStat.PendingPublication || groupStat.PendingBindings != 1 || groupStat.IssuanceSeq != 0 {
		t.Fatalf("expected pending_bindings=1 before dev-2 binds, got %+v", groupStat)
	}

	// Record admin-verified binding for offline dev-2 -> publication succeeds!
	if err := ctrl.RecordAdminShadowBinding(ctx, "sales.ms.net", "dev-2", "10.26.0.3", hex.EncodeToString(dev2Key)); err != nil {
		t.Fatalf("RecordAdminShadowBinding failed: %v", err)
	}
	_, rev1, seq1, env1, err := db.ReadPublishedShadowEnvelope(ctx, "ctrl-lifecycle-test", firstBackfill["sales.ms.net"])
	if err != nil || rev1 != 1 || seq1 != 1 {
		t.Fatalf("expected initial published rev=1 seq=1: rev=%d seq=%d err=%v", rev1, seq1, err)
	}

	// Repeated registration with no changes must reuse byte-identical envelope without incrementing issuance_seq!
	hint := ctrl.captureShadowRegistration("sales.ms.net", "dev-1", 0x0a1a0002, dev1Key, auth1.AuthExpireAt)
	if hint == nil || hint.Revision != 1 || hint.IssuanceSeq != 1 {
		t.Fatalf("expected reused hint rev=1 seq=1, got %+v", hint)
	}
	_, revAfter, seqAfter, envAfter, err := db.ReadPublishedShadowEnvelope(ctx, "ctrl-lifecycle-test", firstBackfill["sales.ms.net"])
	if err != nil || revAfter != 1 || seqAfter != 1 || !bytes.Equal(env1, envAfter) {
		t.Fatalf("repeated registration mutated committed envelope: rev=%d seq=%d", revAfter, seqAfter)
	}

	// Pure renewal increments issuance_seq while keeping revision=1 and config bytes identical.
	if _, err := ctrl.PublishShadowManifest(ctx, "sales.ms.net", true); err != nil {
		t.Fatalf("pure renewal failed: %v", err)
	}
	_, revRenew, seqRenew, envRenew, err := db.ReadPublishedShadowEnvelope(ctx, "ctrl-lifecycle-test", firstBackfill["sales.ms.net"])
	if err != nil || revRenew != 1 || seqRenew != 2 {
		t.Fatalf("expected pure renewal rev=1 seq=2, got rev=%d seq=%d err=%v", revRenew, seqRenew, err)
	}

	// Device rename bumps revision=2 and issuance_seq=3.
	if _, err := ctrl.RenameAuthedDevice(groupUser.UserID, "sales.ms.net", "dev-1", "alpha-renamed"); err != nil {
		t.Fatal(err)
	}
	ctrl.NotifyShadowAuthorityChanged("sales.ms.net")
	_, revRename, seqRename, envRename, err := db.ReadPublishedShadowEnvelope(ctx, "ctrl-lifecycle-test", firstBackfill["sales.ms.net"])
	if err != nil || revRename != 2 || seqRename != 3 {
		t.Fatalf("expected rename rev=2 seq=3, got rev=%d seq=%d err=%v", revRename, seqRename, err)
	}

	// Control restart: fresh Controller on same Postgres preserves instance & committed envelope byte-for-byte.
	restarted, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	warmHint := restarted.ManifestShadowHintForNetwork("sales.ms.net", []string{ManifestShadowCapability})
	if warmHint == nil || warmHint.Revision != 2 || warmHint.IssuanceSeq != 3 {
		t.Fatalf("restarted controller lost committed hint: %+v", warmHint)
	}
	_, _, _, envRestart, err := db.ReadPublishedShadowEnvelope(ctx, "ctrl-lifecycle-test", firstBackfill["sales.ms.net"])
	if err != nil || !bytes.Equal(envRename, envRestart) || bytes.Equal(envRenew, envRename) {
		t.Fatal("envelope changed unexpectedly across restart")
	}

	// Diagnostics privacy check: MUST NOT contain member device IDs, private key hex, or ticket secrets.
	diagBytes, err := json.Marshal(restarted.ManifestShadowStatus(ctx))
	if err != nil {
		t.Fatal(err)
	}
	diagJSON := string(diagBytes)
	for _, forbidden := range []string{"dev-1", "dev-2", "alpha-renamed", hex.EncodeToString(seed), "test-ticket-secret-must-not-leak"} {
		if strings.Contains(diagJSON, forbidden) {
			t.Fatalf("diagnostics leaked sensitive field %q: %s", forbidden, diagJSON)
		}
	}
}

func TestConcurrentRevocationBetweenProjectionAndCommitBlockedPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.DB().Close()
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}

	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 0x77
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "fence-test")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "fence-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(seed))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		GatewayTicketSecret: "fence-secret",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"fence": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}

	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	user, err := ctrl.UMCreateUserWithID("u-fence", "fence.ms.net", "ms.net")
	if err != nil {
		t.Fatal(err)
	}
	dev1Key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, 32)).Public().(ed25519.PublicKey)
	dev2Key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, 32)).Public().(ed25519.PublicKey)

	t1, err := ctrl.UMIssueDeviceTicket(user.UserID, "fence.ms.net", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, "fence.ms.net", "dev-keep", t1.Ticket, dev1Key); err != nil {
		t.Fatal(err)
	}
	t2, err := ctrl.UMIssueDeviceTicket(user.UserID, "fence.ms.net", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, "fence.ms.net", "dev-revoke", t2.Ticket, dev2Key); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	instID, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, "fence.ms.net", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.RecordAdminShadowBinding(ctx, "fence.ms.net", "dev-keep", "10.26.0.2", hex.EncodeToString(dev1Key)); err != nil {
		// Pending dev-revoke binding is expected here.
		if !strings.Contains(err.Error(), "pending_bindings") {
			t.Fatalf("unexpected error on first binding: %v", err)
		}
	}
	if err := ctrl.RecordAdminShadowBinding(ctx, "fence.ms.net", "dev-revoke", "10.26.0.3", hex.EncodeToString(dev2Key)); err != nil {
		t.Fatalf("initial publish with both devices failed: %v", err)
	}
	_, revBefore, seqBefore, envBefore, err := db.ReadPublishedShadowEnvelope(ctx, "fence-test", instID)
	if err != nil || revBefore != 1 || seqBefore != 1 {
		t.Fatalf("expected rev=1 seq=1 before interleaving, got rev=%d seq=%d err=%v", revBefore, seqBefore, err)
	}

	// Deterministic interleaving: inject DeleteAuthedDevice right AFTER
	// authority projection + signing and right BEFORE CommitShadowManifest CAS.
	// Also test the DB-level shadow_input_seq CAS directly by bypassing the
	// in-process authorityEpoch check (only UMDeleteAuthedDevice writes DB).
	revokedInHook := false
	ctrl.manifestShadow.beforeCommitHook = func() {
		if revokedInHook {
			return
		}
		revokedInHook = true
		// Call UMDeleteAuthedDevice directly (which commits um_certified_devices
		// deletion + um_network_instances.shadow_input_seq increment in ONE
		// Postgres transaction without touching authorityEpoch) to prove the
		// PostgreSQL transaction fence itself blocks the stale commit!
		if _, delErr := ctrl.UMDeleteAuthedDevice(user.UserID, "fence.ms.net", "dev-revoke"); delErr != nil {
			t.Errorf("concurrent UMDeleteAuthedDevice in hook failed: %v", delErr)
		}
	}
	_, pubErr := ctrl.PublishShadowManifest(ctx, "fence.ms.net", true)
	ctrl.manifestShadow.beforeCommitHook = nil
	if !errors.Is(pubErr, store.ErrStaleManifestPublication) {
		t.Fatalf("expected stale publication error on concurrent revocation, got %v", pubErr)
	}

	// 1. Committed counters and envelope MUST NOT have advanced with the revoked member.
	summary, err := db.GetNetworkInstanceSummary(ctx, "fence-test", instID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Revision != revBefore || summary.IssuanceSeq != seqBefore {
		t.Fatalf("stale publication mutated counters: rev=%d seq=%d", summary.Revision, summary.IssuanceSeq)
	}
	if summary.PublishedInputSeq == nil || *summary.PublishedInputSeq == summary.ShadowInputSeq {
		t.Fatalf("expected shadow_input_seq to advance past published_input_seq after revocation: %+v", summary)
	}

	// 2. ReadShadowManifest MUST immediately refuse serving the stale snapshot
	// while shadow_input_seq != published_input_seq.
	if _, err := db.ReadShadowManifest(ctx, "fence-test", "fence.ms.net", "dev-keep", netip.MustParseAddr("10.26.0.2"), dev1Key); err == nil {
		t.Fatal("ReadShadowManifest served stale snapshot after concurrent revocation committed")
	}

	// 3. Re-running PublishShadowManifest retires dev-revoke's binding and
	// publishes a clean rev=2 seq=2 manifest containing ONLY dev-keep.
	if _, err := ctrl.PublishShadowManifest(ctx, "fence.ms.net", false); err != nil {
		t.Fatalf("post-revocation publish failed: %v", err)
	}
	_, revAfter, seqAfter, envAfter, err := db.ReadPublishedShadowEnvelope(ctx, "fence-test", instID)
	if err != nil || revAfter != 2 || seqAfter != 2 || bytes.Equal(envBefore, envAfter) {
		t.Fatalf("expected clean rev=2 seq=2 post-revocation envelope: rev=%d seq=%d err=%v", revAfter, seqAfter, err)
	}
	var env pb.SignedNetworkManifest
	var man pb.NetworkManifest
	var cfgOut pb.ManifestNetworkConfig
	if err := proto.Unmarshal(envAfter, &env); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(env.Payload, &man); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(man.ConfigPayload, &cfgOut); err != nil {
		t.Fatal(err)
	}
	if len(cfgOut.Members) != 1 || cfgOut.Members[0].DeviceId != "dev-keep" {
		t.Fatalf("post-revocation manifest must contain only dev-keep, got %+v", cfgOut.Members)
	}
}

func TestConcurrentGatewayApprovalChangeBetweenProjectionAndCommitBlockedPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.DB().Close()
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}

	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 0x88
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "gw-fence-test")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "gw-fence-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(seed))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: "gw-fence-secret",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"gwfence": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}

	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	ctrl.ApproveGatewayNode("gw-default", "gateway.middlescale.net:443")

	user, err := ctrl.UMCreateUserWithID("u-gwfence", "gwfence.ms.net", "ms.net")
	if err != nil {
		t.Fatal(err)
	}
	devKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, 32)).Public().(ed25519.PublicKey)
	tk, err := ctrl.UMIssueDeviceTicket(user.UserID, "gwfence.ms.net", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, "gwfence.ms.net", "dev-gw-1", tk.Ticket, devKey); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	instID, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, "gwfence.ms.net", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.RecordAdminShadowBinding(ctx, "gwfence.ms.net", "dev-gw-1", "10.26.0.2", hex.EncodeToString(devKey)); err != nil {
		t.Fatalf("initial publish failed: %v", err)
	}
	_, rev1, seq1, _, err := db.ReadPublishedShadowEnvelope(ctx, "gw-fence-test", instID)
	if err != nil || rev1 != 1 || seq1 != 1 {
		t.Fatalf("expected initial rev=1 seq=1, got rev=%d seq=%d err=%v", rev1, seq1, err)
	}
	// Baseline pull succeeds while published_input_seq == shadow_input_seq.
	if _, err := db.ReadShadowManifest(ctx, "gw-fence-test", "gwfence.ms.net", "dev-gw-1", netip.MustParseAddr("10.26.0.2"), devKey); err != nil {
		t.Fatalf("expected initial ReadShadowManifest to succeed: %v", err)
	}

	// Window 1: Inject ApproveGatewayNode strictly AFTER the in-memory
	// authorityEpoch check and immediately BEFORE CommitShadowManifest CAS.
	// The persisted shadow_input_seq bump MUST block the stale commit on its own!
	injected := false
	ctrl.manifestShadow.beforeDBCommitHook = func() {
		if injected {
			return
		}
		injected = true
		ctrl.ApproveGatewayNode("gw-extra", "gw-extra.example.net:443")
	}
	_, pubErr := ctrl.PublishShadowManifest(ctx, "gwfence.ms.net", true)
	ctrl.manifestShadow.beforeDBCommitHook = nil
	if !errors.Is(pubErr, store.ErrStaleManifestPublication) {
		t.Fatalf("expected ErrStaleManifestPublication on post-check gateway approval interleaving, got %v", pubErr)
	}

	// Counters must NOT have advanced with the stale gateway list.
	summary, err := db.GetNetworkInstanceSummary(ctx, "gw-fence-test", instID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Revision != 1 || summary.IssuanceSeq != 1 {
		t.Fatalf("stale publication mutated counters: rev=%d seq=%d", summary.Revision, summary.IssuanceSeq)
	}

	// Pull path MUST immediately refuse serving the old rev=1 envelope because
	// ApproveGatewayNode bumped persisted shadow_input_seq.
	if _, err := db.ReadShadowManifest(ctx, "gw-fence-test", "gwfence.ms.net", "dev-gw-1", netip.MustParseAddr("10.26.0.2"), devKey); err == nil {
		t.Fatal("ReadShadowManifest served stale snapshot after gateway approval change")
	}

	// Re-publishing now commits rev=2 seq=2 containing both gw-default and gw-extra.
	if _, err := ctrl.PublishShadowManifest(ctx, "gwfence.ms.net", false); err != nil {
		t.Fatalf("publish after gateway approval failed: %v", err)
	}
	wire2, err := db.ReadShadowManifest(ctx, "gw-fence-test", "gwfence.ms.net", "dev-gw-1", netip.MustParseAddr("10.26.0.2"), devKey)
	if err != nil {
		t.Fatalf("ReadShadowManifest after publish failed: %v", err)
	}
	var env2 pb.SignedNetworkManifest
	var man2 pb.NetworkManifest
	var cfg2 pb.ManifestNetworkConfig
	if err := proto.Unmarshal(wire2, &env2); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(env2.Payload, &man2); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(man2.ConfigPayload, &cfg2); err != nil {
		t.Fatal(err)
	}
	if man2.Revision != 2 || man2.IssuanceSeq != 2 || len(cfg2.Gateways) != 2 {
		t.Fatalf("expected rev=2 seq=2 with 2 gateways, got rev=%d seq=%d gateways=%+v", man2.Revision, man2.IssuanceSeq, cfg2.Gateways)
	}

	// Window 2: DelistGatewayNodeByID MUST immediately invalidate the committed
	// envelope on the pull path even BEFORE NotifyShadowAuthorityChanged runs.
	if err := ctrl.DelistGatewayNodeByID("gw-extra"); err != nil {
		t.Fatalf("DelistGatewayNodeByID failed: %v", err)
	}
	if _, err := db.ReadShadowManifest(ctx, "gw-fence-test", "gwfence.ms.net", "dev-gw-1", netip.MustParseAddr("10.26.0.2"), devKey); err == nil {
		t.Fatal("ReadShadowManifest served stale snapshot containing delisted gateway")
	}
	if _, err := ctrl.PublishShadowManifest(ctx, "gwfence.ms.net", false); err != nil {
		t.Fatalf("publish after gateway delist failed: %v", err)
	}
	wire3, err := db.ReadShadowManifest(ctx, "gw-fence-test", "gwfence.ms.net", "dev-gw-1", netip.MustParseAddr("10.26.0.2"), devKey)
	if err != nil {
		t.Fatalf("ReadShadowManifest after delist publish failed: %v", err)
	}
	var env3 pb.SignedNetworkManifest
	var man3 pb.NetworkManifest
	var cfg3 pb.ManifestNetworkConfig
	if err := proto.Unmarshal(wire3, &env3); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(env3.Payload, &man3); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(man3.ConfigPayload, &cfg3); err != nil {
		t.Fatal(err)
	}
	if man3.Revision != 3 || man3.IssuanceSeq != 3 || len(cfg3.Gateways) != 1 || cfg3.Gateways[0].GatewayId != "gw-default" {
		t.Fatalf("expected rev=3 seq=3 with only gw-default, got rev=%d seq=%d gateways=%+v", man3.Revision, man3.IssuanceSeq, cfg3.Gateways)
	}
}

func TestGatewayDelistDBBumpFailureBlocksPullAndAcrossRestartPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.DB().Close()
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}

	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 0x99
	gwStorePath := t.TempDir() + "/gateways.json"
	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "gw-fail-test")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "gw-fail-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(seed))
	t.Setenv("GATEWAY_STORE_JSON_PATH", gwStorePath)

	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: "gw-fail-secret",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"gwfail": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}

	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	ctrl.ApproveGatewayNode("gw-default", "gateway.middlescale.net:443")
	ctrl.ApproveGatewayNode("gw-extra", "gw-extra.example.net:443")

	user, err := ctrl.UMCreateUserWithID("u-gwfail", "gwfail.ms.net", "ms.net")
	if err != nil {
		t.Fatal(err)
	}
	devKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, 32)).Public().(ed25519.PublicKey)
	tk, err := ctrl.UMIssueDeviceTicket(user.UserID, "gwfail.ms.net", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, "gwfail.ms.net", "dev-gwfail-1", tk.Ticket, devKey); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	instID, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, "gwfail.ms.net", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.RecordAdminShadowBinding(ctx, "gwfail.ms.net", "dev-gwfail-1", "10.26.0.2", hex.EncodeToString(devKey)); err != nil {
		t.Fatalf("initial publish failed: %v", err)
	}

	const clientVIP = uint32(0x0a1a0002) // 10.26.0.2
	attachOnlineSession := func(c *Controller) {
		netInfo := NewNetworkInfo("gwfail.ms.net", net.CIDRMask(24, 32), net.ParseIP("10.26.0.1"), nil)
		netInfo.UpsertClient(clientVIP, ClientInfo{
			DeviceId:      "dev-gwfail-1",
			UserID:        user.UserID,
			AuthGroup:     "gwfail.ms.net",
			NetworkKey:    "gwfail.ms.net",
			VirtualIp:     clientVIP,
			DevicePubKey:  append([]byte(nil), devKey...),
			ControlOnline: true,
		})
		c.nc.VirtualNetwork.Set("gwfail.ms.net", netInfo)
	}
	attachOnlineSession(ctrl)

	// Baseline pull works and includes both gateways.
	if _, err := ctrl.ReadShadowManifest("gwfail.ms.net", clientVIP, "dev-gwfail-1"); err != nil {
		t.Fatalf("baseline ReadShadowManifest failed: %v", err)
	}

	// Simulate DB failure/timeout during shadow_input_seq bump when delisting gw-extra.
	ctrl.manifestShadow.gatewayBumpHook = func(context.Context) error {
		return errors.New("simulated postgres timeout")
	}
	// Legacy data-plane delist MUST still succeed and persist gateways.json!
	if err := ctrl.DelistGatewayNodeByID("gw-extra"); err != nil {
		t.Fatalf("DelistGatewayNodeByID must not fail on shadow DB bump failure: %v", err)
	}
	// Confirm DB still has published_input_seq == shadow_input_seq (bump did not persist).
	summaryBeforeRecovery, err := db.GetNetworkInstanceSummary(ctx, "gw-fail-test", instID)
	if err != nil {
		t.Fatal(err)
	}
	if summaryBeforeRecovery.PublishedInputSeq == nil || *summaryBeforeRecovery.PublishedInputSeq != summaryBeforeRecovery.ShadowInputSeq {
		t.Fatalf("expected DB shadow_input_seq unchanged after simulated bump failure: %+v", summaryBeforeRecovery)
	}

	// While DB bump continues failing, PublishShadowManifest MUST fail closed.
	if _, err := ctrl.PublishShadowManifest(ctx, "gwfail.ms.net", false); err == nil {
		t.Fatal("PublishShadowManifest must fail closed while pending gateway DB invalidation still fails")
	}

	// DB recovers (bump hook removed), BEFORE any republication occurs:
	// 1) Same-process pull MUST still be blocked (cannot serve stale rev=1 with delisted gw-extra).
	ctrl.manifestShadow.gatewayBumpHook = nil
	if hint := ctrl.ManifestShadowHintForNetwork("gwfail.ms.net", []string{ManifestShadowCapability}); hint != nil {
		t.Fatalf("expected nil hint while gateway invalidation pending, got %+v", hint)
	}
	if _, err := ctrl.ReadShadowManifest("gwfail.ms.net", clientVIP, "dev-gwfail-1"); err == nil {
		t.Fatal("same-process ReadShadowManifest served stale envelope containing delisted gw-extra after DB recovery")
	}

	// 2) Control RESTARTS right here (before same-process republication ran, so
	// DB STILL has published_input_seq == shadow_input_seq while gateways.json
	// already delisted gw-extra). Restarted Control MUST detect gateway drift,
	// invalidate DB shadow_input_seq, and refuse serving the stale envelope!
	restarted, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	attachOnlineSession(restarted)
	if hint := restarted.ManifestShadowHintForNetwork("gwfail.ms.net", []string{ManifestShadowCapability}); hint != nil {
		t.Fatalf("restarted controller warmed stale hint after gateway delist: %+v", hint)
	}
	if _, err := restarted.ReadShadowManifest("gwfail.ms.net", clientVIP, "dev-gwfail-1"); err == nil {
		t.Fatal("restarted controller ReadShadowManifest served stale envelope containing delisted gw-extra")
	}
	// Startup drift check must also have persisted the DB shadow_input_seq bump.
	if _, err := db.ReadShadowManifest(ctx, "gw-fail-test", "gwfail.ms.net", "dev-gwfail-1", netip.MustParseAddr("10.26.0.2"), devKey); err == nil {
		t.Fatal("DB ReadShadowManifest still returned stale envelope after restarted controller startup reconciliation")
	}

	// 3) Re-publishing on restarted controller commits clean rev=2 seq=2 with ONLY gw-default.
	if _, err := restarted.PublishShadowManifest(ctx, "gwfail.ms.net", false); err != nil {
		t.Fatalf("PublishShadowManifest after restart failed: %v", err)
	}
	wire2, err := restarted.ReadShadowManifest("gwfail.ms.net", clientVIP, "dev-gwfail-1")
	if err != nil {
		t.Fatalf("ReadShadowManifest after clean republication failed: %v", err)
	}
	var env2 pb.SignedNetworkManifest
	var man2 pb.NetworkManifest
	var cfg2 pb.ManifestNetworkConfig
	if err := proto.Unmarshal(wire2, &env2); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(env2.Payload, &man2); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(man2.ConfigPayload, &cfg2); err != nil {
		t.Fatal(err)
	}
	if man2.Revision != 2 || man2.IssuanceSeq != 2 || len(cfg2.Gateways) != 1 || cfg2.Gateways[0].GatewayId != "gw-default" {
		t.Fatalf("expected rev=2 seq=2 with only gw-default, got rev=%d seq=%d gateways=%+v", man2.Revision, man2.IssuanceSeq, cfg2.Gateways)
	}
}

func TestReadShadowManifestRejectsExpiredSnapshotWithValidDeviceAuthPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	db, err := store.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.DB().Close()
	if err := db.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}

	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 0xaa
	signingKey := ed25519.NewKeyFromSeed(seed)
	signingPub := signingKey.Public().(ed25519.PublicKey)

	t.Setenv("SDL_MANIFEST_SHADOW_ENABLED", "1")
	t.Setenv("SDL_MANIFEST_SHADOW_ISSUER", "exp-test")
	t.Setenv("SDL_MANIFEST_SHADOW_NETWORKS", "*")
	t.Setenv("SDL_MANIFEST_SHADOW_KEY_ID", "exp-k1")
	t.Setenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY", hex.EncodeToString(seed))
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")

	cfg := &config.Config{
		Gateway:             net.ParseIP("10.26.0.1"),
		Netmask:             "255.255.255.0",
		DefaultDomain:       "ms.net",
		DefaultGatewayID:    "gw-default",
		GatewayTicketSecret: "exp-secret",
		Domains: map[string]config.DomainConfig{
			"ms.net": {
				Groups: map[string]config.GroupConfig{
					"expnet": {Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0"},
				},
			},
		},
	}

	ctrl, err := NewController(cfg, db.DB())
	if err != nil {
		t.Fatal(err)
	}
	user, err := ctrl.UMCreateUserWithID("u-exp", "expnet.ms.net", "ms.net")
	if err != nil {
		t.Fatal(err)
	}
	devKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x66}, 32)).Public().(ed25519.PublicKey)
	tk, err := ctrl.UMIssueDeviceTicket(user.UserID, "expnet.ms.net", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.UMAuthDevice(user.UserID, "expnet.ms.net", "dev-exp-1", tk.Ticket, devKey); err != nil {
		t.Fatal(err)
	}
	// Extend device auth to ~30 days in the future so device auth is clearly valid.
	if _, err := ctrl.UMExtendAuthedDeviceExpiry(user.UserID, "expnet.ms.net", "dev-exp-1", 30*24*time.Hour, false); err != nil {
		t.Fatal(err)
	}
	authRec, ok := ctrl.UMGetAuthedDevice("expnet.ms.net", "dev-exp-1")
	if !ok {
		t.Fatal("missing authed device")
	}

	ctx := context.Background()
	instID, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, "expnet.ms.net", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RecordShadowBinding(ctx, "exp-test", instID, "dev-exp-1", netip.MustParseAddr("10.26.0.2"), devKey, authRec.AuthExpireAt.UTC().Truncate(time.Millisecond), 1); err != nil {
		t.Fatal(err)
	}

	// Commit a snapshot whose manifest expires_at_unix_ms is already in the past
	// (e.g., 7-day snapshot expired while the device's 30-day auth is still valid).
	pastIssued := time.Now().UTC().Add(-8 * 24 * time.Hour).Truncate(time.Millisecond)
	pastExpires := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Millisecond)
	trusted := map[string]ed25519.PublicKey{"exp-k1": signingPub}
	authMembers, netCfg, err := ctrl.projectShadowAuthority("expnet.ms.net", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := publishShadowManifest(ctx, db, "exp-test", instID, "exp-k1", signingKey, trusted, authMembers, netCfg, pastIssued, pastExpires); err != nil {
		t.Fatalf("publish expired snapshot fixture failed: %v", err)
	}

	const clientVIP = uint32(0x0a1a0002)
	netInfo := NewNetworkInfo("expnet.ms.net", net.CIDRMask(24, 32), net.ParseIP("10.26.0.1"), nil)
	netInfo.UpsertClient(clientVIP, ClientInfo{
		DeviceId:      "dev-exp-1",
		UserID:        user.UserID,
		AuthGroup:     "expnet.ms.net",
		NetworkKey:    "expnet.ms.net",
		VirtualIp:     clientVIP,
		DevicePubKey:  append([]byte(nil), devKey...),
		ControlOnline: true,
	})
	ctrl.nc.VirtualNetwork.Set("expnet.ms.net", netInfo)

	// Underlying DB query only checks device auth expiry, so confirm Controller's
	// ReadShadowManifest rejects the expired snapshot and increments pullRejectedCount.
	beforeServed := ctrl.manifestShadow.pullServedCount.Load()
	beforeRejected := ctrl.manifestShadow.pullRejectedCount.Load()
	if _, err := ctrl.ReadShadowManifest("expnet.ms.net", clientVIP, "dev-exp-1"); err == nil {
		t.Fatal("ReadShadowManifest served an expired snapshot while device auth was still valid")
	}
	if ctrl.manifestShadow.pullServedCount.Load() != beforeServed {
		t.Fatal("expired snapshot incremented pullServedCount")
	}
	if ctrl.manifestShadow.pullRejectedCount.Load() != beforeRejected+1 {
		t.Fatal("expired snapshot did not increment pullRejectedCount")
	}
	if hint := ctrl.ManifestShadowHintForNetwork("expnet.ms.net", []string{ManifestShadowCapability}); hint != nil {
		t.Fatalf("expected nil hint for expired snapshot, got %+v", hint)
	}

	// Renewing publishes a valid rev=1 seq=2 snapshot; ReadShadowManifest now succeeds.
	if _, err := ctrl.PublishShadowManifest(ctx, "expnet.ms.net", false); err != nil {
		t.Fatalf("renewing expired snapshot failed: %v", err)
	}
	wire, err := ctrl.ReadShadowManifest("expnet.ms.net", clientVIP, "dev-exp-1")
	if err != nil || len(wire) == 0 {
		t.Fatalf("ReadShadowManifest after renewal failed: err=%v len=%d", err, len(wire))
	}
	if ctrl.manifestShadow.pullServedCount.Load() != beforeServed+1 {
		t.Fatal("renewed snapshot did not increment pullServedCount")
	}

	// Clock-rollback / future-issued snapshot (issued_at > now) must also be
	// rejected on pull so Control matches the client's not-yet-valid rule.
	futureIssued := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Millisecond)
	futureExpires := futureIssued.Add(24 * time.Hour)
	if err := publishShadowManifest(ctx, db, "exp-test", instID, "exp-k1", signingKey, trusted, authMembers, netCfg, futureIssued, futureExpires); err != nil {
		t.Fatalf("publish future-issued snapshot fixture failed: %v", err)
	}
	servedBeforeFuture := ctrl.manifestShadow.pullServedCount.Load()
	rejectedBeforeFuture := ctrl.manifestShadow.pullRejectedCount.Load()
	if _, err := ctrl.ReadShadowManifest("expnet.ms.net", clientVIP, "dev-exp-1"); err == nil {
		t.Fatal("ReadShadowManifest served a future-issued snapshot (issued_at > now)")
	}
	if ctrl.manifestShadow.pullServedCount.Load() != servedBeforeFuture {
		t.Fatal("future-issued snapshot incremented pullServedCount")
	}
	if ctrl.manifestShadow.pullRejectedCount.Load() != rejectedBeforeFuture+1 {
		t.Fatal("future-issued snapshot did not increment pullRejectedCount")
	}
	if hint := ctrl.ManifestShadowHintForNetwork("expnet.ms.net", []string{ManifestShadowCapability}); hint != nil {
		t.Fatalf("expected nil hint for future-issued snapshot, got %+v", hint)
	}
	if _, err := ctrl.PublishShadowManifest(ctx, "expnet.ms.net", false); err == nil {
		t.Fatal("PublishShadowManifest reused or published over a future-issued snapshot")
	}
}

func TestInitialShadowManifestRequiresMatchingAuthority(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	now := time.Unix(1000, 0)
	expiry := now.Add(time.Hour)
	input := store.ShadowManifestInput{NetworkKey: "pilot", Members: []store.ShadowMemberInput{
		{DeviceID: "device", VIP: "10.0.0.2", Key: pub, Expiry: expiry},
	}}
	authority := []manifestAuthorityMember{{deviceID: "device", name: "test", publicKey: pub, expiry: expiry}}
	var previous *manifestEnvelope
	trusted := map[string]ed25519.PublicKey{"test": pub}
	build := func() ([]byte, error) {
		return buildShadowManifest("issuer", "00000000-0000-4000-8000-000000000001", "test",
			key, previous, trusted, input, authority, &pb.ManifestNetworkConfig{}, now, expiry)
	}
	raw, err := build()
	if err != nil {
		t.Fatal(err)
	}
	var envelope manifestEnvelope
	if err := proto.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	if err := verifyManifest(&envelope, map[string]ed25519.PublicKey{"test": pub}); err != nil {
		t.Fatal(err)
	}
	previous = &envelope
	input.Revision, input.Issued = 1, 1
	for i, name := range []string{"test", "renamed"} {
		authority[0].name = name
		raw, err := build()
		if err != nil {
			t.Fatal(err)
		}
		var next manifestEnvelope
		var payload pb.NetworkManifest
		if err := proto.Unmarshal(raw, &next); err != nil {
			t.Fatal(err)
		}
		if err := proto.Unmarshal(next.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Revision != uint64(i+1) || payload.IssuanceSeq != 2 {
			t.Fatalf("wrong revision/issuance: %d/%d", payload.Revision, payload.IssuanceSeq)
		}
	}
	authority = append(authority, manifestAuthorityMember{deviceID: "offline", publicKey: pub, expiry: expiry})
	if _, err := build(); err == nil {
		t.Fatal("published with an authorized member missing its VIP")
	}
	authority = authority[:1]
	input.Members[0].Key = make([]byte, 32)
	if _, err := build(); err == nil {
		t.Fatal("published with a mismatched key")
	}
}
