package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestUpdateGatewayAuthorizationChannelsGuardPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a fresh disposable PostgreSQL database")
	}
	s, err := Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	if err := s.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const issuer, gwID = "test-gw-channels", "gw-https-1"
	pubKey := make([]byte, 32)
	pubKey[0] = 0x42

	// Seed a legacy pre-0012 style row with empty Channels and auth_seq=3.
	if _, err := s.UpsertGatewayAuthorization(ctx, GatewayAuthorizationRecord{
		Issuer:        issuer,
		GatewayID:     gwID,
		Endpoint:      "gw.example.com:443",
		GatewayPubKey: pubKey,
		Capabilities:  []string{"https_tunnel_relay_v1"},
		AuthSeq:       3,
		Approved:      true,
	}); err != nil {
		t.Fatalf("seed gateway authorization: %v", err)
	}

	httpsChannels := []PersistedGatewayChannel{{
		Kind:       "https",
		Addr:       "https://gw.example.com:443/gateway",
		ServerName: "edge-sni.example.com",
	}}

	// Wrong auth_seq must not update.
	updated, err := s.UpdateGatewayAuthorizationChannels(ctx, issuer, gwID, 2, httpsChannels)
	if err != nil || updated {
		t.Fatalf("expected mismatched auth_seq to skip update: updated=%v err=%v", updated, err)
	}

	// Matching auth_seq + approved=true + revoked_at IS NULL must update channels.
	updated, err = s.UpdateGatewayAuthorizationChannels(ctx, issuer, gwID, 3, httpsChannels)
	if err != nil || !updated {
		t.Fatalf("expected matching auth_seq to update channels: updated=%v err=%v", updated, err)
	}
	got, err := s.GetGatewayAuthorization(ctx, issuer, gwID)
	if err != nil {
		t.Fatalf("GetGatewayAuthorization: %v", err)
	}
	if len(got.Channels) != 1 || got.Channels[0].Kind != "https" || got.Channels[0].Addr != "https://gw.example.com:443/gateway" || got.Channels[0].ServerName != "edge-sni.example.com" {
		t.Fatalf("unexpected persisted channels: %+v", got.Channels)
	}

	// Concurrent admin delist/revocation sets approved=false and revoked_at!=nil.
	revokedAt := time.Now().UTC().Truncate(time.Microsecond)
	got.Approved = false
	got.RevokedAt = &revokedAt
	if _, err := s.UpsertGatewayAuthorization(ctx, got); err != nil {
		t.Fatalf("revoke gateway authorization: %v", err)
	}

	// Stale channel backfill MUST NOT succeed or overwrite approved/revoked_at.
	newChannels := []PersistedGatewayChannel{{
		Kind:       "https",
		Addr:       "https://gw.example.com:443/gateway",
		ServerName: "stale-overwrite.example.com",
	}}
	updated, err = s.UpdateGatewayAuthorizationChannels(ctx, issuer, gwID, 3, newChannels)
	if err != nil || updated {
		t.Fatalf("expected revoked row to reject channel backfill: updated=%v err=%v", updated, err)
	}
	after, err := s.GetGatewayAuthorization(ctx, issuer, gwID)
	if err != nil {
		t.Fatalf("GetGatewayAuthorization after revoke: %v", err)
	}
	if after.Approved || after.RevokedAt == nil {
		t.Fatalf("revocation state was clobbered: approved=%v revoked_at=%v", after.Approved, after.RevokedAt)
	}
	if len(after.Channels) != 1 || after.Channels[0].ServerName != "edge-sni.example.com" {
		t.Fatalf("channels should remain unchanged after rejected update: %+v", after.Channels)
	}

	// InsertGatewayAuthorizationIfAbsent MUST NOT overwrite an existing/revoked row.
	inserted, err := s.InsertGatewayAuthorizationIfAbsent(ctx, GatewayAuthorizationRecord{
		Issuer:        issuer,
		GatewayID:     gwID,
		Endpoint:      "gw.example.com:443",
		GatewayPubKey: pubKey,
		Capabilities:  []string{"https_tunnel_relay_v1"},
		Channels:      newChannels,
		AuthSeq:       1,
		Approved:      true,
	})
	if err != nil || inserted {
		t.Fatalf("expected InsertGatewayAuthorizationIfAbsent to reject existing revoked row: inserted=%v err=%v", inserted, err)
	}

	// RenewGatewayAuthorization MUST NOT succeed or clobber a revoked row.
	renewed, err := s.RenewGatewayAuthorization(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID,
		Endpoint:          "gw.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		Channels:          newChannels,
		AuthSeq:           4,
		SignedGatewayAuth: []byte("renewed-on-revoked"),
		Approved:          true,
	}, 3)
	if err != nil || renewed {
		t.Fatalf("expected RenewGatewayAuthorization to reject revoked row: renewed=%v err=%v", renewed, err)
	}
	afterRenew, err := s.GetGatewayAuthorization(ctx, issuer, gwID)
	if err != nil {
		t.Fatalf("GetGatewayAuthorization after rejected renew: %v", err)
	}
	if afterRenew.Approved || afterRenew.RevokedAt == nil || afterRenew.AuthSeq != 3 {
		t.Fatalf("revoked row was modified by rejected renew: %+v", afterRenew)
	}

	// Fresh gateway lifecycle: insert-if-absent -> conditional renew (reject wrong seq, accept matching seq).
	const gwID2 = "gw-https-2"
	inserted, err = s.InsertGatewayAuthorizationIfAbsent(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID2,
		Endpoint:          "gw2.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		Channels:          httpsChannels,
		AuthSeq:           1,
		SignedGatewayAuth: []byte("sig-v1"),
		Approved:          true,
	})
	if err != nil || !inserted {
		t.Fatalf("expected initial InsertGatewayAuthorizationIfAbsent to succeed: inserted=%v err=%v", inserted, err)
	}
	// Wrong expectedPrevAuthSeq must fail.
	renewed, err = s.RenewGatewayAuthorization(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID2,
		Endpoint:          "gw2.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		Channels:          httpsChannels,
		AuthSeq:           3,
		SignedGatewayAuth: []byte("sig-v3"),
		Approved:          true,
	}, 2)
	if err != nil || renewed {
		t.Fatalf("expected mismatched prev auth_seq renew to fail: renewed=%v err=%v", renewed, err)
	}
	// Matching expectedPrevAuthSeq=1 must advance to 2.
	renewed, err = s.RenewGatewayAuthorization(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID2,
		Endpoint:          "gw2.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		Channels:          newChannels,
		AuthSeq:           2,
		SignedGatewayAuth: []byte("sig-v2"),
		Approved:          true,
	}, 1)
	if err != nil || !renewed {
		t.Fatalf("expected matching prev auth_seq renew to succeed: renewed=%v err=%v", renewed, err)
	}
	got2, err := s.GetGatewayAuthorization(ctx, issuer, gwID2)
	if err != nil {
		t.Fatalf("GetGatewayAuthorization(gw2): %v", err)
	}
	if got2.AuthSeq != 2 || string(got2.SignedGatewayAuth) != "sig-v2" || !got2.Approved || got2.RevokedAt != nil {
		t.Fatalf("unexpected renewed row: %+v", got2)
	}

	// Transactional atomicity: if revocation signing fails during step 2,
	// step 1 (um_gateway_authorizations) MUST roll back and stay approved.
	_, err = s.RevokeGatewayAndRecordRevocation(
		ctx, issuer, gwID2, "gw2.example.com:443", time.Now().UTC(), 4, time.Now().UTC().Add(time.Hour),
		func(seq uint64) ([]byte, error) {
			return nil, errors.New("simulated signing failure")
		},
	)
	if err == nil {
		t.Fatalf("expected signing failure to fail transactional revocation")
	}
	stillActive, err := s.GetGatewayAuthorization(ctx, issuer, gwID2)
	if err != nil {
		t.Fatalf("GetGatewayAuthorization(gw2 after rollback): %v", err)
	}
	if !stillActive.Approved || stillActive.RevokedAt != nil {
		t.Fatalf("step 1 was not rolled back after step 2 failure: %+v", stillActive)
	}

	// Revoking an absent gateway MUST insert a persisted revoked tombstone so
	// concurrent/subsequent InsertGatewayAuthorizationIfAbsent cannot create an approved row.
	const gwIDNeverSeen = "gw-never-authed"
	revRec, err := s.RevokeGatewayAndRecordRevocation(
		ctx, issuer, gwIDNeverSeen, "never.example.com:443", time.Now().UTC(), 4, time.Now().UTC().Add(time.Hour),
		func(seq uint64) ([]byte, error) {
			return []byte("signed-revocation-payload"), nil
		},
	)
	if err != nil || revRec == nil || revRec.RevocationSeq == 0 {
		t.Fatalf("expected tombstone + revocation commit to succeed: rec=%+v err=%v", revRec, err)
	}
	inserted, err = s.InsertGatewayAuthorizationIfAbsent(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwIDNeverSeen,
		Endpoint:          "never.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		Channels:          httpsChannels,
		AuthSeq:           1,
		SignedGatewayAuth: []byte("late-first-auth"),
		Approved:          true,
	})
	if err != nil || inserted {
		t.Fatalf("late first-time auth must be blocked by revoked tombstone: inserted=%v err=%v", inserted, err)
	}
	tombstone, err := s.GetGatewayAuthorization(ctx, issuer, gwIDNeverSeen)
	if err != nil {
		t.Fatalf("GetGatewayAuthorization(tombstone): %v", err)
	}
	if tombstone.Approved || tombstone.RevokedAt == nil {
		t.Fatalf("expected revoked tombstone in DB, got %+v", tombstone)
	}
}
