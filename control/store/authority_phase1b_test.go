package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestGatewayAuthorizationCASAndRevokeGuardPostgres(t *testing.T) {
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
	const issuer, gwID = "test-011-gw-cas", "gw-https-1"
	pubKey := make([]byte, 32)
	pubKey[0] = 0x42

	inserted, err := s.InsertGatewayAuthorizationIfAbsent(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID,
		Endpoint:          "gw.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		AuthSeq:           1,
		SignedGatewayAuth: []byte("sig-v1"),
		Approved:          true,
	})
	if err != nil || !inserted {
		t.Fatalf("initial insert failed: inserted=%v err=%v", inserted, err)
	}

	// Duplicate insert must not overwrite.
	inserted, err = s.InsertGatewayAuthorizationIfAbsent(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID,
		Endpoint:          "gw.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		AuthSeq:           2,
		SignedGatewayAuth: []byte("sig-dup"),
		Approved:          true,
	})
	if err != nil || inserted {
		t.Fatalf("duplicate insert must be ignored: inserted=%v err=%v", inserted, err)
	}

	// Wrong expectedPrevAuthSeq must fail.
	renewed, err := s.RenewGatewayAuthorization(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID,
		Endpoint:          "gw.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		AuthSeq:           3,
		SignedGatewayAuth: []byte("sig-wrong"),
		Approved:          true,
	}, 2)
	if err != nil || renewed {
		t.Fatalf("mismatched prev auth_seq renew must fail: renewed=%v err=%v", renewed, err)
	}

	// Matching expectedPrevAuthSeq=1 must advance to 2.
	renewed, err = s.RenewGatewayAuthorization(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID,
		Endpoint:          "gw.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		AuthSeq:           2,
		SignedGatewayAuth: []byte("sig-v2"),
		Approved:          true,
	}, 1)
	if err != nil || !renewed {
		t.Fatalf("matching prev auth_seq renew failed: renewed=%v err=%v", renewed, err)
	}

	// Transactional rollback: signing failure in step 2 must roll back step 1.
	_, err = s.RevokeGatewayAndRecordRevocation(
		ctx, issuer, gwID, "gw.example.com:443", time.Now().UTC(), 4, time.Now().UTC().Add(time.Hour),
		func(seq uint64) ([]byte, error) {
			return nil, errors.New("simulated signing failure")
		},
	)
	if err == nil {
		t.Fatalf("expected signing failure to fail transactional revocation")
	}
	stillActive, err := s.GetGatewayAuthorization(ctx, issuer, gwID)
	if err != nil {
		t.Fatalf("GetGatewayAuthorization after rollback: %v", err)
	}
	if !stillActive.Approved || stillActive.RevokedAt != nil {
		t.Fatalf("step 1 was not rolled back after step 2 failure: %+v", stillActive)
	}

	// Atomic revoke commits both authorization tombstone and revocation record.
	if _, err := s.RevokeGatewayAndRecordRevocation(
		ctx, issuer, gwID, "gw.example.com:443", time.Now().UTC(), 4, time.Now().UTC().Add(time.Hour),
		func(seq uint64) ([]byte, error) {
			return []byte("signed-revocation"), nil
		},
	); err != nil {
		t.Fatalf("RevokeGatewayAndRecordRevocation: %v", err)
	}

	// Renew on revoked row must fail and must not clobber revocation state.
	renewed, err = s.RenewGatewayAuthorization(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwID,
		Endpoint:          "gw.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		AuthSeq:           3,
		SignedGatewayAuth: []byte("sig-on-revoked"),
		Approved:          true,
	}, 2)
	if err != nil || renewed {
		t.Fatalf("revoked row renew must fail: renewed=%v err=%v", renewed, err)
	}
	got, err := s.GetGatewayAuthorization(ctx, issuer, gwID)
	if err != nil {
		t.Fatalf("GetGatewayAuthorization: %v", err)
	}
	if got.Approved || got.RevokedAt == nil || got.AuthSeq != 2 {
		t.Fatalf("revoked row was modified: %+v", got)
	}

	// Revoking an absent gateway inserts a revoked tombstone that blocks first-time auth.
	const gwNever = "gw-never-authed"
	if _, err := s.RevokeGatewayAndRecordRevocation(
		ctx, issuer, gwNever, "never.example.com:443", time.Now().UTC(), 4, time.Now().UTC().Add(time.Hour),
		func(seq uint64) ([]byte, error) {
			return []byte("signed-revocation"), nil
		},
	); err != nil {
		t.Fatalf("tombstone revoke failed: %v", err)
	}
	inserted, err = s.InsertGatewayAuthorizationIfAbsent(ctx, GatewayAuthorizationRecord{
		Issuer:            issuer,
		GatewayID:         gwNever,
		Endpoint:          "never.example.com:443",
		GatewayPubKey:     pubKey,
		Capabilities:      []string{"https_tunnel_relay_v1"},
		AuthSeq:           1,
		SignedGatewayAuth: []byte("late-first-auth"),
		Approved:          true,
	})
	if err != nil || inserted {
		t.Fatalf("late first-time auth must be blocked by tombstone: inserted=%v err=%v", inserted, err)
	}
}
