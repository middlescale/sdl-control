package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

func TestNetworkInstanceShadowBindingPostgres(t *testing.T) {
	url := os.Getenv("SDL_TEST_DISPOSABLE_POSTGRES_URL")
	if url == "" {
		t.Skip("requires a fresh disposable PostgreSQL database")
	}
	s, err := Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	for i := 0; i < 2; i++ {
		if err := s.ApplyMigrations(); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	const issuer, id = "test", "00000000-0000-4000-8000-000000000001"
	for i := 0; i < 2; i++ {
		if err := s.CreateNetworkInstance(ctx, issuer, id, "test.network"); err != nil {
			t.Fatal(err)
		}
	}
	expiry := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	if err := s.CheckShadowBindingConflicts(ctx, issuer, id); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("10.0.0.2")
	for i := 0; i < 2; i++ {
		if err := s.RecordShadowBinding(ctx, issuer, id, "device-a", ip, make([]byte, 32), expiry, ^uint64(0)); err != nil {
			t.Fatal(err)
		}
	}
	// Versioned expiry update preserves binding and increments shadow_input_seq.
	extendedExpiry := expiry.Add(time.Hour)
	updated, err := s.UpdateShadowBindingExpiry(ctx, issuer, id, "device-a", ip, make([]byte, 32), extendedExpiry)
	if err != nil || !updated {
		t.Fatalf("expected versioned expiry update to succeed: updated=%v err=%v", updated, err)
	}
	// Repeating same expiry is a no-op.
	updated, err = s.UpdateShadowBindingExpiry(ctx, issuer, id, "device-a", ip, make([]byte, 32), extendedExpiry)
	if err != nil || updated {
		t.Fatalf("expected idempotent expiry update: updated=%v err=%v", updated, err)
	}

	if err := s.CommitShadowManifest(ctx, issuer, id, 0, 0, 0, 1, []byte("stale")); !errors.Is(err, ErrStaleManifestPublication) {
		t.Fatalf("expected stale input to reject publication: %v", err)
	}
	// shadow_input_seq is 2 (initial record + expiry update).
	if err := s.CommitShadowManifest(ctx, issuer, id, 2, 0, 0, 1, []byte("first")); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadShadowManifest(ctx, issuer, "test.network", "device-a", ip, make([]byte, 32))
	if err != nil || string(got) != "first" {
		t.Fatalf("read published envelope: %q %v", got, err)
	}
	if _, err := s.ReadShadowManifest(ctx, issuer, "test.network", "device-b", ip, make([]byte, 32)); err == nil {
		t.Fatal("unbound device read the envelope")
	}
	if err := s.CommitShadowManifest(ctx, issuer, id, 2, 0, 0, 1, []byte("duplicate")); !errors.Is(err, ErrStaleManifestPublication) {
		t.Fatalf("expected reused sequence to reject publication: %v", err)
	}
	for _, claim := range []struct {
		device string
		ip     netip.Addr
	}{
		{"device-b", ip},
		{"device-a", netip.MustParseAddr("10.0.0.3")},
	} {
		err := s.RecordShadowBinding(ctx, issuer, id, claim.device, claim.ip, make([]byte, 32), extendedExpiry, 1)
		if !errors.Is(err, ErrManifestBindingConflict) {
			t.Fatalf("expected conflict, got %v", err)
		}
	}
	if err := s.CommitShadowManifest(ctx, issuer, id, 2, 1, 1, 1, []byte("blocked")); !errors.Is(err, ErrStaleManifestPublication) {
		t.Fatalf("expected conflicted instance to reject publication: %v", err)
	}
	if _, err := s.ReadShadowManifest(ctx, issuer, "test.network", "device-a", ip, make([]byte, 32)); err == nil {
		t.Fatal("read an envelope after a binding conflict")
	}
	reopened, err := Open(url)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	if err := reopened.CheckShadowBindingConflicts(ctx, issuer, id); !errors.Is(err, ErrManifestBindingConflict) {
		t.Fatalf("expected persisted conflict across connections, got %v", err)
	}
}

func TestNetworkInstanceConcurrentCreateRetireAndPoolRestorePostgres(t *testing.T) {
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
	const issuer = "concurrent-test"
	const netKey = "race.ms.net"

	// 1. Concurrent first creation must converge on a single committed UUID.
	const workers = 16
	ids := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			candidate := fmt.Sprintf("00000000-0000-4000-8000-%012x", idx+100)
			id, _, err := s.EnsureNetworkInstance(ctx, issuer, netKey, candidate)
			ids[idx] = id
			errs[idx] = err
		}(i)
	}
	wg.Wait()
	winner := ""
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed EnsureNetworkInstance: %v", i, errs[i])
		}
		if winner == "" {
			winner = ids[i]
		} else if ids[i] != winner {
			t.Fatalf("concurrent create diverged: got %s vs %s", ids[i], winner)
		}
	}

	// 2. Bind two devices, retire one into cooldown, verify cooldown blocks reuse
	// and RehearseAddressPoolRestore reconstructs both active and cooling VIPs.
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(2 * time.Hour)
	ipA := netip.MustParseAddr("10.26.0.2")
	ipB := netip.MustParseAddr("10.26.0.3")
	keyA := make([]byte, 32)
	keyA[0] = 1
	keyB := make([]byte, 32)
	keyB[0] = 2
	if err := s.RecordShadowBinding(ctx, issuer, winner, "dev-a", ipA, keyA, expiry, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordShadowBinding(ctx, issuer, winner, "dev-b", ipB, keyB, expiry, 1); err != nil {
		t.Fatal(err)
	}
	cooldownUntil := now.Add(time.Hour)
	retired, err := s.RetireShadowBinding(ctx, issuer, winner, "dev-b", cooldownUntil)
	if err != nil || !retired {
		t.Fatalf("RetireShadowBinding failed: retired=%v err=%v", retired, err)
	}
	// Attempting to allocate ipB during cooldown must be rejected.
	keyC := make([]byte, 32)
	keyC[0] = 3
	if err := s.RecordShadowBinding(ctx, issuer, winner, "dev-c", ipB, keyC, expiry, 1); !errors.Is(err, ErrManifestBindingConflict) {
		t.Fatalf("expected cooldown conflict for %s, got %v", ipB, err)
	}
	pool, err := s.RehearseAddressPoolRestore(ctx, issuer, winner, now)
	if err != nil {
		t.Fatalf("RehearseAddressPoolRestore failed: %v", err)
	}
	if pool.ActiveBindings["dev-a"] != ipA || len(pool.ActiveBindings) != 1 {
		t.Fatalf("unexpected active pool restore: %+v", pool.ActiveBindings)
	}
	if _, ok := pool.CooldownVIPs[ipB]; !ok {
		t.Fatalf("expected %s in cooldown restore set: %+v", ipB, pool.CooldownVIPs)
	}

	// 3. Retire instance & recreate same management name with a brand-new UUID.
	if err := s.RetireNetworkInstance(ctx, issuer, winner); err != nil {
		t.Fatalf("RetireNetworkInstance failed: %v", err)
	}
	// Re-provisioning the retired UUID must fail.
	if err := s.CreateNetworkInstance(ctx, issuer, winner, netKey); !errors.Is(err, ErrManifestBindingConflict) {
		t.Fatalf("expected retired UUID recreation to fail, got %v", err)
	}
	const replacementUUID = "00000000-0000-4000-8000-000000009999"
	recreated, created, err := s.EnsureNetworkInstance(ctx, issuer, netKey, replacementUUID)
	if err != nil || !created || recreated != replacementUUID {
		t.Fatalf("expected clean same-name recreate: id=%s created=%v err=%v", recreated, created, err)
	}
	summary, err := s.GetNetworkInstanceSummary(ctx, issuer, replacementUUID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Revision != 0 || summary.IssuanceSeq != 0 || summary.ConflictBlocked || summary.BoundMemberCount != 0 {
		t.Fatalf("recreated instance inherited stale state: %+v", summary)
	}
}
