package store

import "testing"

func TestLatestMigrationVersionControlIncludesNetworkInstances(t *testing.T) {
	version, err := LatestMigrationVersion("control")
	if err != nil {
		t.Fatalf("LatestMigrationVersion failed: %v", err)
	}
	if version != "0011_control_phase5_retirement" {
		t.Fatalf("unexpected latest control migration %q", version)
	}
}
