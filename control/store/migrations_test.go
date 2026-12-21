package store

import "testing"

func TestLatestMigrationVersionControlIncludesNetworkInstances(t *testing.T) {
	version, err := LatestMigrationVersion("control")
	if err != nil {
		t.Fatalf("LatestMigrationVersion failed: %v", err)
	}
	if version != "0007_control_network_instances" {
		t.Fatalf("unexpected latest control migration %q", version)
	}
}
