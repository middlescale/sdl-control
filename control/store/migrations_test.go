package store

import "testing"

func TestLatestMigrationVersionControlIncludesNetworkInstances(t *testing.T) {
	version, err := LatestMigrationVersion("control")
	if err != nil {
		t.Fatalf("LatestMigrationVersion failed: %v", err)
	}
	if version != "0012_control_gateway_channels" {
		t.Fatalf("unexpected latest control migration %q", version)
	}
}
