package control

import (
	"os"
	"path/filepath"
	"testing"
)

func assertPrivateMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != mode {
		t.Fatalf("%s: permissions %04o, want %04o", path, info.Mode().Perm(), mode)
	}
}

func TestJSONStoresSealExistingFilesAndWritePrivately(t *testing.T) {
	for _, tc := range []struct {
		name string
		load func(string) error
		save func(string) error
	}{
		{"um.json", func(path string) error { _, err := NewJSONUMStore(path).Load(); return err }, func(path string) error { return NewJSONUMStore(path).Save(UMSnapshot{}) }},
		{"gateways.json", func(path string) error { _, err := NewJSONGatewayStore(path).Load(); return err }, func(path string) error { return NewJSONGatewayStore(path).Save(GatewayStoreSnapshot{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacyDir := t.TempDir()
			legacy := filepath.Join(legacyDir, tc.name)
			for _, path := range []string{legacy, legacy + ".tmp"} {
				if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := tc.load(legacy); err != nil {
				t.Fatal(err)
			}
			assertPrivateMode(t, legacy, 0o600)
			assertPrivateMode(t, legacy+".tmp", 0o600)

			dir := filepath.Join(t.TempDir(), "state")
			file := filepath.Join(dir, tc.name)
			if err := tc.save(file); err != nil {
				t.Fatal(err)
			}
			assertPrivateMode(t, dir, 0o700)
			assertPrivateMode(t, file, 0o600)
		})
	}
}

func TestPrivateAtomicWriteIgnoresLegacyTempPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "um.json")
	if err := os.Symlink(target, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateAtomicFile(path, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	assertPrivateMode(t, path, 0o600)
	if data, err := os.ReadFile(target); err != nil || string(data) != "original" {
		t.Fatalf("legacy temporary link target changed: %q (%v)", data, err)
	}
	if err := os.Link(path, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateStateFile(path); err == nil {
		t.Fatal("accepted a multiply linked live state file")
	}
}

func TestDebugStoreProtectsExistingTreeAndNewWatchFiles(t *testing.T) {
	base := filepath.Join(t.TempDir(), "debug")
	legacyDir := filepath.Join(base, "old-group", "old-device")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(legacyDir, "latest.json")
	if err := os.WriteFile(legacy, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	store := NewDebugSnapshotStore(base, 20)
	if err := store.sealExisting(); err != nil {
		t.Fatal(err)
	}
	assertPrivateMode(t, base, 0o700)
	assertPrivateMode(t, legacyDir, 0o700)
	assertPrivateMode(t, legacy, 0o600)

	session, err := store.StartWatch(DebugWatchSession{WatchID: 1, Group: "test-group", DeviceID: "test-device"})
	if err != nil {
		t.Fatal(err)
	}
	// An old events file is appended in place and must be tightened too.
	if err := os.WriteFile(session.EventsPath, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendWatchEvent(session, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishWatch(session, 1); err != nil {
		t.Fatal(err)
	}
	assertPrivateMode(t, session.SessionDir, 0o700)
	for _, name := range []string{"metadata.json", "latest-watch.json", "events.jsonl", "stopped.json"} {
		assertPrivateMode(t, filepath.Join(session.SessionDir, name), 0o600)
	}
}
