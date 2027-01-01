package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newAdminTestSocketDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAdminUnixRefusesNonSocketRegularFileAndSymlink(t *testing.T) {
	dir := newAdminTestSocketDir(t)

	// 1. Regular file must not be removed.
	regularPath := filepath.Join(dir, "regular.sock")
	if err := os.WriteFile(regularPath, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write regular file failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := StartAdminUnixServer(ctx, nil, regularPath, "test-version"); err == nil {
		t.Fatal("expected StartAdminUnixServer to refuse removing a regular file")
	}
	got, err := os.ReadFile(regularPath)
	if err != nil || string(got) != "keep-me" {
		t.Fatalf("expected regular file to remain untouched, got=%q err=%v", string(got), err)
	}

	// 2. Symlink must not be removed or followed.
	targetPath := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(targetPath, []byte("target-data"), 0o644); err != nil {
		t.Fatalf("write target file failed: %v", err)
	}
	symlinkPath := filepath.Join(dir, "link.sock")
	if err := os.Symlink(targetPath, symlinkPath); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	if err := StartAdminUnixServer(ctx, nil, symlinkPath, "test-version"); err == nil {
		t.Fatal("expected StartAdminUnixServer to refuse removing a symlink")
	}
	if info, err := os.Lstat(symlinkPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink to remain intact, info=%v err=%v", info, err)
	}
	targetInfo, err := os.Stat(targetPath)
	if err != nil || targetInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected symlink target permissions to remain untouched, info=%v err=%v", targetInfo, err)
	}
}

func TestAdminUnixSocketPermissionsAndOversizedRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socketPath := filepath.Join(newAdminTestSocketDir(t), "admin.sock")
	if err := StartAdminUnixServer(ctx, nil, socketPath, "0.8.1-test"); err != nil {
		t.Fatalf("StartAdminUnixServer failed: %v", err)
	}

	info, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatalf("lstat socket failed: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected unix socket mode, got %v", info.Mode())
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected socket perm 0600, got %04o", info.Mode().Perm())
	}

	// 1. Oversized request must be rejected cleanly without hanging or OOM.
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial unix socket failed: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	oversized := append(bytes.Repeat([]byte("a"), maxAdminUnixRequestBytes+64), '\n')
	_, _ = conn.Write(oversized)
	var resp adminResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		_ = conn.Close()
		t.Fatalf("decode oversized response failed: %v", err)
	}
	_ = conn.Close()
	if resp.OK || resp.Error != "request too large" {
		t.Fatalf("expected request too large error, got %+v", resp)
	}

	// 2. Subsequent legitimate request must still succeed.
	conn2, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial unix socket (2) failed: %v", err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn2.Write([]byte(`{"action":"version"}` + "\n")); err != nil {
		t.Fatalf("write version request failed: %v", err)
	}
	var resp2 adminResponse
	if err := json.NewDecoder(conn2).Decode(&resp2); err != nil {
		t.Fatalf("decode version response failed: %v", err)
	}
	if !resp2.OK || resp2.Version != "0.8.1-test" {
		t.Fatalf("expected ok version response, got %+v", resp2)
	}
}

func TestReadAdminUnixRequestLineEnforcesTimeout(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte(`{"action":"version"`))
	}()

	_, err := readAdminUnixRequestLine(serverConn, 1024, 50*time.Millisecond)
	if err == nil {
		t.Fatal("expected read deadline error on stalled client")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected timeout error, got %v", err)
	}
}

func TestAdminUnixRejectsUnsafeDirectory(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := newAdminTestSocketDir(t)
	public := filepath.Join(dir, "public")
	if err := os.Mkdir(public, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0o770); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, parent := range []string{public, alias} {
		if err := StartAdminUnixServer(ctx, nil, filepath.Join(parent, "admin.sock"), "test"); err == nil {
			t.Fatalf("accepted unsafe parent %s", parent)
		}
	}
}

func TestAdminUnixDoesNotReplaceLiveSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socketPath := filepath.Join(newAdminTestSocketDir(t), "a.sock")
	// Leave a socket inode without a listening process, as after a crash.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	if err := StartAdminUnixServer(ctx, nil, socketPath, "first"); err != nil {
		t.Fatalf("failed to replace stale socket: %v", err)
	}
	if err := StartAdminUnixServer(ctx, nil, socketPath, "second"); err == nil {
		t.Fatal("second server replaced a live socket")
	}
	conn, err := net.DialTimeout("unix", socketPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("{\"action\":\"version\"}\n")); err != nil {
		t.Fatal(err)
	}
	var resp adminResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil || !resp.OK || resp.Version != "first" {
		t.Fatalf("original listener did not answer: response=%+v err=%v", resp, err)
	}
}

func TestAdminUnixSlotTrackerDetectsSaturationAndRecovers(t *testing.T) {
	tracker := newAdminUnixSlotTracker(2)
	if ok, detail := tracker.readinessCheck(); !ok || detail != "" {
		t.Fatalf("expected healthy when empty, got ok=%v detail=%q", ok, detail)
	}
	id1 := tracker.acquire()
	tracker.setAction(id1, "list_device")
	if ok, _ := tracker.readinessCheck(); !ok {
		t.Fatal("expected healthy with 1/2 slots occupied")
	}
	id2 := tracker.acquire()
	tracker.setAction(id2, "list_gateway")
	tracker.recordRejected()

	ok, detail := tracker.readinessCheck()
	if ok {
		t.Fatal("expected unhealthy when 2/2 slots occupied")
	}
	if !strings.Contains(detail, "active=2/2") ||
		!strings.Contains(detail, "rejected=1") ||
		!strings.Contains(detail, "list_device:1") ||
		!strings.Contains(detail, "list_gateway:1") {
		t.Fatalf("unexpected diagnostic detail: %q", detail)
	}

	tracker.release(id1)
	if ok, detail := tracker.readinessCheck(); !ok || detail != "" {
		t.Fatalf("expected recovery after releasing a slot, got ok=%v detail=%q", ok, detail)
	}
	tracker.release(id2)
}
