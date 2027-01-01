package handlers

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"sdl-control/control"

	log "github.com/sirupsen/logrus"
)

const (
	maxAdminUnixRequestBytes = 1 << 20 // 1 MiB
	maxAdminUnixConns        = 64
	adminUnixReadTimeout     = 5 * time.Second
	adminUnixWriteTimeout    = 5 * time.Second
)

func prepareAdminUnixSocketDir(socketPath string) error {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create admin socket directory %s: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat admin socket directory %s: %w", dir, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("admin socket directory %s must be owned by the service user and not writable by group or others", dir)
	}
	return nil
}

func removeStaleAdminUnixSocket(socketPath string) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat existing admin socket path %s: %w", socketPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket path at %s (mode=%v)", socketPath, info.Mode())
	}
	conn, err := net.DialTimeout("unix", socketPath, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("admin socket %s is already listening", socketPath)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("cannot verify stale admin socket %s: %w", socketPath, err)
	}
	current, err := os.Lstat(socketPath)
	if err != nil || !os.SameFile(info, current) {
		return fmt.Errorf("admin socket %s changed during stale check", socketPath)
	}
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale admin socket %s: %w", socketPath, err)
	}
	return nil
}

func listenAdminUnixSocket(socketPath string) (*net.UnixListener, os.FileInfo, error) {
	staging, err := os.MkdirTemp(filepath.Dir(socketPath), ".a")
	if err != nil {
		return nil, nil, err
	}
	defer os.Remove(staging)
	stagedPath := filepath.Join(staging, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: stagedPath, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	defer os.Remove(stagedPath)
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(stagedPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	info, err := os.Lstat(stagedPath)
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	// Publish the already-private socket atomically without replacing another entry.
	if err := os.Link(stagedPath, socketPath); err != nil {
		_ = ln.Close()
		return nil, nil, fmt.Errorf("publish admin socket %s: %w", socketPath, err)
	}
	return ln, info, nil
}

func StartAdminUnixServer(ctx context.Context, ctrl *control.Controller, socketPath string, version string) error {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil
	}
	if err := prepareAdminUnixSocketDir(socketPath); err != nil {
		return err
	}
	if err := removeStaleAdminUnixSocket(socketPath); err != nil {
		return err
	}
	ln, socketInfo, err := listenAdminUnixSocket(socketPath)
	if err != nil {
		return err
	}
	log.Infof("admin unix socket listening on %s", socketPath)
	var closeOnce sync.Once
	closeListener := func() {
		closeOnce.Do(func() {
			if info, err := os.Lstat(socketPath); err == nil && os.SameFile(socketInfo, info) {
				_ = os.Remove(socketPath)
			}
			_ = ln.Close()
		})
	}
	go func() {
		<-ctx.Done()
		closeListener()
	}()
	sem := make(chan struct{}, maxAdminUnixConns)
	slots := newAdminUnixSlotTracker(maxAdminUnixConns)
	if ctrl != nil {
		ctrl.RegisterReadinessCheck("admin_unix_slots", slots.readinessCheck)
	}
	go func() {
		defer closeListener()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
					log.Warnf("admin unix socket temporary accept error: %v", err)
					time.Sleep(100 * time.Millisecond)
					continue
				}
				log.Errorf("admin unix socket accept loop stopped: %v", err)
				return
			}
			select {
			case sem <- struct{}{}:
				slotID := slots.acquire()
				go func(c net.Conn, id uint64) {
					defer func() {
						slots.release(id)
						<-sem
					}()
					handleAdminConn(ctrl, version, c, slots, id)
				}(conn, slotID)
			default:
				// Do not let an overloaded connection block the accept loop on a write.
				slots.recordRejected()
				_ = conn.Close()
			}
		}
	}()
	return nil
}

type adminUnixActiveSlot struct {
	startedAt time.Time
	action    string
}

type adminUnixSlotTracker struct {
	capacity     int
	nextID       atomic.Uint64
	rejected     atomic.Uint64
	lastWarnUnix atomic.Int64

	mu     sync.Mutex
	active map[uint64]adminUnixActiveSlot
}

func newAdminUnixSlotTracker(capacity int) *adminUnixSlotTracker {
	return &adminUnixSlotTracker{
		capacity: capacity,
		active:   make(map[uint64]adminUnixActiveSlot, capacity),
	}
}

func (t *adminUnixSlotTracker) acquire() uint64 {
	id := t.nextID.Add(1)
	t.mu.Lock()
	t.active[id] = adminUnixActiveSlot{
		startedAt: time.Now(),
		action:    "reading_request",
	}
	t.mu.Unlock()
	return id
}

func (t *adminUnixSlotTracker) setAction(id uint64, action string) {
	action = strings.TrimSpace(action)
	if action == "" {
		action = "unknown"
	}
	t.mu.Lock()
	if slot, ok := t.active[id]; ok {
		slot.action = action
		t.active[id] = slot
	}
	t.mu.Unlock()
}

func (t *adminUnixSlotTracker) release(id uint64) {
	t.mu.Lock()
	delete(t.active, id)
	t.mu.Unlock()
}

func (t *adminUnixSlotTracker) recordRejected() {
	t.rejected.Add(1)
	nowSec := time.Now().Unix()
	prev := t.lastWarnUnix.Load()
	if nowSec-prev >= 10 && t.lastWarnUnix.CompareAndSwap(prev, nowSec) {
		_, detail := t.snapshot(time.Now())
		log.Warnf("admin unix socket overloaded; closing new connection %s", detail)
	}
}

func (t *adminUnixSlotTracker) snapshot(now time.Time) (int, string) {
	t.mu.Lock()
	activeCount := len(t.active)
	counts := make(map[string]int, 8)
	var oldest time.Duration
	for _, slot := range t.active {
		counts[slot.action]++
		if age := now.Sub(slot.startedAt); age > oldest {
			oldest = age
		}
	}
	t.mu.Unlock()

	actions := make([]string, 0, len(counts))
	for action, count := range counts {
		actions = append(actions, fmt.Sprintf("%s:%d", action, count))
	}
	sort.Strings(actions)
	actionSummary := "none"
	if len(actions) > 0 {
		actionSummary = strings.Join(actions, ",")
	}
	return activeCount, fmt.Sprintf(
		"active=%d/%d rejected=%d oldest=%s actions=%s",
		activeCount,
		t.capacity,
		t.rejected.Load(),
		oldest.Round(time.Millisecond),
		actionSummary,
	)
}

func (t *adminUnixSlotTracker) readinessCheck() (bool, string) {
	activeCount, detail := t.snapshot(time.Now())
	if activeCount >= t.capacity {
		return false, detail
	}
	return true, ""
}

func writeAdminUnixResponse(conn net.Conn, resp adminResponse) error {
	if err := conn.SetWriteDeadline(time.Now().Add(adminUnixWriteTimeout)); err != nil {
		return err
	}
	return json.NewEncoder(conn).Encode(resp)
}

func readAdminUnixRequestLine(conn net.Conn, maxBytes int64, timeout time.Duration) ([]byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	limited := io.LimitReader(conn, maxBytes+1)
	reader := bufio.NewReader(limited)
	line, err := reader.ReadBytes('\n')
	if int64(len(line)) > maxBytes {
		return nil, errAdminRequestTooLarge
	}
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) > 0 {
			// Require newline-terminated framing; hitting EOF at exact limit without newline means oversized.
			if int64(len(line)) >= maxBytes {
				return nil, errAdminRequestTooLarge
			}
		}
		return nil, err
	}
	return line, nil
}

var errAdminRequestTooLarge = errors.New("request too large")

func handleAdminConn(ctrl *control.Controller, version string, conn net.Conn, slots *adminUnixSlotTracker, slotID uint64) {
	defer conn.Close()
	if err := verifyAdminUnixPeer(conn); err != nil {
		log.Warnf("admin unix socket rejected peer: %v", err)
		_ = writeAdminUnixResponse(conn, adminResponse{OK: false, Error: "unauthorized"})
		return
	}
	line, err := readAdminUnixRequestLine(conn, maxAdminUnixRequestBytes, adminUnixReadTimeout)
	if err != nil {
		if errors.Is(err, errAdminRequestTooLarge) {
			_ = writeAdminUnixResponse(conn, adminResponse{OK: false, Error: "request too large"})
			return
		}
		_ = writeAdminUnixResponse(conn, adminResponse{OK: false, Error: "invalid request"})
		return
	}
	var req adminRequest
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeAdminUnixResponse(conn, adminResponse{OK: false, Error: "invalid json"})
		return
	}
	if slots != nil {
		slots.setAction(slotID, req.Action)
	}
	_ = writeAdminUnixResponse(conn, executeAdminRequest(ctrl, version, req))
}

func selectUpdatedDeviceViews(updated []control.UMAuthDevice, devices []control.DeviceAdminView) []control.DeviceAdminView {
	if len(updated) == 0 {
		return nil
	}
	deviceByKey := make(map[string]control.DeviceAdminView, len(devices))
	for _, device := range devices {
		deviceByKey[device.Group+"\x00"+device.DeviceID] = device
	}
	updatedViews := make([]control.DeviceAdminView, 0, len(updated))
	for _, record := range updated {
		key := record.GroupName + "\x00" + record.DeviceID
		if device, ok := deviceByKey[key]; ok {
			updatedViews = append(updatedViews, device)
			continue
		}
		name := strings.TrimSpace(record.DisplayName)
		if name == "" {
			name = record.DeviceID
		}
		updatedViews = append(updatedViews, control.DeviceAdminView{
			UserID:           record.UserID,
			Group:            record.GroupName,
			Name:             name,
			DeviceID:         record.DeviceID,
			AuthedAtUnix:     record.AuthedAt.Unix(),
			AuthExpireAtUnix: record.AuthExpireAt.Unix(),
			AuthExpired:      !record.AuthExpireAt.IsZero() && time.Now().After(record.AuthExpireAt),
			UpdatedAtUnix:    record.AuthedAt.Unix(),
		})
	}
	return updatedViews
}
