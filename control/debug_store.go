package control

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type DebugSnapshotStore struct {
	baseDir       string
	keepPerDevice int
	mu            sync.Mutex
}

func NewDebugSnapshotStore(baseDir string, keepPerDevice int) *DebugSnapshotStore {
	if keepPerDevice <= 0 {
		keepPerDevice = 20
	}
	if baseDir = strings.TrimSpace(baseDir); baseDir != "" {
		baseDir = filepath.Clean(baseDir)
	}
	return &DebugSnapshotStore{
		baseDir:       baseDir,
		keepPerDevice: keepPerDevice,
	}
}

// Protect the existing dedicated debug tree, including inactive snapshots.
func (s *DebugSnapshotStore) sealExisting() error {
	if s.baseDir == "." || filepath.Dir(s.baseDir) == s.baseDir {
		return fmt.Errorf("debug storage requires a dedicated directory")
	}
	if _, err := os.Lstat(s.baseDir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if err := sealPrivateStateDir(s.baseDir); err != nil {
		return err
	}
	return filepath.WalkDir(s.baseDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || path == s.baseDir {
			return err
		}
		if entry.IsDir() {
			return sealPrivateStateDir(path)
		}
		return sealPrivateStateFile(path)
	})
}

func (s *DebugSnapshotStore) ensureDir(dir string) error {
	if s.baseDir == "." || filepath.Dir(s.baseDir) == s.baseDir || filepath.Dir(dir) == dir {
		return fmt.Errorf("debug storage requires a dedicated directory")
	}
	if dir != s.baseDir {
		if err := s.ensureDir(filepath.Dir(dir)); err != nil {
			return err
		}
	}
	if dir == s.baseDir {
		if err := os.MkdirAll(dir, privateStateDirMode); err != nil {
			return err
		}
	} else if err := os.Mkdir(dir, privateStateDirMode); err != nil && !os.IsExist(err) {
		return err
	}
	return sealPrivateStateDir(dir)
}

func (s *DebugSnapshotStore) Save(result DebugCollectResult) (string, error) {
	if s == nil || strings.TrimSpace(s.baseDir) == "" {
		return "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	deviceDir := filepath.Join(
		s.baseDir,
		sanitizeDebugPathPart(result.Group, "unknown-group"),
		fmt.Sprintf(
			"%s__%s",
			sanitizeDebugPathPart(result.Name, "unknown-name"),
			sanitizeDebugPathPart(firstNonEmptyDebug(result.DeviceID, result.VirtualIP), "unknown-device"),
		),
	)
	if err := s.ensureDir(deviceDir); err != nil {
		return "", fmt.Errorf("mkdir debug snapshot dir: %w", err)
	}

	collectedAt := result.CollectedAtUnixMs
	if collectedAt <= 0 {
		collectedAt = time.Now().UnixMilli()
	}
	fileName := fmt.Sprintf(
		"%d__%s.json",
		collectedAt,
		sanitizeDebugPathPart(result.VirtualIP, "unknown-ip"),
	)
	filePath := filepath.Join(deviceDir, fileName)
	if err := writePrivateAtomicFile(filePath, []byte(result.SnapshotJSON)); err != nil {
		return "", err
	}
	if err := writePrivateAtomicFile(filepath.Join(deviceDir, "latest.json"), []byte(result.SnapshotJSON)); err != nil {
		return "", err
	}
	if err := s.pruneDeviceDir(deviceDir); err != nil {
		return "", err
	}
	return filePath, nil
}

func (s *DebugSnapshotStore) pruneDeviceDir(deviceDir string) error {
	entries, err := os.ReadDir(deviceDir)
	if err != nil {
		return fmt.Errorf("read debug snapshot dir: %w", err)
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "latest.json" || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		files = append(files, entry.Name())
	}
	sort.Strings(files)
	for len(files) > s.keepPerDevice {
		removeName := files[0]
		files = files[1:]
		if err := os.Remove(filepath.Join(deviceDir, removeName)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove old debug snapshot %s: %w", removeName, err)
		}
	}
	return nil
}

func sanitizeDebugPathPart(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	value = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r
		case r >= 'A' && r <= 'Z':
			return r
		case r >= '0' && r <= '9':
			return r
		case r == '.', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}, value)
	value = strings.Trim(value, "._-")
	if value == "" {
		return fallback
	}
	return value
}

func firstNonEmptyDebug(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
