package control

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	privateStateFileMode os.FileMode = 0o600
	privateStateDirMode  os.FileMode = 0o700
)

func openPrivateStateFile(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, privateStateFileMode)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || !ok || stat.Nlink != 1 {
			err = fmt.Errorf("refusing non-regular or multiply linked state file %s", path)
		} else if info.Mode() != privateStateFileMode {
			err = f.Chmod(privateStateFileMode)
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func readPrivateStateFile(path string) ([]byte, error) {
	f, err := openPrivateStateFile(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func sealPrivateStateFile(path string) error {
	f, err := openPrivateStateFile(path, os.O_RDONLY)
	if err != nil {
		return err
	}
	return f.Close()
}

func sealPrivateStateDir(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Mode() == os.ModeDir|privateStateDirMode {
		return nil
	}
	return f.Chmod(privateStateDirMode)
}

func writePrivateAtomicFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, privateStateDirMode); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".sdl-state-*")
	if err != nil {
		return fmt.Errorf("create private temporary file: %w", err)
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write state file: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close state file: %w", closeErr)
	}
	return os.Rename(f.Name(), path)
}
