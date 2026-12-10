//go:build linux

package handlers

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

func verifyAdminUnixPeer(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil
	}
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("admin unix peer syscall conn: %w", err)
	}
	var cred *syscall.Ucred
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("admin unix peer control: %w", err)
	}
	if sockErr != nil {
		return fmt.Errorf("admin unix peer ucred: %w", sockErr)
	}
	euid := uint32(os.Geteuid())
	if cred.Uid != 0 && cred.Uid != euid {
		return fmt.Errorf("unauthorized admin unix peer uid=%d (expected 0 or %d)", cred.Uid, euid)
	}
	return nil
}
