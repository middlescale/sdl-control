//go:build !linux

package handlers

import "net"

func verifyAdminUnixPeer(_ net.Conn) error {
	return nil
}
