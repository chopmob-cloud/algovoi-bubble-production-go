// SPDX-License-Identifier: Apache-2.0
//go:build linux

package bubbleproduction

import (
	"net"
	"os"
	"syscall"
)

func brokerUnixPlatformError() error { return nil }

func brokerPeerCredentialsSupported() bool { return true }

func brokerPeerAllowed(conn net.Conn, allowed map[int]bool) bool {
	if allowed == nil {
		return true
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return false
	}
	uid := -1
	credErr := raw.Control(func(fd uintptr) {
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil || cred == nil {
			uid = -1
			return
		}
		uid = int(cred.Uid)
	})
	if credErr != nil || uid < 0 {
		return false
	}
	return allowed[uid]
}

func brokerPathOwnedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == os.Geteuid()
}

func brokerCurrentUID() int { return os.Geteuid() }
