// SPDX-License-Identifier: Apache-2.0
//go:build !windows && !linux

package bubbleproduction

import (
	"net"
	"os"
)

func brokerUnixPlatformError() error { return nil }

func brokerPeerCredentialsSupported() bool { return false }

func brokerPeerAllowed(_ net.Conn, allowed map[int]bool) bool {
	if allowed == nil {
		return true
	}
	return false
}

func brokerPathOwnedByCurrentUser(_ os.FileInfo) bool { return false }

func brokerCurrentUID() int { return -1 }
