// SPDX-License-Identifier: Apache-2.0
//go:build windows

package bubbleproduction

import (
	"net"
	"os"
)

func brokerUnixPlatformError() error {
	return &BrokerError{Message: "AF_UNIX is unavailable on this platform"}
}

func brokerPeerCredentialsSupported() bool { return false }

func brokerPeerAllowed(_ net.Conn, allowed map[int]bool) bool {
	if allowed == nil {
		return true
	}
	return false
}

func brokerPathOwnedByCurrentUser(_ os.FileInfo) bool { return true }

func brokerCurrentUID() int { return -1 }
