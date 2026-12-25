// SPDX-License-Identifier: Apache-2.0
//go:build !windows && !linux

package bubbleproduction

import (
	"os"
	"testing"
)

func TestBrokerSocketOwnershipFailsClosedWithoutPlatformUID(t *testing.T) {
	if brokerPathOwnedByCurrentUser(os.FileInfo(nil)) {
		t.Fatal("non-Linux POSIX broker socket ownership guard must fail closed")
	}
}
