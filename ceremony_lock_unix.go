// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package bubbleproduction

import (
	"errors"
	"os"
	"syscall"
)

func ceremonyLockFile(handle *os.File) error {
	for {
		err := syscall.Flock(int(handle.Fd()), syscall.LOCK_EX)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func ceremonyUnlockFile(handle *os.File) error {
	return syscall.Flock(int(handle.Fd()), syscall.LOCK_UN)
}
