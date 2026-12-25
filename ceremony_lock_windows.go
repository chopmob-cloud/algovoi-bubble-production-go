// SPDX-License-Identifier: Apache-2.0
//go:build windows

package bubbleproduction

import (
	"os"

	"golang.org/x/sys/windows"
)

func ceremonyLockFile(handle *os.File) error {
	info, err := handle.Stat()
	if err == nil && info.Size() == 0 {
		if _, err := handle.WriteAt([]byte{0}, 0); err != nil {
			return err
		}
		if err := handle.Sync(); err != nil {
			return err
		}
	}
	var overlapped windows.Overlapped
	return windows.LockFileEx(windows.Handle(handle.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &overlapped)
}

func ceremonyUnlockFile(handle *os.File) error {
	var overlapped windows.Overlapped
	return windows.UnlockFileEx(windows.Handle(handle.Fd()), 0, 1, 0, &overlapped)
}
