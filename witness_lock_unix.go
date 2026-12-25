// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package bubbleproduction

import "syscall"

func witnessProcessAlivePlatform(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	return err == syscall.EPERM
}
