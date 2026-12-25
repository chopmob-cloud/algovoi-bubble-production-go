// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package core

import "syscall"

func processAlivePlatform(pid int) bool {
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	return err == syscall.EPERM
}
