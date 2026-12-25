// SPDX-License-Identifier: Apache-2.0
//go:build windows

package bubbleproduction

import "syscall"

func platformWrite(fd int, p []byte) (int, error) {
	return syscall.Write(syscall.Handle(fd), p)
}
