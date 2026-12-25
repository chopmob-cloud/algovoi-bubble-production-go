// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package bubbleproduction

import (
	"os"
	"syscall"
)

func clOpenNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, perm)
}
