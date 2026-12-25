// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package bubbleproduction

import (
	"os"
	"syscall"
)

func ksOpenReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func ksSingleLink(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return st.Nlink == 1
}

func ksOwnerOnly(info os.FileInfo) bool {
	return info.Mode().Perm()&0o077 == 0
}
