// SPDX-License-Identifier: Apache-2.0
//go:build windows

package bubbleproduction

import (
	"errors"
	"os"
)

func clOpenNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("refusing to follow symlink")
	}
	return os.OpenFile(path, flag, perm)
}
