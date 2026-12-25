// SPDX-License-Identifier: Apache-2.0
//go:build windows

package bubbleproduction

import "os"

func ksOpenReadOnly(path string) (*os.File, error) { return os.Open(path) }

func ksSingleLink(_ os.FileInfo) bool { return true }

func ksOwnerOnly(_ os.FileInfo) bool { return true }
