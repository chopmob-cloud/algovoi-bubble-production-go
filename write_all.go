// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"fmt"
)

// WriteBytesFunc writes p to fd and returns the number of bytes written.
type WriteBytesFunc func(fd int, buffer []byte) (int, error)

// WriteAllSync writes every byte, retrying short writes and rejecting zero progress.
func WriteAllSync(fd int, data any, write ...WriteBytesFunc) error {
	var buffer []byte
	switch value := data.(type) {
	case []byte:
		buffer = value
	case string:
		buffer = []byte(value)
	default:
		return fmt.Errorf("data must be bytes or string")
	}
	writer := WriteBytesFunc(platformWrite)
	if len(write) > 0 && write[0] != nil {
		writer = write[0]
	}
	offset := 0
	for offset < len(buffer) {
		written, err := writer(fd, buffer[offset:])
		if err != nil {
			return err
		}
		if written <= 0 {
			return errors.New("short write to file descriptor")
		}
		offset += written
	}
	return nil
}
