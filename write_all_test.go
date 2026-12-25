// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteAllSyncRetriesShortWrites(t *testing.T) {
	source := []byte("abcdefgh")
	target := make([]byte, len(source))
	position := 0
	err := WriteAllSync(0, source, func(_ int, buffer []byte) (int, error) {
		count := 3
		if len(buffer) < count {
			count = len(buffer)
		}
		copy(target[position:], buffer[:count])
		position += count
		return count, nil
	})
	if err != nil {
		t.Fatalf("write all: %v", err)
	}
	if position != len(source) {
		t.Fatalf("position=%d want %d", position, len(source))
	}
	if !bytes.Equal(target, source) {
		t.Fatalf("target=%q want %q", target, source)
	}
	err = WriteAllSync(0, source, func(int, []byte) (int, error) { return 0, nil })
	if err == nil || !strings.Contains(err.Error(), "short write") {
		t.Fatalf("zero progress: %v", err)
	}
}
