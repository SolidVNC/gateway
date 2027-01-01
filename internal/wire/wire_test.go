// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
package wire

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// TestReader divides correct messages and refuses incorrect ones.
func TestReader(t *testing.T) {
	reader := NewReader(strings.NewReader("HELLO 1 -\nPING\nEND"))
	for _, want := range [][]string{{"HELLO", "1", "-"}, {"PING"}} {
		if got, err := reader.Next(); err != nil || !slices.Equal(got, want) {
			t.Errorf("Next() = %q, %v", got, err)
		}
	}
	if _, err := reader.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("the error at the end is %v", err)
	}
	for _, text := range []string{"\n", "A  B\n", "A \n", "A\r\n", "\xC3\xA4\n", strings.Repeat("A", MaxLine+1) + "\n"} {
		if got, err := NewReader(strings.NewReader(text)).Next(); !errors.Is(err, ErrIncorrect) {
			t.Errorf("Next() = %q, %v for %.20q", got, err, text)
		}
	}
	longest := strings.Repeat("A", MaxLine)
	if got, err := NewReader(strings.NewReader(longest + "\n")).Next(); err != nil || got[0] != longest {
		t.Errorf("the longest line gives %v", err)
	}
}

// FuzzReader reads random data. A message that is written again is the same.
func FuzzReader(f *testing.F) {
	f.Add([]byte("CALL 123456789 AQ\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		words, err := NewReader(bytes.NewReader(data)).Next()
		if err == nil && !bytes.HasPrefix(data, Line(words...)) {
			t.Errorf("%q becomes %q", data, words)
		}
	})
}
