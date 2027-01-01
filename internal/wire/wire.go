// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial

// Package wire reads and writes the messages of the gateway. Each message is
// a line of ASCII words. docs/gateway.md in the SolidVNC core lists them.
package wire

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// The limits and the special words of the messages.
const (
	Version = "1"
	None    = "-" // A word for an empty value.
	MaxLine = 8192
)

// ErrIncorrect tells that a line is not a message.
var ErrIncorrect = errors.New("incorrect message")

// Reader reads messages.
type Reader struct {
	in *bufio.Reader
}

// NewReader makes a reader.
//   - in: the source.
func NewReader(in io.Reader) *Reader {
	return &Reader{bufio.NewReaderSize(in, MaxLine+1)}
}

// Next waits for a message. It gives one word or more.
func (r *Reader) Next() ([]string, error) {
	line, err := r.in.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, ErrIncorrect
	}
	if err != nil {
		return nil, err
	}
	words := strings.Split(string(line[:len(line)-1]), " ")
	for _, word := range words {
		if !isWord(word) {
			return nil, ErrIncorrect
		}
	}
	return words, nil
}

// Line gives the line for a message.
//   - words: the words. They must not be empty or contain spaces.
func Line(words ...string) []byte {
	return []byte(strings.Join(words, " ") + "\n")
}

// isWord tells if a text has a minimum of one character, and only ASCII
// characters that a person can see.
//   - text: the text.
func isWord(text string) bool {
	for i := range len(text) {
		if text[i] <= ' ' || text[i] > '~' {
			return false
		}
	}
	return text != ""
}
