// MIT License
//
// Copyright (c) 2026 TTBT Enterprises LLC
// Copyright (c) 2026 Robin Thellend <rthellend@rthellend.com>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package terminal

import (
	"io"
	"strings"
)

// golang.org/x/term's line editor takes utf8.RuneError, U+FFFD, for the
// start of an incomplete character, and waits for the rest of it: a U+FFFD
// in its input, e.g. in a pasted name, stops it for good, Ctrl-C and Ctrl-D
// included. Its input is rewritten, U+FFFD to U+FFFF, a noncharacter that it
// treats like any other, see lineInput, and its lines are rewritten back,
// see LineText. Both are 3 bytes in UTF-8: EF BF BD, and EF BF BF.

// lineInput is the input of a line editor: it reads from r, with each
// U+FFFD rewritten to U+FFFF, in place, even when a character is split
// between two reads.
type lineInput struct {
	r io.Reader
	// state is how many bytes of EF BF BD the last bytes read are.
	state int
}

func (l *lineInput) Read(b []byte) (int, error) {
	n, err := l.r.Read(b)
	for i := range n {
		c := b[i]
		switch {
		case l.state == 2 && c == 0xbd:
			b[i] = 0xbf
			l.state = 0
		case c == 0xef:
			l.state = 1
		case l.state == 1 && c == 0xbf:
			l.state = 2
		default:
			l.state = 0
		}
	}
	return n, err
}

// LineText returns line, a line that a golang.org/x/term line editor read
// from a lineInput, e.g. from the reader that Raw returns, as it was typed:
// the U+FFFF that were U+FFFD are rewritten back. A U+FFFF that was typed,
// a noncharacter, becomes U+FFFD too.
func LineText(line string) string {
	return strings.ReplaceAll(line, "\uffff", "\ufffd")
}

// lineReadWriter is the input and output of a line editor, see lineInput.
type lineReadWriter struct {
	*lineInput
	io.Writer
}

// newLineReadWriter returns the input and output of a line editor that
// reads and writes rw.
func newLineReadWriter(rw io.ReadWriter) io.ReadWriter {
	return lineReadWriter{lineInput: &lineInput{r: rw}, Writer: rw}
}
