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
	"bytes"
	"io"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/term"
)

// readLine returns the line that a golang.org/x/term line editor reads from
// in, through a lineInput, or fails after a while: the editor waits.
func readLine(t *testing.T, in io.Reader) (string, error) {
	t.Helper()
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		rw := newLineReadWriter(struct {
			io.Reader
			io.Writer
		}{in, io.Discard})
		line, err := term.NewTerminal(rw, "> ").ReadLine()
		ch <- result{LineText(line), err}
	}()
	select {
	case r := <-ch:
		return r.line, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("the line editor is stuck")
		return "", nil
	}
}

// TestLineInput checks that a U+FFFD in the input of the line editor, e.g. in
// a pasted name, is read like any other character: golang.org/x/term would
// wait for the rest of it, for good.
func TestLineInput(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
	}{
		{"plain", "rm a\r", "rm a"},
		{"U+FFFD", "rm caf\ufffd\r", "rm caf\ufffd"},
		{"several", "\ufffd\ufffd x \ufffd\r", "\ufffd\ufffd x \ufffd"},
		{"other characters", "é日\U0001f600\uffef\r", "é日\U0001f600\uffef"},
		{"pasted", "\x1b[200~caf\ufffd\x1b[201~\r", "caf\ufffd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// At once, and one byte at a time: the characters are
			// split between the reads.
			for _, in := range []io.Reader{bytes.NewReader([]byte(tc.in)), iotest.OneByteReader(bytes.NewReader([]byte(tc.in)))} {
				line, err := readLine(t, in)
				if err != nil || line != tc.want {
					t.Errorf("ReadLine() = %q, %v, want %q", line, err, tc.want)
				}
			}
		})
	}
	// Ctrl-C after a U+FFFD still ends the line.
	if _, err := readLine(t, bytes.NewReader([]byte("caf\ufffd\x03"))); err != io.EOF {
		t.Errorf("ReadLine() with Ctrl-C = %v, want EOF", err)
	}
}

// TestLineInputBytes checks the rewriting of lineInput, byte by byte: only
// the 3 bytes of U+FFFD change.
func TestLineInputBytes(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\ufffd", "\uffff"},
		{"\xef\xbf\xbd\xef\xbf\xbd", "\uffff\uffff"},
		{"\xef\xef\xbf\xbd", "\xef\uffff"},
		{"\xef\xbf\xef\xbf\xbd", "\xef\xbf\uffff"},
		{"\xbf\xbd", "\xbf\xbd"},
		{"\xef\xbd", "\xef\xbd"},
		{"\ufffe\ufffc", "\ufffe\ufffc"},
		{"a\ufffdb", "a\uffffb"},
	} {
		for _, oneByte := range []bool{false, true} {
			var r io.Reader = bytes.NewReader([]byte(tc.in))
			if oneByte {
				r = iotest.OneByteReader(r)
			}
			got, err := io.ReadAll(&lineInput{r: r})
			if err != nil || string(got) != tc.want {
				t.Errorf("lineInput(%q) = %q, %v, want %q", tc.in, got, err, tc.want)
			}
		}
	}
	if got := LineText("a\uffffb\ufffd"); got != "a\ufffdb\ufffd" {
		t.Errorf("LineText() = %q", got)
	}
}
