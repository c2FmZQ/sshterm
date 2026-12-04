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

package termsafe

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "write "+vectorsFile)

// vectorsFile has what DisplayName, Text, and GoQuote return for jsInputs:
// the tests of the page check that displayName, displayText, and goQuote,
// in docroot/gui.mjs, return the same.
const vectorsFile = "../../../docroot/jstest/quote-vectors.json"

type jsVector struct {
	In          string `json:"in"`
	DisplayName string `json:"displayName"`
	Text        string `json:"text"`
	GoQuote     string `json:"goQuote"`
}

// jsInputs returns the strings of vectorsFile: valid UTF-8 only, since the
// page has the strings of JSON, e.g. what the Go app sends. A malformed
// name is sent shown, see app.GUIFileEntry.Shown.
func jsInputs() []string {
	in := []string{
		"", "plain.txt", "h\u00e9llo w\u00f6rld", "\U0001f600", "\u65e5\u672c",
		// Controls, and the bidi controls.
		"a\x1b[31mb\u202ec\u0085d", "tab\there\x7f", "line 1\r\nline 2\n\tindented",
		"\u2066x\u2069", "a\u200eb\u200fc\u061cd",
		// Printable, but invisible, or that can't be told apart.
		"report\u200b.pdf", "a\u00a0b\u3000c\ufeff", "report\u034f.pdf", "x\ufe0f",
		"x\U000e0100", "\u3164", "\u1160", "\uffa0", "a\u2800b", "caf\ufffd",
		"\u00ad", "\u180e", "\u200d", "\u2060", "\ufff9", "\U000e0001", "\u2028\u2029",
		// Not graphic, outside the BMP.
		"a\U0001d173",
		// Spaces that can't be counted, or seen.
		"a b", "report.pdf ", " report.pdf", "a  b",
		// Backslashes and quotes, which look like escapes.
		`"report\u200b.pdf"`, `not \u200b \x1b \n \\`, "\\\u200b", `it's "q"`,
		// A combining mark, which is visible.
		"e\u0301",
	}
	// The code points of ranges, 16 at a time: the Unicode tables of the
	// page and of Go must agree on them.
	for _, r := range [][2]rune{{0, 0x2ff}, {0x1100, 0x115f}, {0x2000, 0x206f}, {0x3000, 0x303f}, {0xfe00, 0xfe0f}, {0xfff0, 0xfffd}, {0xe0000, 0xe007f}} {
		for c := r[0]; c <= r[1]; c += 16 {
			var s []rune
			for d := c; d <= min(c+15, r[1]); d++ {
				s = append(s, d)
			}
			in = append(in, string(s))
		}
	}
	return in
}

// TestJSVectors checks that vectorsFile is up to date: go test -update
// writes it.
func TestJSVectors(t *testing.T) {
	var vectors []jsVector
	for _, in := range jsInputs() {
		vectors = append(vectors, jsVector{In: in, DisplayName: DisplayName(in), Text: Text(in), GoQuote: GoQuote(in)})
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(vectors); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(vectorsFile, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(vectorsFile)
	if err != nil || !bytes.Equal(got, buf.Bytes()) {
		t.Errorf("%s isn't up to date, %v: run go test ./internal/termsafe -run TestJSVectors -update", vectorsFile, err)
	}
}
