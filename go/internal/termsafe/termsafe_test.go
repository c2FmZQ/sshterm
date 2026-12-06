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
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestText(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"hello", "hello"},
		{"line 1\r\nline 2\n\tindented", "line 1\nline 2\n\tindented"},
		{"\x1b[2J\x1b]0;title\a", "#[2J#]0;title#"},
		{"csi\u009b31m", "csi#31m"},
		{"del\x7f", "del#"},
		{"invoice\u202efdp.exe", "invoice#fdp.exe"},
		{"héllo €", "héllo €"},
		{"no such file: a\u200bb\n", "no such file: a\\u200bb\n"},
		{"x\u2028y", "x\\u2028y"},
		{"a\u00a0b", "a\u00a0b"},
		{"a\u202eb", "a#b"},
		{"x\U0001d173y", "x\\U0001d173y"},
		{"x\u034fy", "x\\u034fy"},
		// The escapes are always those of Text.
		{`not \u200b \x1b \U0001 \n \d \\`, `not \\u200b \\x1b \\U0001 \\n \\d \\\\`},
		{"\\\u200b", `\\\u200b`},
		{"a\xffb", `a\xffb`},
		{"a\ufffdb", `a\ufffdb`},
		{"\xed\xa0\x80", `\xed\xa0\x80`},
	} {
		if got := Text(tc.in); got != tc.want {
			t.Errorf("Text(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// unText returns the string that Text escaped as s, if s has no '#'.
func unText(t *testing.T, s string) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		var n int
		switch s[i+1] {
		case '\\':
			b.WriteByte('\\')
			i++
			continue
		case 'x':
			n = 2
		case 'u':
			n = 4
		case 'U':
			n = 8
		default:
			t.Fatalf("unText(%q): bad escape at %d", s, i)
		}
		v, err := strconv.ParseUint(s[i+2:i+2+n], 16, 32)
		if err != nil {
			t.Fatalf("unText(%q): %v", s, err)
		}
		if n == 2 {
			b.WriteByte(byte(v))
		} else {
			b.WriteRune(rune(v))
		}
		i += 1 + n
	}
	return b.String()
}

// FuzzText checks that Text keeps all the text, but what it replaces with
// '#' and the carriage returns: two such strings never look the same.
func FuzzText(f *testing.F) {
	for _, s := range []string{"a\u200bb", `\u200b`, "\\\u200b", "a\xffb", "a\ufffdb", `\\x41`, "\U0001d173"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if strings.ContainsFunc(s, func(r rune) bool { return r == '\r' || (isUnsafe(r) && r != '\t' && r != '\n') }) {
			return
		}
		got := Text(s)
		if !utf8.ValidString(got) || strings.ContainsFunc(got, func(r rune) bool { return (!unicode.IsGraphic(r) || ignorable(r)) && r != '\t' && r != '\n' }) {
			t.Fatalf("Text(%q) = %q: it has invisible characters", s, got)
		}
		if u := unText(t, got); u != s {
			t.Fatalf("Text(%q) = %q, which is the text of %q", s, got, u)
		}
	})
}

func TestBanner(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"hello", "hello"},
		{"line 1\r\nline 2\n\tindented", "line 1\nline 2\n\tindented"},
		{"\x1b[2J\x1b]0;title\a", "#[2J#]0;title#"},
		{"csi\u009b31m", "csi#31m"},
		{"del\x7f", "del#"},
		{"invoice\u202efdp.exe", "invoice#fdp.exe"},
		{"a\u2066b\u2069", "a#b#"},
		// Unlike Text, the rest is as the server sent it.
		{` /\_/\ `, ` /\_/\ `},
		{`CORP\user's password:`, `CORP\user's password:`},
		{"\u26a0\ufe0f maintenance", "\u26a0\ufe0f maintenance"},
		{"\U0001f468\u200d\U0001f4bb", "\U0001f468\u200d\U0001f4bb"},
		{"héllo €", "héllo €"},
		{"a\xffb", "a\ufffdb"},
	} {
		if got := Banner(tc.in); got != tc.want {
			t.Errorf("Banner(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestName(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"hello.txt", "hello.txt"},
		{"a\r\nb\tc", "a??b?c"},
		{"\x1b[2Jevil.exe", "?[2Jevil.exe"},
		{"invoice\u202efdp.exe", "invoice?fdp.exe"},
		{"x\u2066y\u2069", "x?y?"},
		{"héllo-€.txt", "héllo-€.txt"},
	} {
		if got := Name(tc.in); got != tc.want {
			t.Errorf("Name(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDisplayName(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"report.pdf", "report.pdf"},
		{"héllo wörld 日本", "héllo wörld 日本"},
		{"a b", "a b"},
		// Invisible characters, which could make a name look like
		// another one.
		{"report\u200b.pdf", `"report\u200b.pdf"`},
		{"a\u200eb\u200fc\u061cd", `"a\u200eb\u200fc\u061cd"`},
		{"a\u00a0b", `"a\u00a0b"`},
		{"x\ufeff", `"x\ufeff"`},
		{"invoice\u202efdp.exe", `"invoice\u202efdp.exe"`},
		{"evil\x1b[31m", `"evil\x1b[31m"`},
		{"tab\there", `"tab\there"`},
		{"bad\xff", `"bad\xff"`},
		// A name that looks quoted is quoted, so that the two forms
		// can't be confused.
		{`"report\u200b.pdf"`, `"\"report\\u200b.pdf\""`},
		{`a\b`, `"a\\b"`},
		// Printable, but invisible.
		{"report\u034f.pdf", `"report\u034f.pdf"`},
		{"x\ufe0f", `"x\ufe0f"`},
		{"x\U000e0100", `"x\U000e0100"`},
		{"\u3164", `"\u3164"`},
		{"a\u2800b", `"a\u2800b"`},
		{"caf\ufffd", `"caf\ufffd"`},
		{"caf\xe9", `"caf\xe9"`},
		// Spaces that can't be seen, or counted.
		{"report.pdf ", `"report.pdf "`},
		{" report.pdf", `" report.pdf"`},
		{"a  b", `"a  b"`},
	} {
		if got := DisplayName(tc.in); got != tc.want {
			t.Errorf("DisplayName(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

// TestGoQuote checks that GoQuote is strconv.Quote, with the invisible
// characters escaped too, and that strconv.Unquote returns the string.
func TestGoQuote(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		s := "a" + string(r) + "b"
		got := GoQuote(s)
		if want := strconv.Quote(s); !ignorable(r) && got != want {
			t.Fatalf("GoQuote(%q) = %s, want %s", s, got, want)
		}
		if ignorable(r) && unicode.IsPrint(r) && got == strconv.Quote(s) {
			t.Fatalf("GoQuote(%q) = %s: %U isn't escaped", s, got, r)
		}
		if u, err := strconv.Unquote(got); err != nil || u != s {
			t.Fatalf("Unquote(GoQuote(%q)) = %q, %v", s, u, err)
		}
	}
	for _, s := range []string{"", "bad\xff", "\xc3", "\xed\xa0\x80", "\x00", `"\`} {
		if u, err := strconv.Unquote(GoQuote(s)); err != nil || u != s {
			t.Errorf("Unquote(GoQuote(%q)) = %q, %v", s, u, err)
		}
	}
}
