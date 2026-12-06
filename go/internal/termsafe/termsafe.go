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

// Package termsafe makes untrusted strings safe to display in a terminal.
package termsafe

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text returns s with all the control characters replaced with '#', except
// for tabs and newlines, and the other characters that can't be seen, e.g.
// zero-width spaces and direction marks, escaped like \u200b, or \U0001d173,
// and the bytes that aren't valid UTF-8 like \xff. Backslashes are doubled,
// \\, so that the escapes are always those of Text, e.g. a backslash and a
// zero-width space don't look like the text \u200b. Carriage returns are
// removed. It is meant for multi-line text received from a remote server,
// e.g. error messages. Banner is for the text that is read as it is.
func Text(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == '\t' || r == '\n':
			b.WriteRune(r)
		case r == '\r':
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], "\ufffd"):
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case isUnsafe(r):
			b.WriteByte('#')
		case r == '\\':
			b.WriteString(`\\`)
		case !unicode.IsGraphic(r) || ignorable(r):
			writeEscape(&b, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Banner returns s with all the control characters, and the bidi overrides
// and isolates, replaced with '#', except for tabs and newlines, and the
// bytes that aren't valid UTF-8 with U+FFFD. Carriage returns are removed.
// Nothing else changes, unlike with Text: it is meant for the multi-line text
// that a remote server sends to be read as it is, e.g. banners and the
// prompts of keyboard-interactive authentication, which can have backslashes,
// like ASCII art and DOMAIN\user, and emoji with variation selectors and
// joiners. It isn't for text in which two different strings must not look
// the same, e.g. the names in error messages: use Text.
func Banner(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n':
			return r
		case r == '\r':
			return -1
		case isUnsafe(r):
			return '#'
		default:
			return r
		}
	}, s)
}

// DisplayName returns s as is if all its characters are printable and
// visible, see Invisible, it has no quotes or backslashes, and its spaces
// can't be confused, e.g. no space at its start or end, and no two spaces in
// a row. Otherwise, it returns s quoted like GoQuote, e.g.
// "report\u200b.pdf". It is meant for single-line strings received from a
// remote server, e.g. file names, when they are shown: two different strings
// never look the same. It is for display only: a name shown as is, e.g. *, ~,
// or -R, isn't that name in a command line. The sftp commands show names with
// shellwords.QuoteName instead, which can be pasted. The page's displayName
// is the same.
func DisplayName(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return Invisible(r) || r == '"' || r == '\\' }) &&
		!strings.HasPrefix(s, " ") && !strings.HasSuffix(s, " ") && !strings.Contains(s, "  ") {
		return s
	}
	return GoQuote(s)
}

// GoQuote returns s quoted like strconv.Quote, except that the characters
// that Invisible reports are escaped too: strconv.Quote leaves some of them
// as they are, e.g. U+034F and the variation selectors. Its result is a Go
// string literal: strconv.Unquote, or shellwords.Parse, returns s.
func GoQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		i += n
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\a':
			b.WriteString(`\a`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\v':
			b.WriteString(`\v`)
		default:
			switch {
			case r < ' ' || r == 0x7f:
				fmt.Fprintf(&b, `\x%02x`, r)
			case Invisible(r):
				writeEscape(&b, r)
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// writeEscape writes the escape of r: \uXXXX, or \UXXXXXXXX.
func writeEscape(b *strings.Builder, r rune) {
	if r < 0x10000 {
		fmt.Fprintf(b, `\u%04x`, r)
	} else {
		fmt.Fprintf(b, `\U%08x`, r)
	}
}

// Invisible returns whether r can't be seen, or can't be told apart from
// other characters, in a name: the characters that unicode.IsPrint rejects,
// e.g. the controls, the format characters, like zero-width spaces and
// direction marks, the spaces other than the ASCII space, and the private
// and unassigned code points; and the printable characters that are
// ignorable, see ignorable.
func Invisible(r rune) bool {
	return !unicode.IsPrint(r) || ignorable(r)
}

// ignorable returns whether r is a printable character that is usually not
// shown, or that can't be told apart: the default-ignorable code points,
// e.g. U+034F and U+3164, the variation selectors, the braille blank,
// U+2800, which looks like a space, and the replacement character, U+FFFD,
// which looks like a byte that isn't valid UTF-8, see GoQuote.
func ignorable(r rune) bool {
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) || r == 0x2800 || r == utf8.RuneError
}

// Name returns s with all the control characters, and the bidi overrides
// and isolates, replaced with '?', and the bytes that aren't valid UTF-8 with
// U+FFFD. It is meant for single-line strings received from a remote server
// that must be used as is, e.g. the name of a downloaded file. Use
// DisplayName to show a name, and IsName to check one.
func Name(s string) string {
	return strings.Map(func(r rune) rune {
		if isUnsafe(r) {
			return '?'
		}
		return r
	}, s)
}

// IsName returns whether s is a name that can be used as is, e.g. in a
// command line, i.e. Name(s) == s: it is valid UTF-8, without control
// characters, and bidi overrides and isolates. It must still be shown with
// DisplayName: e.g. a zero-width space is allowed.
func IsName(s string) bool {
	return Name(s) == s
}

func isUnsafe(r rune) bool {
	switch {
	case r < ' ', r >= 0x7f && r <= 0x9f: // C0 and C1 controls, DEL
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069: // bidi overrides
		return true
	}
	return false
}
