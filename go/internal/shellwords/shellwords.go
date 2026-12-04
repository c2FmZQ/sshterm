// Copied from https://github.com/mattn/go-shellwords/tree/f3bbb6f7f6510c6059561a79e3f105578be4fcce
// Trimmed down and modified a little bit for sshterm.
//
// Original license below.
//
// The MIT License (MIT)
//
// Copyright (c) 2017 Yasuhiro Matsumoto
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

package shellwords

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

func isSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

// isWild returns whether r has a special meaning in a glob pattern. With
// QuoteWild, Parse escapes these characters with a backslash when they are
// quoted or escaped, including the backslash itself, so that the pattern only
// matches them literally.
func isWild(r rune) bool {
	switch r {
	case '*', '?', '[', '\\':
		return true
	}
	return false
}

type argType int

const (
	argNo argType = iota
	argSingle
	argQuoted
)

type Option func(*opt)
type opt struct {
	quoteWildcards bool
}

// QuoteWild makes Parse return arguments for the sftp commands, which expand
// the glob patterns, and the home directory: the quoted or escaped wildcards
// and backslashes are escaped, see UnquoteWild, and an argument that is ~,
// or starts with ~/, with a ~ that is quoted, escaped, after empty quotes, or
// followed by quotes or escapes before the first unquoted /, starts with "./",
// see LiteralName: like in a shell, "~", \~, ""~, and ~"" are a file named ~,
// not the home directory.
func QuoteWild() Option {
	return func(o *opt) {
		o.quoteWildcards = true
	}
}

// escapes are the characters that a backslash escapes in double quotes,
// other than the numeric escapes, like in a Go string, see strconv.Quote.
// Outside quotes, only \t and \n are escapes.
var escapes = map[rune]rune{'a': '\a', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v'}

// numericEscape returns the bytes of the numeric escape that starts with the
// letter rs[0], \xHH (a byte), \uHHHH, or \UHHHHHHHH (a code point), like in
// a Go string, and the number of runes that it takes after the backslash.
func numericEscape(rs []rune) ([]byte, int) {
	n := map[rune]int{'x': 2, 'u': 4, 'U': 8}[rs[0]]
	if n == 0 || len(rs) < 1+n {
		return nil, 0
	}
	// n hex digits: at most 4n bits.
	v, err := strconv.ParseUint(string(rs[1:1+n]), 16, 4*n)
	if err != nil {
		return nil, 0
	}
	if rs[0] == 'x' {
		return []byte{byte(v)}, 1 + n
	}
	if v > utf8.MaxRune {
		return nil, 0
	}
	r := rune(v)
	if !utf8.ValidRune(r) {
		return nil, 0
	}
	return utf8.AppendRune(nil, r), 1 + n
}

// Parse splits line into arguments, like a shell: spaces separate them,
// quotes and backslashes make spaces and quotes part of them. Outside single
// quotes, a backslash escapes the next character, \t and \n are a tab and a
// newline, and in double quotes, the other escapes of a Go string are
// decoded, e.g. \u200b, and \xff, a byte: the arguments that Quote returns,
// which strconv.Quote quotes, are those that it quoted. It returns the
// arguments, and the text of each one in line.
func Parse(line string, opts ...Option) ([]string, []string) {
	var options opt
	for _, o := range opts {
		o(&options)
	}
	var args []string
	var argsRaw []string

	var buf string
	var bufRaw string

	var escaped, doubleQuoted, singleQuoted bool
	// literalTilde is true when the argument starts with a ~ that is
	// quoted or escaped: with QuoteWild, it isn't the home directory, see
	// QuoteWild.
	var literalTilde bool
	// tildePrefix is true from an unquoted ~ that starts the argument to
	// the first unquoted /: a quote or an escape there makes the ~
	// literal, e.g. ~"" or ~\/, like in a shell.
	var tildePrefix bool
	// quotedChar notes that the character s, quoted or escaped, is added
	// to the argument.
	quotedChar := func(s string) {
		if buf == "" && s == "~" {
			literalTilde = true
		}
	}
	flush := func() {
		if options.quoteWildcards && literalTilde {
			buf = LiteralName(buf)
		}
		args = append(args, buf)
		argsRaw = append(argsRaw, bufRaw)
		buf, bufRaw, literalTilde, tildePrefix = "", "", false, false
	}

	got := argNo

	rs := []rune(line)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if escaped {
			escaped = false
			got = argSingle
			if tildePrefix {
				literalTilde = true
			}
			if b, n := numericEscape(rs[i:]); n > 0 && doubleQuoted {
				bufRaw += string(rs[i : i+n])
				i += n - 1
				// The characters are literal.
				if options.quoteWildcards && len(b) == 1 && isWild(rune(b[0])) {
					buf += "\\"
				}
				quotedChar(string(b))
				buf += string(b)
				continue
			}
			bufRaw += string(r)
			if e, ok := escapes[r]; ok && (doubleQuoted || r == 't' || r == 'n') {
				r = e
			}
			if options.quoteWildcards && isWild(r) {
				buf += "\\"
			}
			quotedChar(string(r))
			buf += string(r)
			continue
		}

		if r == '\\' {
			bufRaw += string(r)
			if singleQuoted {
				if options.quoteWildcards {
					buf += "\\"
				}
				buf += string(r)
			} else {
				escaped = true
			}
			continue
		}

		if options.quoteWildcards && isWild(r) {
			bufRaw += string(r)
			if singleQuoted || doubleQuoted {
				buf += "\\"
			}
			buf += string(r)
			got = argSingle
			continue
		}

		if isSpace(r) {
			if singleQuoted || doubleQuoted {
				buf += string(r)
				bufRaw += string(r)
			} else if got != argNo {
				flush()
				got = argNo
			}
			continue
		}

		bufRaw += string(r)
		switch r {
		case '"':
			if !singleQuoted {
				if tildePrefix {
					literalTilde = true
				}
				if doubleQuoted {
					got = argQuoted
				}
				doubleQuoted = !doubleQuoted
				continue
			}
		case '\'':
			if !doubleQuoted {
				if tildePrefix {
					literalTilde = true
				}
				if singleQuoted {
					got = argQuoted
				}
				singleQuoted = !singleQuoted
				continue
			}
		}

		got = argSingle
		// A ~ after empty quotes, e.g. ""~, isn't at the start of the
		// argument either.
		if singleQuoted || doubleQuoted || r == '~' && buf == "" && bufRaw != "~" {
			quotedChar(string(r))
		}
		if !singleQuoted && !doubleQuoted {
			if r == '~' && buf == "" && bufRaw == "~" {
				tildePrefix = true
			} else if r == '/' {
				tildePrefix = false
			}
		}
		buf += string(r)
	}

	if escaped {
		if options.quoteWildcards {
			buf += "\\"
		}
		buf += "\\"
		got = argSingle
	}

	if got != argNo {
		flush()
	}
	return args, argsRaw
}

// EscapeWild returns s with the characters that are special in a pattern,
// see sftp.Match, escaped, like QuoteWild does: the pattern matches s only.
// It works on bytes, which keeps those of a name that isn't valid UTF-8.
// UnquoteWild reverses it.
func EscapeWild(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		if isWild(rune(s[i])) {
			b = append(b, '\\')
		}
		b = append(b, s[i])
	}
	return string(b)
}

// HasWild returns whether s, an argument that Parse returned with QuoteWild,
// has a wildcard that isn't escaped, i.e. that the user typed: *, ?, or [.
func HasWild(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '*', '?', '[':
			return true
		}
	}
	return false
}

// UnquoteWild returns s, an argument that Parse returned with QuoteWild, or a
// pattern without wildcards, without the escapes of its wildcards and
// backslashes: the name that it is when it matches nothing, e.g. a new file.
func UnquoteWild(s string) string {
	// Bytes, not runes: the bytes of a name that isn't valid UTF-8 are
	// kept, and the escapes are ASCII.
	var buf []byte
	var esc bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			if !isWild(rune(c)) {
				buf = append(buf, '\\')
			}
			buf = append(buf, c)
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		buf = append(buf, c)
	}
	if esc {
		buf = append(buf, '\\')
	}
	return string(buf)
}

// Quote returns s quoted such that Parse returns it as a single argument,
// as is, which is safe to show in a terminal, and never looks like another
// one: s as is if all its characters are printable and visible, see
// termsafe.Invisible, and none is special to Parse, e.g. a space, a quote,
// or a wildcard; else s quoted like termsafe.GoQuote, e.g.
// "report\u200b.pdf". A ~/ at the start stays out of the quotes: it means
// the same as in s, e.g. ~/"my file". Like in a shell, a quote before the
// first / would make the ~ literal, see QuoteWild.
func Quote(s string) string {
	if s != "" && utf8.ValidString(s) && !strings.ContainsFunc(s, needsQuote) {
		return s
	}
	if rest, ok := strings.CutPrefix(s, "~/"); ok {
		return "~/" + termsafe.GoQuote(rest)
	}
	return termsafe.GoQuote(s)
}

// needsQuote returns whether r can't be in an argument that isn't quoted.
func needsQuote(r rune) bool {
	return termsafe.Invisible(r) || r == ' ' || r == '"' || r == '\'' || isWild(r)
}

// QuoteName returns name, the name or the path of a remote file, quoted like
// Quote, such that, as an argument of an sftp command, it is the file: a name
// that starts with "-", which would be a flag, or that is "~" or starts with
// "~/", which would be in the home directory, starts with "./". The sftp
// commands show the names of files with it: they can be pasted.
func QuoteName(name string) string {
	return Quote(LiteralName(name))
}

// LiteralName returns name, the name or the path of a remote file, such that,
// as an argument of an sftp command, it is the file: "./" and name if it
// starts with "-", which would be a flag, or is "~" or starts with "~/",
// which would be in the home directory. Otherwise, name.
func LiteralName(name string) string {
	if strings.HasPrefix(name, "-") || name == "~" || strings.HasPrefix(name, "~/") {
		return "./" + name
	}
	return name
}

// Join quotes each argument and joins them with spaces. Parse(Join(args))
// returns args.
func Join(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = Quote(a)
	}
	return strings.Join(quoted, " ")
}
