// Copied from https://github.com/mattn/go-shellwords/tree/f3bbb6f7f6510c6059561a79e3f105578be4fcce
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
	"path"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

// TestParse checks Parse, without and with QuoteWild: wild is what it returns
// with QuoteWild, if it isn't args.
func TestParse(t *testing.T) {
	for _, tc := range []struct {
		line       string
		args, wild []string
		raw        []string
	}{
		{``, nil, nil, nil},
		{`""`, []string{``}, nil, []string{`""`}},
		{`''`, []string{``}, nil, []string{`''`}},
		{`var --bar=baz`, []string{`var`, `--bar=baz`}, nil, []string{`var`, `--bar=baz`}},
		{`var --bar="baz"`, []string{`var`, `--bar=baz`}, nil, []string{`var`, `--bar="baz"`}},
		{`var "--bar=baz"`, []string{`var`, `--bar=baz`}, nil, []string{`var`, `"--bar=baz"`}},
		{`var "--bar='baz'"`, []string{`var`, `--bar='baz'`}, nil, []string{`var`, `"--bar='baz'"`}},
		{"var --bar=`baz`", []string{`var`, "--bar=`baz`"}, nil, []string{`var`, "--bar=`baz`"}},
		{`var "--bar=\"baz'"`, []string{`var`, `--bar="baz'`}, nil, []string{`var`, `"--bar=\"baz'"`}},
		{`var "--bar=\'baz\'"`, []string{`var`, `--bar='baz'`}, nil, []string{`var`, `"--bar=\'baz\'"`}},
		{`var --bar='\'`, []string{`var`, `--bar=\`}, []string{`var`, `--bar=\\`}, []string{`var`, `--bar='\'`}},
		{`var "--bar baz"`, []string{`var`, `--bar baz`}, nil, []string{`var`, `"--bar baz"`}},
		{`var --"bar baz"`, []string{`var`, `--bar baz`}, nil, []string{`var`, `--"bar baz"`}},
		{`var  --"bar baz"`, []string{`var`, `--bar baz`}, nil, []string{`var`, `--"bar baz"`}},
		{`a "b"`, []string{`a`, `b`}, nil, []string{`a`, `"b"`}},
		{`a " b "`, []string{`a`, ` b `}, nil, []string{`a`, `" b "`}},
		{`a "   "`, []string{`a`, `   `}, nil, []string{`a`, `"   "`}},
		{`a 'b'`, []string{`a`, `b`}, nil, []string{`a`, `'b'`}},
		{`a ' b '`, []string{`a`, ` b `}, nil, []string{`a`, `' b '`}},
		{`a '   '`, []string{`a`, `   `}, nil, []string{`a`, `'   '`}},
		{"foo bar\\  ", []string{`foo`, `bar `}, nil, []string{`foo`, `bar\ `}},
		{`foo "" bar ''`, []string{`foo`, ``, `bar`, ``}, nil, []string{`foo`, `""`, `bar`, `''`}},
		{`foo \\`, []string{`foo`, `\`}, []string{`foo`, `\\`}, []string{`foo`, `\\`}},
		{`foo \& bar`, []string{`foo`, `&`, `bar`}, nil, []string{`foo`, `\&`, `bar`}},
		{`sh -c "printf 'Hello\tworld\n'"`, []string{`sh`, `-c`, "printf 'Hello\tworld\n'"}, nil, []string{`sh`, `-c`, `"printf 'Hello\tworld\n'"`}},
		{`ls *`, []string{`ls`, `*`}, nil, []string{`ls`, `*`}},
		{`ls "*"`, []string{`ls`, `*`}, []string{`ls`, `\*`}, []string{`ls`, `"*"`}},
		{`ls "\*"`, []string{`ls`, `*`}, []string{`ls`, `\*`}, []string{`ls`, `"\*"`}},
		{`ls '\*'`, []string{`ls`, `\*`}, []string{`ls`, `\\\*`}, []string{`ls`, `'\*'`}},
		{`ls "foo*"`, []string{`ls`, `foo*`}, []string{`ls`, `foo\*`}, []string{`ls`, `"foo*"`}},
		{`ls foo*`, []string{`ls`, `foo*`}, nil, []string{`ls`, `foo*`}},
		{`foo*[a-b]?`, []string{`foo*[a-b]?`}, nil, []string{`foo*[a-b]?`}},
		{`foo*[a-b]\?`, []string{`foo*[a-b]?`}, []string{`foo*[a-b]\?`}, []string{`foo*[a-b]\?`}},
		{`"foo*[a-b]?"`, []string{`foo*[a-b]?`}, []string{`foo\*\[a-b]\?`}, []string{`"foo*[a-b]?"`}},
		{`foo\`, []string{`foo\`}, []string{`foo\\`}, []string{`foo\`}},
		{`\`, []string{`\`}, []string{`\\`}, []string{`\`}},
		{`ls \`, []string{`ls`, `\`}, []string{`ls`, `\\`}, []string{`ls`, `\`}},
		{`ls 'a\b'`, []string{`ls`, `a\b`}, []string{`ls`, `a\\b`}, []string{`ls`, `'a\b'`}},
		{`ls "a\\b"`, []string{`ls`, `a\b`}, []string{`ls`, `a\\b`}, []string{`ls`, `"a\\b"`}},
		{`ls a\\b`, []string{`ls`, `a\b`}, []string{`ls`, `a\\b`}, []string{`ls`, `a\\b`}},
		{`ls a\b`, []string{`ls`, `ab`}, nil, []string{`ls`, `a\b`}},
		{`ls foo\`, []string{`ls`, `foo\`}, []string{`ls`, `foo\\`}, []string{`ls`, `foo\`}},
	} {
		args, raw := Parse(tc.line)
		if !reflect.DeepEqual(args, tc.args) || !reflect.DeepEqual(raw, tc.raw) {
			t.Errorf("Parse(%q) = %#v, %#v, want %#v, %#v", tc.line, args, raw, tc.args, tc.raw)
		}
		want := tc.wild
		if want == nil {
			want = tc.args
		}
		args, raw = Parse(tc.line, QuoteWild())
		if !reflect.DeepEqual(args, want) || !reflect.DeepEqual(raw, tc.raw) {
			t.Errorf("Parse(%q, QuoteWild()) = %#v, %#v, want %#v, %#v", tc.line, args, raw, want, tc.raw)
		}
	}
}

func TestUnquoteWild(t *testing.T) {
	for _, tc := range []struct {
		line     string
		expected string
	}{
		{`foo`, `foo`},
		{`foo*`, `foo*`},
		{`foo\*`, `foo*`},
		{`foo\`, `foo\`},
		{`foo\\*`, `foo\*`},
		{`a\\b`, `a\b`},
		{`foo\*\?\[`, `foo*?[`},
	} {
		if got, want := UnquoteWild(tc.line), tc.expected; got != want {
			t.Errorf("UnquoteWild(%q) = %q, want %q", tc.line, got, want)
		}
	}
}

func TestJoin(t *testing.T) {
	for _, args := range [][]string{
		{"keys", "generate", "--type=ed25519", "foo"},
		{"ssh", "user@host.example.com", "ls -l"},
		{""},
		{"a b", "it's", `back\slash`, `"dq"`, "x'y'z", "'", "''", `\'`},
		{"*", "?", "[a]", "$HOME", "a;b", "tab\there", "new\nline"},
		{"éàü", "日本"},
		{"report\u200b.pdf", "a\u00a0b", "x\x1by", "bad\xff", "\u202efdp", "\x00", `\u200b`, `"report\u200b.pdf"`},
	} {
		line := Join(args)
		got, _ := Parse(line)
		if !reflect.DeepEqual(got, args) {
			t.Errorf("Parse(Join(%q)) = %q, line %q", args, got, line)
		}
	}
	if got, want := Join([]string{"ep", "add", "my ep", "./websocket"}), `ep add "my ep" ./websocket`; got != want {
		t.Errorf("Join() = %q, want %q", got, want)
	}
}

// hostileNames are file names that a command built with Join must address
// literally, and only them.
var hostileNames = []string{
	"plain", "ab", `a\b`, `a\`, `\`, `\\`, "x", "*", "?", "[x]", "[", "]",
	`\*`, `*\`, "~", "~x", "-R", "--", "it's", `"dq"`, " sp ", "a b",
	"tab\there", "$HOME", "a;b", "éàü", "日本",
	// Names that look like others, or like the quoted form of others.
	"report.pdf", "report\u200b.pdf", "a\u00a0b", "a\u2028b", "x\x1by", "x\x7fy", "bad\xff", "bad\xfe",
	"invoice\u202efdp.exe", "\ufeff", `"report\u200b.pdf"`, `report\u200b.pdf`, `\x41`, "A",
	// Printable, but invisible, and spaces.
	"report\u034f.pdf", "\u3164", "x\ufe0f", "a\u2800b", "a  b", " a b", "a b ", "~ x", "~x y",
}

func TestParseEscapes(t *testing.T) {
	for _, tc := range []struct {
		line string
		want []string
	}{
		// In double quotes, the escapes of a Go string.
		{`"a\u200bb" "\x1b[31m" "\xff" "\U0001F600" "\a\b\f\r\v\t\n" "\"\\"`, []string{"a\u200bb", "\x1b[31m", "\xff", "\U0001F600", "\a\b\f\r\v\t\n", `"\`}},
		// Incomplete or invalid escapes are the letter, as before.
		{`"\u20" "\xz1" "\ud800" "\q"`, []string{"u20", "xz1", "ud800", "q"}},
		// Past the last code point, also as an int32, and signs.
		{`"\U0010ffff" "\U00110000" "\U80000000" "\UFFFFFFFF" "\x+f" "\u-041"`, []string{"\U0010ffff", "U00110000", "U80000000", "UFFFFFFFF", "x+f", "u-041"}},
		// Outside quotes, only \t and \n, as before.
		{`a\bc \u200b x\ty`, []string{"abc", "u200b", "x\ty"}},
		// In single quotes, nothing.
		{`'\u200b'`, []string{`\u200b`}},
	} {
		if got, _ := Parse(tc.line); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parse(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
	// An escaped wildcard is literal.
	if got, _ := Parse(`"\x2a\u003f\x5b\x5c"`, QuoteWild()); !reflect.DeepEqual(got, []string{`\*\?\[\\`}) {
		t.Errorf("Parse() = %q", got)
	}
}

// A quoted or escaped ~ at the start of an argument is a file named ~, like
// in a shell, for the sftp commands.
func TestParseTilde(t *testing.T) {
	for _, tc := range []struct {
		line string
		want string
	}{
		{`~`, "~"},
		{`~/x`, "~/x"},
		{`"~"`, "./~"},
		{`'~'`, "./~"},
		{`\~`, "./~"},
		{`"\x7e"`, "./~"},
		{`"~/a b"`, "./~/a b"},
		{`~/"a b"`, "~/a b"},
		// Like in a shell, a quote or an escape before the first
		// unquoted / makes the ~ literal.
		{`~"/a b"`, "./~/a b"},
		{`~""`, "./~"},
		{`~''/x`, "./~/x"},
		{`~\/x`, "./~/x"},
		{`~"x"`, "~x"},
		{`~/""`, "~/"},
		{`~/x""/y`, "~/x/y"},
		{`x~`, "x~"},
		{`"x"~`, "x~"},
		// Like in a shell, a ~ after empty quotes isn't at the start.
		{`""~/x`, "./~/x"},
		{`''~`, "./~"},
		{`"~x"`, "~x"},
	} {
		args, _ := Parse("rm "+tc.line, QuoteWild())
		if len(args) != 2 || args[1] != tc.want {
			t.Errorf("Parse(%q) = %q, want %q", tc.line, args, tc.want)
		}
		// Not for the other commands.
		if args, _ := Parse("x " + tc.line); len(args) != 2 || args[1] != strings.TrimPrefix(tc.want, "./") {
			t.Errorf("Parse(%q) without QuoteWild = %q", tc.line, args)
		}
	}
}

func TestWildHelpers(t *testing.T) {
	for _, tc := range []struct {
		in       string
		hasWild  bool
		unquoted string
	}{
		{"a.log", false, "a.log"},
		{"*.log", true, "*.log"},
		{`\*.log`, false, "*.log"},
		{`x\[1]/a?`, true, "x[1]/a?"},
		{`a\\b`, false, `a\b`},
		{`a\\*`, true, `a\*`},
	} {
		if got := HasWild(tc.in); got != tc.hasWild {
			t.Errorf("HasWild(%q) = %v", tc.in, got)
		}
		if got := UnquoteWild(tc.in); got != tc.unquoted {
			t.Errorf("UnquoteWild(%q) = %q, want %q", tc.in, got, tc.unquoted)
		}
	}
	for _, s := range []string{"plain", "x[1]", "*?", `a\b`, "caf\xe9*"} {
		if e := EscapeWild(s); HasWild(e) || UnquoteWild(e) != s {
			t.Errorf("EscapeWild(%q) = %q", s, e)
		}
		// Like QuoteWild.
		if args, _ := Parse(Join([]string{s}), QuoteWild()); len(args) != 1 || args[0] != EscapeWild(s) {
			t.Errorf("Parse(Join(%q)) = %q, want %q", s, args, EscapeWild(s))
		}
	}
	for in, want := range map[string]string{"-R": "./-R", "~": "./~", "~/x": "./~/x", "~x": "~x", "/a/-R": "/a/-R", "a": "a"} {
		if got := LiteralName(in); got != want {
			t.Errorf("LiteralName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestQuote(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain.txt", "plain.txt"},
		{"héllo-日本_1,2:3@4%5+6=7", "héllo-日本_1,2:3@4%5+6=7"},
		{"", `""`},
		{"a b", `"a b"`},
		{"it's", `"it's"`},
		{"a*b", `"a*b"`},
		{"report\u200b.pdf", `"report\u200b.pdf"`},
		{"bad\xff", `"bad\xff"`},
		{"-R", "-R"},
		{"report\u034f.pdf", `"report\u034f.pdf"`},
		{"~/a b", `~/"a b"`},
		{"~ a", `"~ a"`},
		{"~", "~"},
		{`h\ello`, `"h\\ello"`},
		{`"hello"`, `"\"hello\""`},
	} {
		if got := Quote(tc.in); got != tc.want {
			t.Errorf("Quote(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{"-R", "./-R"},
		{"--", "./--"},
		{"~", "./~"},
		{"~/x", "./~/x"},
		{"~x", "~x"},
		{"/a/-R", "/a/-R"},
		{"-a b", `"./-a b"`},
	} {
		if got := QuoteName(tc.in); got != tc.want {
			t.Errorf("QuoteName(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

// checkPaste checks that the name that QuoteName shows, pasted as an argument
// of an sftp command, is the name: Parse returns one argument, a pattern that
// matches the name, and that UnquoteWild returns when nothing matches. It
// returns the pattern, and the name, as it is relative to the current
// directory.
func checkPaste(t *testing.T, name string) (pattern, rel string) {
	t.Helper()
	// The panel splits its commands with the length of GoQuote, see
	// runSFTPAll in docroot/gui.mjs: Quote is never longer.
	if n, m := utf8.RuneCountInString(Quote(name)), utf8.RuneCountInString(termsafe.GoQuote(name)); n > m {
		t.Errorf("Quote(%q) has %d runes, GoQuote %d", name, n, m)
	}
	shown := QuoteName(name)
	// It is safe to show in a terminal.
	if !utf8.ValidString(shown) || strings.ContainsFunc(shown, func(r rune) bool { return !unicode.IsPrint(r) }) {
		t.Errorf("QuoteName(%q) = %q, which can't be shown", name, shown)
	}
	args, _ := Parse("rm "+shown, QuoteWild())
	if len(args) != 2 {
		t.Fatalf("Parse(rm %s) = %q, want 2 args", shown, args)
	}
	pattern, rel = args[1], name
	if strings.HasPrefix(name, "-") || name == "~" || strings.HasPrefix(name, "~/") {
		rel = "./" + name
	}
	if got := UnquoteWild(pattern); got != rel {
		t.Errorf("UnquoteWild(%q) = %q, want %q (name %q, shown %s)", pattern, got, rel, name, shown)
	}
	if ok, err := path.Match(pattern, rel); !ok || err != nil {
		t.Errorf("path.Match(%q, %q) = %v, %v (shown %s)", pattern, rel, ok, err, shown)
	}
	return pattern, rel
}

// TestPasteNames checks that a name, as an sftp command shows it, see
// QuoteName, or as the panel sends it, see Join, is that file, and no other:
// pasted, e.g. ls, then rm <name>, or sent, the argument is a pattern that
// matches the name only, and that UnquoteWild returns when nothing matches.
// The sftp client globs every argument, and uses it as is when nothing
// matches.
func TestPasteNames(t *testing.T) {
	for _, name := range hostileNames {
		pattern, _ := checkPaste(t, name)
		args, _ := Parse(Join([]string{"rm", name}), QuoteWild())
		if len(args) != 2 || UnquoteWild(args[1]) != name {
			t.Errorf("Parse(Join(rm %q)) = %q", name, args)
			continue
		}
		joined := args[1]
		if ok, err := path.Match(joined, name); !ok || err != nil {
			t.Errorf("path.Match(%q, %q) = %v, %v", joined, name, ok, err)
		}
		for _, other := range hostileNames {
			if other == name {
				continue
			}
			_, rel := checkPaste(t, other)
			if ok, _ := path.Match(pattern, rel); ok {
				t.Errorf("The pattern %q of %q matches %q", pattern, name, other)
			}
			if ok, _ := path.Match(joined, other); ok {
				t.Errorf("The pattern %q of Join(%q) matches %q", joined, name, other)
			}
		}
	}
}

func FuzzPasteNames(f *testing.F) {
	for _, name := range hostileNames {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		checkPaste(t, name)
	})
}
