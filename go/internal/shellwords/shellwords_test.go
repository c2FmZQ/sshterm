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
	"testing"
)

func TestSimple(t *testing.T) {
	var testcases = []struct {
		line        string
		expected    []string
		expectedRaw []string
	}{
		{``, nil, nil},
		{`""`, []string{``}, []string{`""`}},
		{`''`, []string{``}, []string{`''`}},
		{`var --bar=baz`, []string{`var`, `--bar=baz`}, []string{`var`, `--bar=baz`}},
		{`var --bar="baz"`, []string{`var`, `--bar=baz`}, []string{`var`, `--bar="baz"`}},
		{`var "--bar=baz"`, []string{`var`, `--bar=baz`}, []string{`var`, `"--bar=baz"`}},
		{`var "--bar='baz'"`, []string{`var`, `--bar='baz'`}, []string{`var`, `"--bar='baz'"`}},
		{"var --bar=`baz`", []string{`var`, "--bar=`baz`"}, []string{`var`, "--bar=`baz`"}},
		{`var "--bar=\"baz'"`, []string{`var`, `--bar="baz'`}, []string{`var`, `"--bar=\"baz'"`}},
		{`var "--bar=\'baz\'"`, []string{`var`, `--bar='baz'`}, []string{`var`, `"--bar=\'baz\'"`}},
		{`var --bar='\'`, []string{`var`, `--bar=\`}, []string{`var`, `--bar='\'`}},
		{`var "--bar baz"`, []string{`var`, `--bar baz`}, []string{`var`, `"--bar baz"`}},
		{`var --"bar baz"`, []string{`var`, `--bar baz`}, []string{`var`, `--"bar baz"`}},
		{`var  --"bar baz"`, []string{`var`, `--bar baz`}, []string{`var`, `--"bar baz"`}},
		{`a "b"`, []string{`a`, `b`}, []string{`a`, `"b"`}},
		{`a " b "`, []string{`a`, ` b `}, []string{`a`, `" b "`}},
		{`a "   "`, []string{`a`, `   `}, []string{`a`, `"   "`}},
		{`a 'b'`, []string{`a`, `b`}, []string{`a`, `'b'`}},
		{`a ' b '`, []string{`a`, ` b `}, []string{`a`, `' b '`}},
		{`a '   '`, []string{`a`, `   `}, []string{`a`, `'   '`}},
		{"foo bar\\  ", []string{`foo`, `bar `}, []string{`foo`, `bar\ `}},
		{`foo "" bar ''`, []string{`foo`, ``, `bar`, ``}, []string{`foo`, `""`, `bar`, `''`}},
		{`foo \\`, []string{`foo`, `\`}, []string{`foo`, `\\`}},
		{`foo \& bar`, []string{`foo`, `&`, `bar`}, []string{`foo`, `\&`, `bar`}},
		{`sh -c "printf 'Hello\tworld\n'"`, []string{`sh`, `-c`, "printf 'Hello\tworld\n'"}, []string{`sh`, `-c`, `"printf 'Hello\tworld\n'"`}},

		{`ls *`, []string{`ls`, `*`}, []string{`ls`, `*`}},
		{`ls "*"`, []string{`ls`, `*`}, []string{`ls`, `"*"`}},
		{`ls "\*"`, []string{`ls`, `*`}, []string{`ls`, `"\*"`}},
		{`ls '\*'`, []string{`ls`, `\*`}, []string{`ls`, `'\*'`}},
		{`ls "foo*"`, []string{`ls`, `foo*`}, []string{`ls`, `"foo*"`}},
		{`ls foo*`, []string{`ls`, `foo*`}, []string{`ls`, `foo*`}},
		{`foo*[a-b]?`, []string{`foo*[a-b]?`}, []string{`foo*[a-b]?`}},
		{`foo*[a-b]\?`, []string{`foo*[a-b]?`}, []string{`foo*[a-b]\?`}},
		{`"foo*[a-b]?"`, []string{`foo*[a-b]?`}, []string{`"foo*[a-b]?"`}},
		{`foo\`, []string{`foo\`}, []string{`foo\`}},
		{`\`, []string{`\`}, []string{`\`}},
		{`ls \`, []string{`ls`, `\`}, []string{`ls`, `\`}},
	}

	for _, testcase := range testcases {
		args, raw := Parse(testcase.line)
		if !reflect.DeepEqual(args, testcase.expected) {
			t.Fatalf("Expected %#v for %q, but got %#v:", testcase.expected, testcase.line, args)
		}
		if !reflect.DeepEqual(raw, testcase.expectedRaw) {
			t.Fatalf("Expected raw %#v for %q, but got %#v:", testcase.expectedRaw, testcase.line, raw)
		}
	}
}

func TestWild(t *testing.T) {
	var testcases = []struct {
		line        string
		expected    []string
		expectedRaw []string
	}{
		{``, nil, nil},
		{`""`, []string{``}, []string{`""`}},
		{`''`, []string{``}, []string{`''`}},
		{`var --bar=baz`, []string{`var`, `--bar=baz`}, []string{`var`, `--bar=baz`}},
		{`var --bar="baz"`, []string{`var`, `--bar=baz`}, []string{`var`, `--bar="baz"`}},
		{`var "--bar=baz"`, []string{`var`, `--bar=baz`}, []string{`var`, `"--bar=baz"`}},
		{`var "--bar='baz'"`, []string{`var`, `--bar='baz'`}, []string{`var`, `"--bar='baz'"`}},
		{"var --bar=`baz`", []string{`var`, "--bar=`baz`"}, []string{`var`, "--bar=`baz`"}},
		{`var "--bar=\"baz'"`, []string{`var`, `--bar="baz'`}, []string{`var`, `"--bar=\"baz'"`}},
		{`var "--bar=\'baz\'"`, []string{`var`, `--bar='baz'`}, []string{`var`, `"--bar=\'baz\'"`}},
		{`var --bar='\'`, []string{`var`, `--bar=\\`}, []string{`var`, `--bar='\'`}},
		{`var "--bar baz"`, []string{`var`, `--bar baz`}, []string{`var`, `"--bar baz"`}},
		{`var --"bar baz"`, []string{`var`, `--bar baz`}, []string{`var`, `--"bar baz"`}},
		{`var  --"bar baz"`, []string{`var`, `--bar baz`}, []string{`var`, `--"bar baz"`}},
		{`a "b"`, []string{`a`, `b`}, []string{`a`, `"b"`}},
		{`a " b "`, []string{`a`, ` b `}, []string{`a`, `" b "`}},
		{`a "   "`, []string{`a`, `   `}, []string{`a`, `"   "`}},
		{`a 'b'`, []string{`a`, `b`}, []string{`a`, `'b'`}},
		{`a ' b '`, []string{`a`, ` b `}, []string{`a`, `' b '`}},
		{`a '   '`, []string{`a`, `   `}, []string{`a`, `'   '`}},
		{"foo bar\\  ", []string{`foo`, `bar `}, []string{`foo`, `bar\ `}},
		{`foo "" bar ''`, []string{`foo`, ``, `bar`, ``}, []string{`foo`, `""`, `bar`, `''`}},
		{`foo \\`, []string{`foo`, `\\`}, []string{`foo`, `\\`}},
		{`foo \& bar`, []string{`foo`, `&`, `bar`}, []string{`foo`, `\&`, `bar`}},
		{`sh -c "printf 'Hello\tworld\n'"`, []string{`sh`, `-c`, "printf 'Hello\tworld\n'"}, []string{`sh`, `-c`, `"printf 'Hello\tworld\n'"`}},

		{`ls *`, []string{`ls`, `*`}, []string{`ls`, `*`}},
		{`ls "*"`, []string{`ls`, `\*`}, []string{`ls`, `"*"`}},
		{`ls "\*"`, []string{`ls`, `\*`}, []string{`ls`, `"\*"`}},
		{`ls '\*'`, []string{`ls`, `\\\*`}, []string{`ls`, `'\*'`}},
		{`ls 'a\b'`, []string{`ls`, `a\\b`}, []string{`ls`, `'a\b'`}},
		{`ls "a\\b"`, []string{`ls`, `a\\b`}, []string{`ls`, `"a\\b"`}},
		{`ls a\\b`, []string{`ls`, `a\\b`}, []string{`ls`, `a\\b`}},
		{`ls a\b`, []string{`ls`, `ab`}, []string{`ls`, `a\b`}},
		{`ls foo\`, []string{`ls`, `foo\\`}, []string{`ls`, `foo\`}},
		{`ls "foo*"`, []string{`ls`, `foo\*`}, []string{`ls`, `"foo*"`}},
		{`ls foo*`, []string{`ls`, `foo*`}, []string{`ls`, `foo*`}},
		{`foo*[a-b]?`, []string{`foo*[a-b]?`}, []string{`foo*[a-b]?`}},
		{`foo*[a-b]\?`, []string{`foo*[a-b]\?`}, []string{`foo*[a-b]\?`}},
		{`"foo*[a-b]?"`, []string{`foo\*\[a-b]\?`}, []string{`"foo*[a-b]?"`}},
	}

	for _, testcase := range testcases {
		args, raw := Parse(testcase.line, QuoteWild())
		if !reflect.DeepEqual(args, testcase.expected) {
			t.Fatalf("Expected %#v for %q, but got %#v:", testcase.expected, testcase.line, args)
		}
		if !reflect.DeepEqual(raw, testcase.expectedRaw) {
			t.Fatalf("Expected raw %#v for %q, but got %#v:", testcase.expectedRaw, testcase.line, raw)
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
	} {
		line := Join(args)
		got, _ := Parse(line)
		if !reflect.DeepEqual(got, args) {
			t.Errorf("Parse(Join(%q)) = %q, line %q", args, got, line)
		}
	}
	if got, want := Join([]string{"ep", "add", "my ep", "./websocket"}), `ep add 'my ep' ./websocket`; got != want {
		t.Errorf("Join() = %q, want %q", got, want)
	}
}

// hostileNames are file names that a command built with Join must address
// literally, and only them.
var hostileNames = []string{
	"plain", "ab", `a\b`, `a\`, `\`, `\\`, "x", "*", "?", "[x]", "[", "]",
	`\*`, `*\`, "~", "~x", "-R", "--", "it's", `"dq"`, " sp ", "a b",
	"tab\there", "$HOME", "a;b", "éàü", "日本",
}

// With QuoteWild, an argument that Join quoted is a glob pattern that matches
// only the original string, and UnquoteWild returns that string. This is what
// the sftp client relies on: it globs every argument, and uses the argument
// as is when nothing matches.
func TestJoinQuoteWildRoundTrip(t *testing.T) {
	for _, name := range hostileNames {
		args, _ := Parse(Join([]string{"rm", name}), QuoteWild())
		if len(args) != 2 {
			t.Errorf("Parse(Join(%q)) = %q, want 2 args", name, args)
			continue
		}
		pattern := args[1]
		if got := UnquoteWild(pattern); got != name {
			t.Errorf("UnquoteWild(%q) = %q, want %q", pattern, got, name)
		}
		for _, other := range hostileNames {
			matched, err := path.Match(pattern, other)
			if err != nil {
				t.Errorf("path.Match(%q, %q): %v", pattern, other, err)
				continue
			}
			if want := other == name; matched != want {
				t.Errorf("path.Match(%q, %q) = %v, want %v (name %q)", pattern, other, matched, want, name)
			}
		}
	}
}
