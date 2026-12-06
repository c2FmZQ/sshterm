// MIT License
//
// Copyright (c) 2024 TTBT Enterprises LLC
// Copyright (c) 2024 Robin Thellend <rthellend@rthellend.com>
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

package app

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/pkg/sftp"

	"github.com/c2FmZQ/sshterm/internal/shellwords"
)

// sftpClient returns a client of a pkg/sftp server, in memory, that serves
// the local file system.
func sftpClient(t *testing.T) *sftp.Client {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the paths are POSIX paths")
	}
	c1, c2 := net.Pipe()
	server, err := sftp.NewServer(c1)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go server.Serve()
	client, err := sftp.NewClientPipe(c2, c2)
	if err != nil {
		t.Fatalf("NewClientPipe: %v", err)
	}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client
}

// TestSFTPMatch pins the semantics of pkg/sftp's Match, which Glob uses,
// that expandArgs depends on: e.g. a backslash escapes a wildcard, and the
// characters of names are compared as bytes, those that aren't valid UTF-8
// included. If pkg/sftp changes them, the patterns of shellwords.EscapeWild and
// shellwords.Parse may match other files.
func TestSFTPMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		// Escapes.
		{`a\*b`, "a*b", true},
		{`a\*b`, "axb", false},
		{`a\?b`, "a?b", true},
		{`a\?b`, "axb", false},
		{`\[x]`, "[x]", true},
		{`\[x]`, "x", false},
		{`a\\b`, `a\b`, true},
		{`a\\b`, "ab", false},
		{`a\b`, "ab", true},
		// ? is one character, or one byte that isn't valid UTF-8,
		// never "/".
		{"foo?", "fooa", true},
		{"foo?", "foo日", true},
		{"foo?", "foo\xe9", true},
		{"foo?", "foo", false},
		{"foo?", "fooab", false},
		{"foo?", "foo/", false},
		{"*", "a/b", false},
		// Bytes: U+FFFD isn't an invalid byte.
		{"caf\xe9", "caf\xe9", true},
		{"caf\xe9", "caf\ufffd", false},
		{"caf\ufffd", "caf\xe9", false},
		{"caf\xe9*", "caf\xe9.txt", true},
	} {
		got, err := sftp.Match(tc.pattern, tc.name)
		if err != nil || got != tc.want {
			t.Errorf("Match(%q, %q) = %v, %v, want %v", tc.pattern, tc.name, got, err, tc.want)
		}
	}
	// Bad patterns are errors, e.g. a byte that isn't valid UTF-8 in a
	// class: expandArgs then uses the argument as typed. EscapeWild never
	// makes a class.
	for _, pattern := range []string{"[", "[\xe9]"} {
		if _, err := sftp.Match(pattern, "\xe9"); err == nil {
			t.Errorf("Match(%q) succeeded", pattern)
		}
	}
}

// countFS counts the directories that glob reads.
type countFS struct {
	globFS
	reads []string
}

func (f *countFS) ReadDir(name string) ([]os.FileInfo, error) {
	f.reads = append(f.reads, name)
	return f.globFS.ReadDir(name)
}

// TestGlob checks glob, with pkg/sftp: like sftp.Client.Glob, but it reads
// only the directories of the components that have wildcards.
func TestGlob(t *testing.T) {
	fs := &countFS{globFS: sftpClient(t)}
	p := sftpPaths{fs: fs}
	root := t.TempDir()
	for _, d := range []string{"x[1]", "x1"} {
		mustMkdir(t, filepath.Join(root, d))
		mustWrite(t, filepath.Join(root, d, "a.log"))
	}
	if err := os.Symlink(filepath.Join(root, "nowhere"), filepath.Join(root, "dangling")); err != nil {
		t.Fatal(err)
	}

	glob := func(pattern string, reads ...string) []string {
		t.Helper()
		fs.reads = nil
		m, err := p.glob(pattern)
		if err != nil {
			t.Fatalf("glob(%q) = %v", pattern, err)
		}
		if !slices.Equal(fs.reads, reads) {
			t.Errorf("glob(%q) read %q, want %q", pattern, fs.reads, reads)
		}
		return m
	}
	// Without wildcards, it is the path, if Lstat finds it: a link isn't
	// followed. No directory is read, even with escapes.
	if got, want := glob(root+"/dangling"), []string{root + "/dangling"}; !slices.Equal(got, want) {
		t.Errorf("glob(dangling) = %q, want %q", got, want)
	}
	if got := glob(root + "/nowhere"); got != nil {
		t.Errorf("glob(nowhere) = %q, want nil", got)
	}
	if got, want := glob(shellwords.EscapeWild(root+"/x[1]/a.log")), []string{root + "/x[1]/a.log"}; !slices.Equal(got, want) {
		t.Errorf("glob(x\\[1\\]/a.log) = %q, want %q", got, want)
	}
	if got, want := glob("/"), []string{"/"}; !slices.Equal(got, want) {
		t.Errorf("glob(/) = %q, want %q", got, want)
	}
	// An escaped wildcard in a directory is literal: only the directory of
	// the wildcard is read.
	if got, want := glob(shellwords.EscapeWild(root+"/x[1]")+"/*.log", root+"/x[1]"), []string{root + "/x[1]/a.log"}; !slices.Equal(got, want) {
		t.Errorf("glob(x\\[1\\]/*.log) = %q, want %q", got, want)
	}
	if got, want := glob(root+"/x[1]/*.log", root, root+"/x1"), []string{root + "/x1/a.log"}; !slices.Equal(got, want) {
		t.Errorf("glob(x[1]/*.log) = %q, want %q", got, want)
	}
	// A bad pattern is an error.
	if _, err := p.glob(root + "/["); !errors.Is(err, sftp.ErrBadPattern) {
		t.Errorf("glob([) = %v, want ErrBadPattern", err)
	}
	if os.Geteuid() == 0 {
		return
	}
	// A directory that can't be read has no matches, and no error. One
	// that can be searched, but not read, still has its names, and the
	// wildcards of the directories in it.
	locked := filepath.Join(root, "locked")
	mustMkdir(t, locked)
	mustMkdir(t, filepath.Join(locked, "sub"))
	mustWrite(t, filepath.Join(locked, "a.log"))
	mustWrite(t, filepath.Join(locked, "sub", "b.log"))
	if err := os.Chmod(locked, 0o311); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	if got, err := p.glob(locked + "/*"); got != nil || err != nil {
		t.Errorf("glob(locked/*) = %q, %v, want nil, nil", got, err)
	}
	if got, want := glob(locked+"/a.log"), []string{locked + "/a.log"}; !slices.Equal(got, want) {
		t.Errorf("glob(locked/a.log) = %q, want %q", got, want)
	}
	if got, want := glob(locked+"/sub/*.log", locked+"/sub"), []string{locked + "/sub/b.log"}; !slices.Equal(got, want) {
		t.Errorf("glob(locked/sub/*.log) = %q, want %q", got, want)
	}
}

// expandNames are the names of the files that TestExpandArgs creates in
// each directory: each one must be addressed, and no other.
var expandNames = []string{
	"*", "?", "[x]", "x", `a\b`, "ab", "-R", "-", "a b", "it's", `"dq"`, `\*`, " sp ",
	"report.pdf", "report\u200b.pdf", "report\u034f.pdf", "a  b", "a b ",
	"~x", "x\x1by", "日本", "\xff", "caf\xe9", "caf\ufffd", "x.log", "y.log",
}

// expandDirs are the current directories of TestExpandArgs, and their
// look-alikes, which a pattern that doesn't escape the current directory
// would match too: e.g. "caf\ufffd" for "caf\xe9", whose invalid byte
// would be U+FFFD if it was decoded, and "x1" for "x[1]".
var expandDirs = []string{"plain", "x[1]", "x1", "*", "caf\xe9", "caf\ufffd", `back\slash`, "backslash", "-dash", "~"}

// TestExpandArgs checks that the names that the sftp commands show, and
// the paths of the panel, are the files that they name, and no other, with
// pkg/sftp's Glob, in hostile current and home directories.
func TestExpandArgs(t *testing.T) {
	client := sftpClient(t)
	root := t.TempDir()
	for _, d := range append(expandDirs, "home", "h*me") {
		dir := filepath.Join(root, d)
		if err := os.Mkdir(dir, 0o700); err != nil {
			// E.g. a file system that refuses names that aren't
			// valid UTF-8.
			t.Skipf("Mkdir(%q): %v", dir, err)
		}
		for _, name := range expandNames {
			mustWrite(t, filepath.Join(dir, name))
		}
		for _, sub := range []string{"~", "sub", "-d"} {
			mustMkdir(t, filepath.Join(dir, sub))
		}
	}

	// expand returns the paths that a command line, after its command,
	// names.
	expand := func(p sftpPaths, line string) []string {
		t.Helper()
		args, _ := shellwords.Parse("cmd "+line, shellwords.QuoteWild())
		names, err := p.expandArgs(args[1:])
		if err != nil {
			return []string{"error: " + errorText(err)}
		}
		var out []string
		for _, a := range names {
			// A name would be a flag of the command, e.g. "-d"
			// from "*": the expansion adds "./".
			if strings.HasPrefix(a, "-") {
				t.Errorf("In %q: %s expands to %q, a flag", p.cwd, line, a)
			}
			out = append(out, p.resolve(a))
		}
		return out
	}
	// check checks the paths, in any order: Glob returns them in the
	// order of the server.
	check := func(p sftpPaths, line string, want ...string) {
		t.Helper()
		got := expand(p, line)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("In %q, home %q: %s = %q, want %q", p.cwd, p.home, line, got, want)
		}
	}

	for _, home := range []string{"home", "h*me"} {
		for _, d := range expandDirs {
			p := sftpPaths{fs: client, cwd: root + "/" + d, home: root + "/" + home}
			for _, name := range append(expandNames, "~", "sub", "-d") {
				want := p.cwd + "/" + name
				// The name that the commands show, pasted.
				check(p, shellwords.QuoteName(name), want)
				// The name that relName returns, shown again.
				check(p, shellwords.QuoteName(p.relName(want)), want)
			}
			// Typed names and patterns.
			check(p, "x.log", p.cwd+"/x.log")
			check(p, "*.log", p.cwd+"/x.log", p.cwd+"/y.log")
			check(p, "caf?", p.cwd+"/caf\ufffd", p.cwd+"/caf\xe9")
			check(p, "a?b", p.cwd+"/a\\b", p.cwd+"/a b")
			// Only ~ and ~/..., unquoted, are in the home directory.
			check(p, "~", p.home)
			check(p, "~/x.log", p.home+"/x.log")
			check(p, "~/*.log", p.home+"/x.log", p.home+"/y.log")
			check(p, `"~"`, p.cwd+"/~")
			check(p, `\~`, p.cwd+"/~")
			check(p, `"~/sub"`, p.cwd+"/~/sub")
			check(p, "./~", p.cwd+"/~")
			// A name that ends with "/" is a directory.
			check(p, "*/", p.cwd+"/-d", p.cwd+"/sub", p.cwd+"/~")
			// A file isn't: it is an error, like ENOTDIR.
			check(p, "x.log/", "error: x.log/: not a directory")
			check(p, "./", p.cwd)
			// A name that matches nothing is as typed.
			check(p, `"new*file"`, p.cwd+"/new*file")
			check(p, "new?", p.cwd+"/new?")
		}
	}

	// A directory that can't be read: the pattern is as typed.
	if os.Geteuid() != 0 {
		p := sftpPaths{fs: client, cwd: root + "/plain", home: root + "/home"}
		if err := os.Chmod(p.cwd+"/sub", 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(p.cwd+"/sub", 0o700) })
		check(p, "sub/*", p.cwd+"/sub/*")
	}
}

// TestEscapeWild checks that the patterns of shellwords.EscapeWild match
// their name only, with sftp.Match, and that they have no wildcards.
func TestEscapeWild(t *testing.T) {
	for _, name := range []string{"plain", "x[1]", "*", "a?b", `back\slash`, "[!x]*\\", "caf\xe9", "caf\xe9*", "\xff[\xfe"} {
		pattern := shellwords.EscapeWild(name)
		if shellwords.HasWild(pattern) || shellwords.UnquoteWild(pattern) != name {
			t.Errorf("EscapeWild(%q) = %q, which isn't literal", name, pattern)
		}
		if ok, err := sftp.Match(pattern, name); !ok || err != nil {
			t.Errorf("Match(%q, %q) = %v, %v", pattern, name, ok, err)
		}
		for _, other := range []string{"x1", "plain2", "ab", "aXb", "", "y"} {
			if ok, _ := sftp.Match(pattern, other); ok && other != name {
				t.Errorf("Match(%q, %q) = true", pattern, other)
			}
		}
	}
}

// noFS fails the test if checkLiteral uses the server.
type noFS struct{ t *testing.T }

func (f noFS) Lstat(string) (os.FileInfo, error) {
	f.t.Fatal("checkLiteral called Lstat")
	return nil, nil
}

func (f noFS) ReadDir(string) ([]os.FileInfo, error) {
	f.t.Fatal("checkLiteral called ReadDir")
	return nil, nil
}

func (f noFS) Stat(string) (os.FileInfo, error) {
	f.t.Fatal("checkLiteral called Stat")
	return nil, nil
}

// TestCheckLiteral checks that the commands that the panel builds, with
// hostile names, in hostile directories, pass checkLiteral, without the
// server, and that they name these paths with pkg/sftp, and that a command
// line whose wildcards aren't literal doesn't pass.
func TestCheckLiteral(t *testing.T) {
	client := sftpClient(t)
	root := t.TempDir()
	for _, d := range append(expandDirs, "home") {
		dir := filepath.Join(root, d)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Skipf("Mkdir(%q): %v", dir, err)
		}
		for _, name := range expandNames {
			mustWrite(t, filepath.Join(dir, name))
		}
		mustMkdir(t, filepath.Join(dir, "~"))
	}
	for _, d := range expandDirs {
		p := sftpPaths{fs: noFS{t}, cwd: root + "/" + d, home: root + "/home"}
		real := p
		real.fs = client
		var all []string
		for _, name := range append(expandNames, "~") {
			abs := p.cwd + "/" + name
			all = append(all, abs)
			for _, argv := range [][]string{
				{"cd", abs},
				{"view", abs},
				{"rm", "-R", abs},
				{"chmod", "g+w,o-r", abs},
				{"mv", "-T", "-n", abs, abs + ".new"},
				{"mkdir", abs + " new"},
			} {
				line := shellwords.Join(argv)
				if err := p.checkLiteral(line, argv); err != nil {
					t.Errorf("In %q: checkLiteral(%q) = %v", p.cwd, argv, err)
				}
				// The command expands its arguments to these
				// paths, with pkg/sftp.
				args, _ := shellwords.Parse(line, shellwords.QuoteWild())
				if len(args) != len(argv) {
					t.Errorf("In %q: %q parses to %q", p.cwd, line, args)
					continue
				}
				for j, a := range args[1:] {
					if strings.HasPrefix(a, "-") || argv[0] == "chmod" && j == 0 {
						continue
					}
					got, err := real.expandArgs([]string{a})
					if err != nil || len(got) != 1 || real.resolve(got[0]) != real.resolve(argv[j+1]) {
						t.Errorf("In %q: %q expands %q to %q, %v", p.cwd, argv, a, got, err)
					}
				}
			}
		}
		for _, argv := range [][]string{{"cd"}, {"cd", ".."}, {"pwd"}, append([]string{"get"}, all...)} {
			if err := p.checkLiteral(shellwords.Join(argv), argv); err != nil {
				t.Errorf("In %q: checkLiteral(%q) = %v", p.cwd, argv, err)
			}
		}

		// Lines that aren't what the panel built, e.g. if Join didn't
		// quote: the wildcards match other files, or the arguments
		// aren't the same.
		for _, tc := range []struct {
			line string
			argv []string
		}{
			{"rm -R " + shellwords.EscapeWild(p.cwd) + "/*", []string{"rm", "-R", p.cwd + "/*"}},
			{"rm " + shellwords.EscapeWild(p.cwd) + "/?", []string{"rm", p.cwd + "/?"}},
			{"rm " + shellwords.EscapeWild(p.cwd) + "/[x]", []string{"rm", p.cwd + "/[x]"}},
			{"rm " + shellwords.EscapeWild(p.cwd) + "/x.log", []string{"rm", p.cwd + "/y.log"}},
			{"rm " + shellwords.EscapeWild(p.cwd) + "/x.log", []string{"rm", p.cwd + "/x.log", p.cwd + "/y.log"}},
			// A quoted ~ is a file named ~, not the home
			// directory.
			{`rm "~"`, []string{"rm", "~"}},
		} {
			if err := p.checkLiteral(tc.line, tc.argv); !errors.Is(err, errNotLiteral) {
				t.Errorf("In %q: checkLiteral(%q, %q) = %v, want errNotLiteral", p.cwd, tc.line, tc.argv, err)
			}
		}
	}
}

func TestRelName(t *testing.T) {
	p := sftpPaths{cwd: "/a/b", home: "/h"}
	for _, tc := range []struct{ in, want string }{
		{"/a/b/x", "x"},
		{"/a/b/~", "./~"},
		{"/a/b/~/x", "./~/x"},
		{"/a/b/-", "./-"},
		{"/a/b/-R", "./-R"},
		{"/a/bc", "/a/bc"},
		{"/a/b", "/a/b"},
		{"/h/x", "/h/x"},
	} {
		got := p.relName(tc.in)
		if got != tc.want {
			t.Errorf("relName(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if r := p.resolve(got); r != tc.in {
			t.Errorf("resolve(relName(%q)) = %q", tc.in, r)
		}
	}
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(path.Base(name)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// foldFS is a directory of a server whose names are case-insensitive, or
// not: Lstat isn't used by caseAlias.
type foldFS struct {
	globFS
	names []string
	err   error
}

type foldInfo struct {
	os.FileInfo
	name string
}

func (i foldInfo) Name() string { return i.name }

func (f foldFS) ReadDir(string) ([]os.FileInfo, error) {
	var ll []os.FileInfo
	for _, n := range f.names {
		ll = append(ll, foldInfo{name: n})
	}
	return ll, f.err
}

func TestCaseAlias(t *testing.T) {
	for _, tc := range []struct {
		names    []string
		src, dst string
		want     bool
	}{
		// The server found README.md, but the directory only has
		// readme.md: it is the same file.
		{[]string{"a", "readme.md"}, "/d/readme.md", "/d/README.md", true},
		// Both exist: the names are case-sensitive.
		{[]string{"README.md", "readme.md"}, "/d/readme.md", "/d/README.md", false},
		{[]string{"readme.md"}, "/d/readme.md", "/d/readme.md", false},
		{[]string{"readme.md", "notes"}, "/d/notes", "/d/README.md", false},
		{[]string{"readme.md"}, "/d/readme.md", "/e/README.md", false},
		{[]string{"other"}, "/d/readme.md", "/d/README.md", false},
		{[]string{"readme.md"}, "/readme.md", "/README.md", true},
	} {
		p := sftpPaths{fs: foldFS{names: tc.names}}
		if got := p.caseAlias(tc.src, tc.dst); got != tc.want {
			t.Errorf("caseAlias(%q, %q) in %q = %v, want %v", tc.src, tc.dst, tc.names, got, tc.want)
		}
	}
	p := sftpPaths{fs: foldFS{names: []string{"readme.md"}, err: os.ErrPermission}}
	if p.caseAlias("/d/readme.md", "/d/README.md") {
		t.Error("caseAlias() = true when the directory can't be read")
	}
}
