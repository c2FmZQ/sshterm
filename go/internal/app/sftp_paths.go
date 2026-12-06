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
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/pkg/sftp"

	"github.com/c2FmZQ/sshterm/internal/shellwords"
)

// globFS is what sftpPaths needs from the sftp client: *sftp.Client.
type globFS interface {
	Lstat(name string) (os.FileInfo, error)
	Stat(name string) (os.FileInfo, error)
	ReadDir(name string) ([]os.FileInfo, error)
}

// sftpPaths turns the arguments of the sftp commands into the remote paths
// that they name. cwd and home are the current and home directories of the
// session. It is in its own file, without the js build tag, so that it is
// tested with pkg/sftp's client and server, see sftp_paths_test.go.
type sftpPaths struct {
	fs   globFS
	cwd  string
	home string
}

// base returns the directory that name, a name that the user typed or that
// expandArgs returned, is relative to, and the rest of name: the home
// directory for "~" and "~/...", the root for an absolute path, and the
// current directory otherwise. Only a name that is "~", or that starts with
// "~/", as given, is in the home directory: "./~" is the file named "~" in
// the current directory.
func (p sftpPaths) base(name string) (dir, rest string) {
	switch {
	case name == "~":
		return p.home, ""
	case strings.HasPrefix(name, "~/"):
		return p.home, name[2:]
	case path.IsAbs(name):
		return "/", name
	default:
		return p.cwd, name
	}
}

// resolve returns the absolute path of name, see base.
func (p sftpPaths) resolve(name string) string {
	dir, rest := p.base(name)
	return path.Join(dir, rest)
}

// tildeName returns name, an absolute path, as the prompt shows it: "~" for
// the home directory, and "~/..." for a path in it.
func (p sftpPaths) tildeName(name string) string {
	switch {
	case name == p.home:
		return "~"
	case p.home != "/" && strings.HasPrefix(name, p.home+"/"):
		return "~" + name[len(p.home):]
	}
	return name
}

// caseAlias returns whether dst, an absolute path that exists, is the file
// src under a name that differs only by its case, on a server whose names
// are case-insensitive: dst is then found, but its directory has src, and no
// entry with the name of dst. Renaming src to dst, e.g. readme.md to
// README.md, doesn't replace anything.
func (p sftpPaths) caseAlias(src, dst string) bool {
	dir, from := path.Split(src)
	dir2, to := path.Split(dst)
	if dir != dir2 || from == to || !strings.EqualFold(from, to) {
		return false
	}
	ll, err := p.fs.ReadDir(dir)
	if err != nil {
		return false
	}
	var found bool
	for _, f := range ll {
		switch f.Name() {
		case to:
			return false
		case from:
			found = true
		}
	}
	return found
}

// relName returns name, an absolute path, relative to the current
// directory if it is in it, in a form that resolve maps back to name, and
// that the commands take for a name: e.g. "./~", which isn't the home
// directory, and "./-", which isn't the previous directory of cd.
func (p sftpPaths) relName(name string) string {
	rel, ok := strings.CutPrefix(name, p.cwd+"/")
	if !ok {
		return name
	}
	if rel == "" {
		return "./"
	}
	return shellwords.LiteralName(rel)
}

// globPattern returns the pattern of the absolute paths that pa, a pattern
// that the user typed, matches, like resolve: the characters of cwd and
// home are literal, e.g. the brackets of "x[1]".
func (p sftpPaths) globPattern(pa string) string {
	dir, rest := p.base(pa)
	return path.Join(shellwords.EscapeWild(dir), rest)
}

// glob returns the paths that pattern, an absolute pattern from
// globPattern, matches, like sftp.Client.Glob, which isn't used: it reads
// the directory of each component that has a backslash, e.g. the escaped
// brackets of "x\[1\]", which is slow in large directories, and fails in
// those that can't be read. glob reads only the directories of the
// components that have wildcards, see shellwords.HasWild, and matches their
// entries with sftp.Match. A component without one is looked up, with Lstat
// if it is the last one. A directory that can't be read has no matches. The
// error is that of a bad pattern, see sftp.ErrBadPattern.
func (p sftpPaths) glob(pattern string) ([]string, error) {
	parts := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	paths := []string{"/"}
	for i, part := range parts {
		last := i == len(parts)-1
		var next []string
		for _, d := range paths {
			if !shellwords.HasWild(part) {
				name := path.Join(d, shellwords.UnquoteWild(part))
				if last {
					if _, err := p.fs.Lstat(name); err != nil {
						continue
					}
				}
				next = append(next, name)
				continue
			}
			entries, err := p.fs.ReadDir(d)
			if err != nil {
				continue
			}
			for _, e := range entries {
				ok, err := sftp.Match(part, e.Name())
				if err != nil {
					return nil, err
				}
				if ok {
					next = append(next, path.Join(d, e.Name()))
				}
			}
		}
		paths = next
	}
	return paths, nil
}

// errNotDirOnly is the error of expandArgs for a pattern that ends with "/",
// and matches files that aren't directories only.
var errNotDirOnly = errors.New("not a directory")

// expandArgs expands the patterns in, arguments that shellwords.Parse
// returned with QuoteWild, into the names of the files that they match,
// relative to the current directory when they are in it, see relName. A
// pattern that ends with "/" matches only directories: if it matches only
// other files, e.g. "file/", it is an error. A pattern that matches nothing,
// e.g. the name of a new file, is returned as is, without its escapes.
func (p sftpPaths) expandArgs(in []string) ([]string, error) {
	var out []string
	var errs []error
	for _, pa := range in {
		dirOnly := strings.HasSuffix(pa, "/")
		matches, err := p.glob(p.globPattern(pa))
		if err != nil {
			out = append(out, shellwords.UnquoteWild(pa))
			continue
		}
		count := 0
		for _, m := range matches {
			if dirOnly {
				if st, err := p.fs.Stat(m); err == nil && st.IsDir() {
					count++
					out = append(out, p.relName(m+"/"))
				}
				continue
			}
			count++
			out = append(out, p.relName(m))
		}
		switch {
		case count == 0 && len(matches) > 0:
			errs = append(errs, nameError(shellwords.UnquoteWild(pa), errNotDirOnly))
		case count == 0:
			out = append(out, shellwords.UnquoteWild(pa))
		}
	}
	if err := joinErrors(errs...); err != nil {
		return nil, err
	}
	return out, nil
}

// errNotLiteral is returned by checkLiteral.
var errNotLiteral = errors.New("the command line isn't the one that the panel built")

// checkLiteral checks a command line that the graphical panel built from
// argv with shellwords.Join, as the sftp commands read it, before it runs:
// it must be argv, and each argument after the command and its flags must
// name one path, the one that the panel gave, e.g. its wildcards are
// literal. The panel's commands are safe because Join quotes them, and
// shellwords.Parse and EscapeWild keep the quoted wildcards literal: this
// stops a command if that ever changes, instead of expanding a wildcard,
// e.g. in rm -R.
//
// It is local, and cheap: it doesn't call glob. The argument must be the
// path that the panel gave, which expandArgs returns when nothing matches,
// and the pattern that expandArgs gives glob must be that path with all its
// special characters escaped, which matches that path only: glob looks it
// up, see TestSFTPMatch.
func (p sftpPaths) checkLiteral(line string, argv []string) error {
	parsed, _ := shellwords.Parse(line, shellwords.QuoteWild())
	if len(parsed) != len(argv) {
		return fmt.Errorf("%w: %d arguments, not %d", errNotLiteral, len(parsed), len(argv))
	}
	flags := true
	for i, pa := range parsed {
		if got := shellwords.UnquoteWild(pa); got != argv[i] {
			return &shownError{msg: errNotLiteral.Error() + ": " + shellwords.Quote(got) + ", not " + shellwords.Quote(argv[i]), err: errNotLiteral}
		}
		if i == 0 {
			continue
		}
		// The flags come first, and aren't expanded. Like Go's flag
		// package, "--" ends them, and "-" isn't one.
		if flags && pa == "--" {
			flags = false
			continue
		}
		if flags && strings.HasPrefix(pa, "-") && pa != "-" {
			continue
		}
		flags = false
		// The argument is argv[i], see above: when it matches nothing,
		// expandArgs returns it as is.
		if pattern, want := p.globPattern(pa), shellwords.EscapeWild(p.resolve(argv[i])); pattern != want {
			return &shownError{msg: errNotLiteral.Error() + ": " + shellwords.QuoteName(argv[i]) + " is the pattern " + shellwords.Quote(pattern), err: errNotLiteral}
		}
	}
	return nil
}
