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
	"fmt"
	"io/fs"
	"testing"
	"time"
)

type fakeFileInfo struct {
	name  string
	size  int64
	mode  fs.FileMode
	mtime time.Time
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return f.mtime }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

func TestSafeFileName(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"hello.txt", true},
		{"~", true},
		{"-R", true},
		{`a\b`, true},
		{"*", true},
		{"it's", true},
		{" sp ", true},
		{"日本", true},
		{"", false},
		{".", false},
		{"..", false},
		{"a/b", false},
		{"../x", false},
		{"evil\x1b[31m.txt", false},
		{"tab\there", false},
		{"new\nline", false},
		{"c1\u0085", false},
		{"invoice\u202efdp.exe", false},
		{"isolate\u2066x", false},
		{"bad\xffutf8", false},
	} {
		if got := safeFileName(tc.name); got != tc.want {
			t.Errorf("safeFileName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSafePath(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
		// shown is what shownPath returns.
		shown string
	}{
		{"/", true, ""},
		{"/home/user", true, ""},
		{"/home/user/~", true, ""},
		{"relative", false, "relative"},
		{"", false, ""},
		{"/home/\x1b[31m", false, `"/home/\x1b[31m"`},
		{"/home/\u202eexe", false, `"/home/\u202eexe"`},
		{"/home/\xff", false, `"/home/\xff"`},
		// The page shows it with displayName.
		{"/home/a\\b\u200b", true, ""},
	} {
		if got := safePath(tc.path); got != tc.want {
			t.Errorf("safePath(%q) = %v, want %v", tc.path, got, tc.want)
		}
		if got := shownPath(tc.path); got != tc.shown {
			t.Errorf("shownPath(%q) = %q, want %q", tc.path, got, tc.shown)
		}
	}
}

func TestFileEntries(t *testing.T) {
	mtime := time.Unix(1700000000, 0)
	infos := []fs.FileInfo{
		fakeFileInfo{name: "zeta.txt", size: 12, mode: 0o644, mtime: mtime},
		fakeFileInfo{name: ".", mode: fs.ModeDir | 0o755},
		fakeFileInfo{name: "dir", mode: fs.ModeDir | fs.ModeSticky | 0o777, mtime: mtime},
		fakeFileInfo{name: "..", mode: fs.ModeDir | 0o755},
		fakeFileInfo{name: "link", mode: fs.ModeSymlink | 0o777, mtime: mtime},
		fakeFileInfo{name: "fifo", mode: fs.ModeNamedPipe | 0o600, mtime: mtime},
		fakeFileInfo{name: "suid", mode: fs.ModeSetuid | fs.ModeSetgid | 0o755, mtime: mtime},
		fakeFileInfo{name: "evil\x1b.txt", mode: 0o644, mtime: mtime},
		fakeFileInfo{name: "latin\xe9", mode: 0o644, mtime: mtime},
	}
	entries, truncated := fileEntries(infos, 100)
	if truncated {
		t.Error("truncated is true")
	}
	want := []GUIFileEntry{
		{Name: "dir", Safe: true, Type: "dir", Mode: "dtrwxrwxrwx", Perm: 0o1777, ModTime: 1700000000},
		{Name: "evil\x1b.txt", Safe: false, Shown: `"evil\x1b.txt"`, Type: "file", Mode: "-rw-r--r--", Perm: 0o644, ModTime: 1700000000},
		{Name: "fifo", Safe: true, Type: "other", Mode: "prw-------", Perm: 0o600, ModTime: 1700000000},
		// JSON would change the byte: Shown is what the page shows.
		{Name: "latin\xe9", Safe: false, Shown: `"latin\xe9"`, Type: "file", Mode: "-rw-r--r--", Perm: 0o644, ModTime: 1700000000},
		{Name: "link", Safe: true, Type: "link", Mode: "Lrwxrwxrwx", Perm: 0o777, ModTime: 1700000000},
		{Name: "suid", Safe: true, Type: "file", Mode: "ugrwxr-xr-x", Perm: 0o6755, ModTime: 1700000000},
		{Name: "zeta.txt", Safe: true, Type: "file", Size: 12, Mode: "-rw-r--r--", Perm: 0o644, ModTime: 1700000000},
	}
	if got, want := fmt.Sprintf("%+v", entries), fmt.Sprintf("%+v", want); got != want {
		t.Errorf("fileEntries() =\n%s\nwant\n%s", got, want)
	}
}

func TestFileEntriesTruncated(t *testing.T) {
	var infos []fs.FileInfo
	for i := range 10 {
		infos = append(infos, fakeFileInfo{name: fmt.Sprintf("f%d", 9-i)})
	}
	entries, truncated := fileEntries(infos, 4)
	if !truncated {
		t.Error("truncated is false")
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
	}
	if got, want := fmt.Sprint(names), "[f0 f1 f2 f3]"; got != want {
		t.Errorf("names = %s, want %s", got, want)
	}

	// An empty directory has an empty list, not null, in the JSON.
	entries, truncated = fileEntries(nil, 4)
	if entries == nil || len(entries) != 0 || truncated {
		t.Errorf("fileEntries(nil) = %#v, %v", entries, truncated)
	}
}

func TestIsCwd(t *testing.T) {
	for _, tc := range []struct {
		cwd, from string
		want      bool
	}{
		{"/home/user", "/home/user", true},
		{"/home/user", "/home", false},
		// JSON changes the bytes that aren't valid UTF-8: the panel sends
		// back what it received.
		{"/home/x\xff", "/home/x�", true},
		{"/home/\xff\xfe/x", "/home/��/x", true},
		{"/home/x\xff", "/home/x\xff", true},
		{"/home/x\xff", "/home/x", false},
		{"/home/x\xff", "/home/y�", false},
		// Only the bytes that aren't valid.
		{"/home/x?", "/home/x�", false},
		{"/home/\x1b[31m", "/home/\x1b[31m", true},
	} {
		s := &GUISFTP{Home: "/home/user"}
		s.setCwd(tc.cwd)
		if got := s.isCwd(tc.from); got != tc.want {
			t.Errorf("isCwd(%q) with cwd %q = %v, want %v", tc.from, tc.cwd, got, tc.want)
		}
	}
}
