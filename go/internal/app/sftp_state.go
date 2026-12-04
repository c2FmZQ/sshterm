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

// This file has the parts of the sftp session's state for the graphical panel
// that don't depend on the browser, so that they can be tested natively.

import (
	"io/fs"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

// maxSFTPEntries is the maximum number of entries of a directory in GUISFTP.
const maxSFTPEntries = 5000

// GUISFTP is the state of the sftp session that runs in the tab, if any. All
// of it comes from the server, except Target: it can't be trusted.
type GUISFTP struct {
	// Target is the user@host of the session, as given to the sftp command.
	Target string `json:"target"`
	// Ready is true when the session is at its sftp> prompt, i.e. ExecSFTP
	// can run a command.
	Ready bool   `json:"ready"`
	Cwd   string `json:"cwd"`
	Home  string `json:"home"`
	// CwdSafe is false when Cwd or Home can't be shown or typed as is, see
	// safePath. Then the panel can't build commands from them.
	CwdSafe bool `json:"cwdSafe"`
	// Loading is true while the entries of Cwd are read. Meanwhile, Dir,
	// Entries, Truncated, and Error are still those of the last read.
	Loading bool `json:"loading,omitempty"`
	// Dir is the directory that was read last. Entries, Truncated, and
	// Error are the result of that read.
	Dir     string         `json:"dir"`
	Entries []GUIFileEntry `json:"entries"`
	// Truncated is true when Dir has more than maxSFTPEntries entries. The
	// first ones, sorted by name, are in Entries.
	Truncated bool `json:"truncated,omitempty"`
	// Error is the error that reading Dir returned, if any. Entries is
	// then empty.
	Error string `json:"error,omitempty"`
}

// GUIFileEntry is an entry of a remote directory.
type GUIFileEntry struct {
	// Name is the name of the entry, as the server returned it. When Safe
	// is false, it must not be shown as is.
	Name string `json:"name"`
	// Safe is false when the name can't be shown or typed as is, see
	// safeFileName. Then the panel can't build commands from it.
	Safe bool `json:"safe"`
	// Type is one of dir, file, link, or other.
	Type string `json:"type"`
	Size int64  `json:"size"`
	// Mode is the mode as the sftp ls -l command shows it, in the format
	// of fs.FileMode, e.g. -rw-r--r-- or dtrwxrwxrwx.
	Mode string `json:"mode"`
	// Perm is the permission bits as chmod takes them, e.g. 0o644.
	Perm uint32 `json:"perm"`
	// ModTime is in seconds since the Unix epoch.
	ModTime int64 `json:"mtime"`
	// For links, Link is the target, with unsafe characters replaced, and
	// LinkType is the type of what it points to, if they could be read.
	Link     string `json:"link,omitempty"`
	LinkType string `json:"linkType,omitempty"`
}

// fileType returns the Type of a GUIFileEntry with mode m.
func fileType(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "link"
	case m.IsDir():
		return "dir"
	case m.IsRegular():
		return "file"
	default:
		return "other"
	}
}

// unixPerm returns the permission bits of m as chmod takes them.
func unixPerm(m fs.FileMode) uint32 {
	p := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		p |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		p |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		p |= 0o1000
	}
	return p
}

// safeText returns whether s is valid UTF-8 that termsafe doesn't change,
// i.e. that can be shown, and typed in a command, as is. Invalid UTF-8 would
// also change when it is sent to the panel.
func safeText(s string) bool {
	return utf8.ValidString(s) && termsafe.Name(s) == s
}

// safeFileName returns whether name, the name of an entry of a directory, can
// be shown and used in a command as is. It must also be a single path
// element: a hostile server could send names like "../x".
func safeFileName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.Contains(name, "/") && safeText(name)
}

// safePath returns whether p, an absolute path from the server, can be shown
// and used in a command as is.
func safePath(p string) bool {
	return strings.HasPrefix(p, "/") && safeText(p)
}

// fileEntries returns the entries of a directory for GUISFTP, sorted by name,
// at most max of them. truncated is true when there were more. The links are
// not resolved. The "." and ".." entries are skipped.
func fileEntries(infos []fs.FileInfo, max int) (entries []GUIFileEntry, truncated bool) {
	entries = []GUIFileEntry{}
	for _, fi := range infos {
		if name := fi.Name(); name == "." || name == ".." {
			continue
		}
		entries = append(entries, GUIFileEntry{
			Name:    fi.Name(),
			Safe:    safeFileName(fi.Name()),
			Type:    fileType(fi.Mode()),
			Size:    fi.Size(),
			Mode:    fi.Mode().String(),
			Perm:    unixPerm(fi.Mode()),
			ModTime: fi.ModTime().Unix(),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	if len(entries) > max {
		entries = entries[:max]
		truncated = true
	}
	return entries, truncated
}
