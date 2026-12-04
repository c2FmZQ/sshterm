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

package app

import (
	"fmt"
	"io"
)

// viewMaxSize is the size of the largest file that the view command reads.
const viewMaxSize = 32 << 20

// ViewFile describes a file that the view command hands to the page's viewer,
// with its content. See SetGUIViewHandler.
type ViewFile struct {
	// Name is the file's name, from the server: it is untrusted.
	Name string `json:"name"`
	// Path is the file's absolute path, as the command resolved it.
	Path string `json:"path"`
	// PathSafe is true when Path can be used in a command as is, e.g. get,
	// see safePath. Otherwise, Shown is Path as it is shown, see shownPath.
	PathSafe bool   `json:"pathSafe"`
	Shown    string `json:"shown,omitempty"`
	// Size and ModTime are the file's size, and its modification time in
	// seconds, as the server reports them, when it is opened.
	Size    int64 `json:"size"`
	ModTime int64 `json:"mtime"`
	// Session identifies the sftp session in the tab. The page may keep
	// the content of the files that it showed during the session, by
	// session, path, size, and modification time: see SetGUIViewHandler.
	Session int `json:"session"`
}

// errViewTooLarge returns the error of a file that is too large to view.
func errViewTooLarge(size, limit int64) error {
	return fmt.Errorf("too large to view (%d bytes, the limit is %d MiB): use get", size, limit>>20)
}

// readForView reads r, a regular file whose size is size, if it is at most
// limit bytes. The file may grow while it is read: it never reads more than
// limit+1 bytes.
func readForView(r io.Reader, size, limit int64) ([]byte, error) {
	if size < 0 || size > limit {
		return nil, errViewTooLarge(size, limit)
	}
	// One more byte, to see whether it grew: the buffer is allocated once,
	// unless it did.
	data := make([]byte, size+1)
	n, err := io.ReadFull(r, data)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	if int64(n) <= size {
		return data[:n], nil
	}
	// It grew past the limit already: e.g. its size was the limit.
	if int64(n) > limit {
		return nil, errViewTooLarge(int64(n), limit)
	}
	// It grew: read the rest into a buffer of limit+1 bytes, allocated
	// once, which is at most twice the limit in all.
	full := make([]byte, limit+1)
	copy(full, data)
	data = nil
	m, err := io.ReadFull(r, full[n:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	if n += m; int64(n) > limit {
		return nil, errViewTooLarge(int64(n), limit)
	}
	return full[:n], nil
}
