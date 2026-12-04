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
	"bytes"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestReadForView(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		size    int64
		limit   int64
		wantErr bool
	}{
		{name: "empty", content: "", size: 0, limit: 10},
		{name: "small", content: "hello", size: 5, limit: 10},
		{name: "at the limit", content: "0123456789", size: 10, limit: 10},
		{name: "too large", content: "0123456789a", size: 11, limit: 10, wantErr: true},
		{name: "negative size", content: "", size: -1, limit: 10, wantErr: true},
		// The file grew after its size was read.
		{name: "grew past the limit", content: "0123456789abc", size: 5, limit: 10, wantErr: true},
		{name: "grew", content: "0123456", size: 5, limit: 10},
		{name: "shrank", content: "012", size: 5, limit: 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readForView(strings.NewReader(tc.content), tc.size, tc.limit)
			if (err != nil) != tc.wantErr {
				t.Fatalf("readForView() err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && !bytes.Equal(got, []byte(tc.content)) {
				t.Errorf("readForView() = %q, want %q", got, tc.content)
			}
			if err != nil && !strings.Contains(err.Error(), "use get") {
				t.Errorf("readForView() err = %v, want a hint to use get", err)
			}
		})
	}
}

// TestReadForViewMemory checks that the file is read into one buffer of its
// size: the memory of ssh.wasm never shrinks.
func TestReadForViewMemory(t *testing.T) {
	const size = 8 << 20
	content := bytes.Repeat([]byte("x"), size)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := readForView(bytes.NewReader(content), size, 32<<20)
	runtime.ReadMemStats(&after)
	if err != nil || len(got) != size {
		t.Fatalf("readForView() = %d bytes, %v", len(got), err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > size+64<<10 {
		t.Errorf("readForView() allocated %d bytes for %d", n, size)
	}
}

// A file that grows while it is read, or a server that lies about its size,
// doesn't make readForView allocate more than twice the limit, or more than
// one buffer if its size is the limit already.
func TestReadForViewGrows(t *testing.T) {
	const limit = 8 << 20
	for _, tc := range []struct {
		size, served int64
		ok           bool
		// buffers is the number of buffers of the limit's size.
		buffers int64
	}{
		{limit, limit + 1, false, 1},
		{0, limit, true, 1},
		{0, 4 * limit, false, 1},
		{limit / 2, limit, true, 2},
		{limit / 2, 4 * limit, false, 2},
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		got, err := readForView(io.LimitReader(zeros{}, tc.served), tc.size, limit)
		runtime.ReadMemStats(&after)
		if ok := err == nil; ok != tc.ok || (ok && int64(len(got)) != tc.served) {
			t.Errorf("readForView(%d served, size %d) = %d bytes, %v", tc.served, tc.size, len(got), err)
		}
		if n := after.TotalAlloc - before.TotalAlloc; n > uint64(tc.buffers*limit+64<<10) {
			t.Errorf("readForView(%d served, size %d) allocated %d bytes", tc.served, tc.size, n)
		}
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}
