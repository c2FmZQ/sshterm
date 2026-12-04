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

package main

import (
	"bytes"
	"testing"
)

func TestSetMaxMemory(t *testing.T) {
	header := []byte("\x00asm\x01\x00\x00\x00")
	// A type section, a memory section without a maximum, min 300 pages
	// (a LEB128 of 2 bytes), and a custom section.
	types := []byte{1, 4, 1, 0x60, 0, 0}
	custom := []byte{0, 3, 1, 'x', 9}
	in := bytes.Join([][]byte{header, types, {5, 4, 1, 0, 0xac, 0x02}, custom}, nil)
	got, err := setMaxMemory(in, 12288)
	if err != nil {
		t.Fatalf("setMaxMemory() = %v", err)
	}
	// 12288 is 0x80 0x60.
	want := bytes.Join([][]byte{header, types, {5, 6, 1, 1, 0xac, 0x02, 0x80, 0x60}, custom}, nil)
	if !bytes.Equal(got, want) {
		t.Errorf("setMaxMemory() = %x, want %x", got, want)
	}
	// Again: the maximum is replaced.
	if got2, err := setMaxMemory(got, 100*16); err != nil || !bytes.Equal(got2, bytes.Join([][]byte{header, types, {5, 6, 1, 1, 0xac, 0x02, 0xc0, 0x0c}, custom}, nil)) {
		t.Errorf("setMaxMemory() again = %x, %v", got2, err)
	}
	for name, in := range map[string][]byte{
		"not wasm":     []byte("hello world"),
		"no memory":    bytes.Join([][]byte{header, types}, nil),
		"min over max": bytes.Join([][]byte{header, {5, 4, 1, 0, 0xac, 0x02}}, nil),
		"cut short":    bytes.Join([][]byte{header, {5, 9, 1, 0}}, nil),
		"shared":       bytes.Join([][]byte{header, {5, 4, 1, 3, 1, 2}}, nil),
	} {
		max := uint64(12288)
		if name == "min over max" {
			max = 10
		}
		if _, err := setMaxMemory(in, max); err == nil {
			t.Errorf("%s: setMaxMemory() succeeded", name)
		}
	}
}
