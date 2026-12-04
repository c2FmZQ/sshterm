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

// Command wasmlimit sets the maximum size of the memory of preview.wasm, the
// image decoder of the previews, to preview.MaxMemory. Go's WebAssembly
// modules define their memory without a maximum. With one, an allocation
// past it makes the Go program fail: the decoding stops with an error,
// whatever decodeCost estimated, before the worker takes the page's memory.
//
// Usage: go run ./internal/wasmlimit <file.wasm>
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/c2FmZQ/sshterm/internal/preview"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: wasmlimit <file.wasm>")
		os.Exit(2)
	}
	name := os.Args[1]
	wasm, err := os.ReadFile(name)
	if err == nil {
		wasm, err = setMaxMemory(wasm, preview.MaxMemory/pageSize)
	}
	if err == nil {
		err = os.WriteFile(name, wasm, 0o644)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "wasmlimit: %s: %v\n", name, err)
		os.Exit(1)
	}
}

// pageSize is the size of a page of WebAssembly memory.
const pageSize = 64 << 10

// setMaxMemory returns the WebAssembly module wasm with the maximum size of
// the memory that it defines set to maxPages.
func setMaxMemory(wasm []byte, maxPages uint64) ([]byte, error) {
	if len(wasm) < 8 || string(wasm[:4]) != "\x00asm" || binary.LittleEndian.Uint32(wasm[4:]) != 1 {
		return nil, errors.New("not a WebAssembly module")
	}
	out := append([]byte(nil), wasm[:8]...)
	found := false
	for i := 8; i < len(wasm); {
		id := wasm[i]
		n, l := binary.Uvarint(wasm[i+1:])
		if l <= 0 || n > uint64(len(wasm)) {
			return nil, errors.New("invalid section")
		}
		start := i + 1 + l
		end := start + int(n)
		if end > len(wasm) {
			return nil, errors.New("invalid section")
		}
		if id != 5 {
			out = append(out, wasm[i:end]...)
			i = end
			continue
		}
		// The memory section: one memory, with its limits: a flag, 0
		// without a maximum, or 1 with one, and the minimum.
		body := wasm[start:end]
		count, l := binary.Uvarint(body)
		if l <= 0 || count != 1 || len(body) <= l {
			return nil, errors.New("unexpected memory section")
		}
		flags := body[l]
		minPages, l2 := binary.Uvarint(body[l+1:])
		if l2 <= 0 || (flags != 0 && flags != 1) {
			return nil, errors.New("unexpected memory limits")
		}
		if minPages > maxPages {
			return nil, fmt.Errorf("the minimum memory, %d pages, is more than %d pages", minPages, maxPages)
		}
		limits := binary.AppendUvarint([]byte{1, 1}, minPages)
		limits = binary.AppendUvarint(limits, maxPages)
		out = append(out, 5)
		out = binary.AppendUvarint(out, uint64(len(limits)))
		out = append(out, limits...)
		found = true
		i = end
	}
	if !found {
		return nil, errors.New("no memory section")
	}
	return out, nil
}
