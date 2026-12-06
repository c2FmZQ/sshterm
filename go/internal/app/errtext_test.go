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
	"io/fs"
	"testing"

	"github.com/c2FmZQ/sshterm/internal/shellwords"
)

// TestErrorText checks that the messages of the errors are escaped once: the
// names in them are shown like ls shows them, and can be pasted.
func TestErrorText(t *testing.T) {
	// A message from the server, with an escape of its own, and an
	// invisible character.
	server := errors.New("denied \\u0041\u200b")
	errKind := errors.New("invalid command")
	for _, tc := range []struct {
		err  error
		want string
	}{
		{server, `denied \\u0041\u200b`},
		{nameError("a\u200bb", server), `"a\u200bb": denied \\u0041\u200b`},
		{nameError("-x", fs.ErrPermission), `./-x: permission denied`},
		{shownErrorf(`"a b" -> c`, nameError("d\x01", server)), `"a b" -> c: "d\x01": denied \\u0041\u200b`},
		{wrapError(errKind, nameError("a\u200bb", server)), `invalid command: "a\u200bb": denied \\u0041\u200b`},
		{joinErrors(nil, nameError("a\u200bb", server), server), "\"a\\u200bb\": denied \\\\u0041\\u200b\ndenied \\\\u0041\\u200b"},
		// Wrapped by another package: escaped again, but still
		// readable.
		{fmt.Errorf("x: %w", nameError("a\u200bb", server)), `x: "a\\u200bb": denied \\\\u0041\\u200b`},
	} {
		if got := errorText(tc.err); got != tc.want {
			t.Errorf("errorText(%q) = %s, want %s", tc.err, got, tc.want)
		}
	}
	if joinErrors(nil, nil) != nil {
		t.Error("joinErrors(nil, nil) isn't nil")
	}
	err := joinErrors(wrapError(errKind, nameError("x", fs.ErrExist)))
	if !errors.Is(err, errKind) || !errors.Is(err, fs.ErrExist) {
		t.Errorf("errors.Is(%v): false", err)
	}
	// The name in the message can be pasted.
	msg := errorText(nameError("a\u200bb", server))
	if args, _ := shellwords.Parse(msg[:len(`"a\u200bb"`)]); len(args) != 1 || args[0] != "a\u200bb" {
		t.Errorf("Parse(%s) = %q", msg, args)
	}
}
