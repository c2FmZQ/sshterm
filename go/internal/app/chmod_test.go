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

import "testing"

func TestParseMode(t *testing.T) {
	for _, tc := range []struct {
		mode     string
		old, new uint32
		dir      bool
	}{
		{"644", 0o2775, 0o644, false},
		{"2775", 0o644, 0o2775, false},
		{"0", 0o777, 0, false},
		{"g+w", 0o2755, 0o2775, false},
		{"g-w", 0o2775, 0o2755, false},
		{"o-rwx", 0o1777, 0o1770, false},
		{"u+x,g-w", 0o664, 0o744, false},
		{"u+x-w", 0o644, 0o544, false},
		{"+x", 0o644, 0o755, false},
		{"a-w", 0o4775, 0o4555, false},
		{"go=r", 0o2777, 0o744, false},
		{"u=rw", 0o4755, 0o655, false},
		{"g+s", 0o755, 0o2755, false},
		{"u-s", 0o6755, 0o2755, false},
		{"o+t", 0o777, 0o1777, false},
		{"+t", 0o777, 0o1777, false},
		{"ug+t", 0o777, 0o777, false},
		{"g+r,g-r", 0o640, 0o600, false},
		// Like GNU chmod: = keeps the setuid and setgid bits of a
		// directory, unless it has s, and o has the sticky bit.
		{"g=rx", 0o2775, 0o755, false},
		{"g=rx", 0o2775, 0o2755, true},
		{"g=rxs", 0o775, 0o2755, true},
		{"g-s", 0o2775, 0o775, true},
		{"o=r", 0o1777, 0o774, true},
		// And so does an octal mode, of at most four digits.
		{"755", 0o2775, 0o2755, true},
		{"0755", 0o6775, 0o6755, true},
		{"1755", 0o2775, 0o3755, true},
		{"00755", 0o2775, 0o755, true},
		{"755", 0o2775, 0o755, false},
	} {
		f, needsOld, err := parseMode(tc.mode)
		if err != nil {
			t.Errorf("parseMode(%q) = %v", tc.mode, err)
			continue
		}
		if got := f(tc.old, tc.dir); got != tc.new {
			t.Errorf("parseMode(%q)(%o, %v) = %o, want %o", tc.mode, tc.old, tc.dir, got, tc.new)
		}
		// The current mode is read unless the new one is the same for
		// all files, i.e. the sftp command calls f with 0, false.
		if !needsOld && (f(tc.old, tc.dir) != f(0, false) || f(0, true) != f(0, false)) {
			t.Errorf("parseMode(%q) doesn't need the current mode, but depends on it", tc.mode)
		}
	}
	for _, mode := range []string{"", "8", "17777", "g", "g+q", "x+r", "u+r,", ",u+r", "-1", "u r"} {
		if _, _, err := parseMode(mode); err == nil {
			t.Errorf("parseMode(%q) succeeded", mode)
		}
	}
}
