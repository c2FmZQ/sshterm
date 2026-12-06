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
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// parseMode parses the mode of the sftp chmod command, and returns a
// function that returns the new mode of a file from its current one, both
// with the setuid, setgid, and sticky bits, and whether it is a directory.
// The mode is octal, e.g. 2775, or symbolic, like GNU chmod's: clauses
// separated by commas, each with the classes that it changes, u, g, o (with
// the sticky bit), or a (all, the default, without umask), and operations,
// + (add), - (remove), or = (set), with the permissions r, w, x, s (setuid or
// setgid), and t (sticky). E.g. "g+w,o-rwx", or "u+x-w". Like GNU chmod, =
// keeps the setuid and setgid bits of a directory, unless it has s, and so
// does an octal mode with at most four digits, e.g. 755, but not 00755.
// needsOld is false when the new mode doesn't depend on the current one, or
// on whether the file is a directory, e.g. 00755: the file doesn't need to
// be read first.
func parseMode(s string) (mode func(old uint32, dir bool) uint32, needsOld bool, err error) {
	if s == "" {
		return nil, false, errors.New("empty mode")
	}
	if strings.Trim(s, "01234567") == "" {
		m, err := strconv.ParseUint(s, 8, 32)
		if err != nil || m > 0o7777 {
			return nil, false, fmt.Errorf("invalid mode %q", s)
		}
		// Like GNU chmod, a directory keeps its setuid and setgid
		// bits, unless the mode has more than four digits, e.g.
		// 00755.
		keep := len(s) <= 4
		return func(old uint32, dir bool) uint32 {
			if dir && keep {
				return uint32(m) | old&0o6000
			}
			return uint32(m)
		}, keep, nil
	}
	type op struct {
		op   byte
		bits uint32
		// mask is the bits of the classes, for =.
		mask uint32
		// s is true when the permissions have s.
		s bool
	}
	var ops []op
	for _, clause := range strings.Split(s, ",") {
		i := 0
		var who uint32
		for ; i < len(clause) && strings.IndexByte("ugoa", clause[i]) >= 0; i++ {
			switch clause[i] {
			case 'u':
				who |= 0o4700
			case 'g':
				who |= 0o2070
			case 'o':
				who |= 0o1007
			case 'a':
				who |= 0o7777
			}
		}
		if who == 0 {
			who = 0o7777
		}
		if i == len(clause) {
			return nil, false, fmt.Errorf("invalid mode %q: no operation", s)
		}
		for i < len(clause) {
			o := op{op: clause[i], mask: who}
			if o.op != '+' && o.op != '-' && o.op != '=' {
				return nil, false, fmt.Errorf("invalid mode %q: unexpected %q", s, clause[i])
			}
			for i++; i < len(clause) && strings.IndexByte("+-=", clause[i]) < 0; i++ {
				switch clause[i] {
				case 'r':
					o.bits |= 0o444
				case 'w':
					o.bits |= 0o222
				case 'x':
					o.bits |= 0o111
				case 's':
					o.bits |= 0o6000
					o.s = true
				case 't':
					o.bits |= 0o1000
				default:
					return nil, false, fmt.Errorf("invalid mode %q: unexpected %q", s, clause[i])
				}
			}
			o.bits &= who
			ops = append(ops, o)
		}
	}
	return func(m uint32, dir bool) uint32 {
		m &= 0o7777
		for _, o := range ops {
			switch o.op {
			case '+':
				m |= o.bits
			case '-':
				m &^= o.bits
			case '=':
				mask := o.mask
				if dir && !o.s {
					mask &^= 0o6000
				}
				m = m&^mask | o.bits
			}
		}
		return m
	}, true, nil
}
