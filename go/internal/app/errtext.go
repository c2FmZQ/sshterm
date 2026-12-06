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

// The messages of errors are escaped once, when they are shown: see
// errorText.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/c2FmZQ/sshterm/internal/shellwords"
	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

var (
	errNotDir     = errors.New("not a directory")
	errNotRegular = errors.New("not a regular file")
)

// errUnknownCommand returns the error of the command name, which doesn't
// exist.
func errUnknownCommand(name string) error {
	return &shownError{msg: "unknown command " + termsafe.DisplayName(name)}
}

// shownError is an error whose message is already safe to show, as is: the
// names in it are quoted, e.g. with shellwords.QuoteName, and the rest is
// escaped, e.g. with termsafe.Text. errorText shows it as is: escaping it
// again would double the backslashes of its escapes, e.g. "a\u200bb" would
// become "a\\u200bb", which names another file.
type shownError struct {
	msg string
	err error
}

func (e *shownError) Error() string { return e.msg }
func (e *shownError) Unwrap() error { return e.err }

// errorText returns the message of err as it is shown, in the terminal and in
// the graphical panel: as is if err is a shownError, escaped with
// termsafe.Text otherwise, since it can have text from the server. Errors are
// always shown with errorText, which escapes them once.
func errorText(err error) string {
	if e, ok := err.(*shownError); ok {
		return e.msg
	}
	return termsafe.Text(err.Error())
}

// shownErrorf returns a shownError that wraps err, whose message is prefix,
// which must be safe to show, and the message of err, as errorText shows
// it, e.g. "rm: " and the message of err.
func shownErrorf(prefix string, err error) error {
	return &shownError{msg: prefix + ": " + errorText(err), err: err}
}

// nameError returns an error about the file name: its name, quoted like the
// commands show names, and the message of err, e.g. "a b": permission
// denied.
func nameError(name string, err error) error {
	return shownErrorf(shellwords.QuoteName(name), err)
}

// wrapError is like fmt.Errorf("%w: %w", kind, err), but the message of err
// is shown once, see errorText.
func wrapError(kind, err error) error {
	return &shownError{msg: errorText(kind) + ": " + errorText(err), err: fmt.Errorf("%w: %w", kind, err)}
}

// joinErrors is like errors.Join, but the messages of errs are shown once,
// see errorText.
func joinErrors(errs ...error) error {
	var msgs []string
	var all []error
	for _, err := range errs {
		if err != nil {
			msgs = append(msgs, errorText(err))
			all = append(all, err)
		}
	}
	if len(all) == 0 {
		return nil
	}
	return &shownError{msg: strings.Join(msgs, "\n"), err: errors.Join(all...)}
}
