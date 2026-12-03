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

//go:build js && wasm

package terminal

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

// PromptKind is the kind of answer that a prompt expects.
type PromptKind string

const (
	// PromptText expects a line of text.
	PromptText PromptKind = "text"
	// PromptPassword expects a secret, e.g. a passphrase.
	PromptPassword PromptKind = "password"
	// PromptConfirm expects "yes" or "no".
	PromptConfirm PromptKind = "confirm"
	// PromptChoice expects the Value of one of the Options.
	PromptChoice PromptKind = "choice"
)

// PromptRequest is a question for a PromptHandler. The text has no escape
// sequences.
type PromptRequest struct {
	Kind PromptKind `json:"kind"`
	// Message is information to show with the question, if any.
	Message string `json:"message,omitempty"`
	// Question is the question itself. It is empty for PromptChoice.
	Question string `json:"question,omitempty"`
	// Default is the default answer of PromptConfirm ("yes" or "no") and
	// PromptChoice (an option's Value).
	Default string         `json:"default,omitempty"`
	Options []PromptOption `json:"options,omitempty"`
}

// PromptOption is one of the options of a PromptChoice.
type PromptOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// PromptHandler answers the prompts in place of the terminal, e.g. with a
// dialog. It returns ok=false when the user cancels the prompt.
type PromptHandler func(req PromptRequest) (answer string, ok bool)

// ErrCanceled is returned by Prompt and ReadPassword when the user cancels a
// prompt that the PromptHandler shows.
var ErrCanceled = fmt.Errorf("prompt canceled: %w", context.Canceled)

// SetPromptHandler sets the handler that answers Prompt, ReadPassword,
// Confirm, and Choose, instead of the user typing in the terminal. The prompts
// and the answers are still shown in the terminal, except secrets. A nil
// handler restores the default.
func (t *Terminal) SetPromptHandler(h PromptHandler) {
	t.tw.mu.Lock()
	defer t.tw.mu.Unlock()
	t.tw.promptHandler = h
}

func (t *Terminal) promptHandler() PromptHandler {
	t.tw.mu.Lock()
	defer t.tw.mu.Unlock()
	return t.tw.promptHandler
}

var escapeRE = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(\x07|\x1b\\\\)|\x1b.")

// stripEscapes removes the terminal escape sequences, e.g. colors, from s.
func stripEscapes(s string) string {
	return escapeRE.ReplaceAllString(s, "")
}

// newRequest returns a request for prompt. The last line of the prompt is the
// question. The lines before it are the message.
func newRequest(kind PromptKind, prompt string) PromptRequest {
	p := strings.TrimSpace(stripEscapes(prompt))
	req := PromptRequest{Kind: kind, Question: p}
	if i := strings.LastIndex(p, "\n"); i >= 0 {
		req.Message = strings.TrimSpace(p[:i])
		req.Question = strings.TrimSpace(p[i+1:])
	}
	req.Question = strings.TrimSpace(strings.TrimSuffix(req.Question, ":"))
	return req
}

// askHandler shows prompt in the terminal, and gets the answer from h. Secret
// answers are not shown.
func (t *Terminal) askHandler(h PromptHandler, kind PromptKind, prompt string) (string, error) {
	t.Print(prompt)
	answer, ok := h(newRequest(kind, prompt))
	if !ok {
		t.Print("^C\n")
		return "", ErrCanceled
	}
	if kind == PromptPassword {
		t.Print("\n")
	} else {
		t.Printf("%s\n", termsafe.Text(answer))
	}
	return answer, nil
}

// Choose shows message, and asks the user to choose one of the options. In
// the terminal, the options are numbered, and the user enters a number. It
// returns the index of the option, or def if the answer is not valid.
func (t *Terminal) Choose(message string, options []string, def int) int {
	t.Print(message)
	t.Printf("Options:\n")
	for i, o := range options {
		if i == def {
			o += " (default)"
		}
		t.Printf(" %d- %s\n", i+1, o)
	}
	parse := func(ans string) int {
		if n, err := strconv.Atoi(strings.TrimSpace(ans)); err == nil && n >= 1 && n <= len(options) {
			return n - 1
		}
		return def
	}

	h := t.promptHandler()
	if h == nil {
		ans, _ := t.Prompt("Choice> ")
		return parse(ans)
	}
	req := PromptRequest{
		Kind:    PromptChoice,
		Message: strings.TrimSpace(stripEscapes(message)),
		Default: strconv.Itoa(def + 1),
	}
	for i, o := range options {
		req.Options = append(req.Options, PromptOption{Value: strconv.Itoa(i + 1), Label: o})
	}
	t.Print("Choice> ")
	ans, ok := h(req)
	choice := def
	if ok {
		choice = parse(ans)
	}
	t.Printf("%d\n", choice+1)
	return choice
}
