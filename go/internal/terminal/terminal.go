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

//go:build js && wasm

package terminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall/js"

	"golang.org/x/term"

	"github.com/c2FmZQ/sshterm/internal/jsutil"
)

var ErrClosed = errors.New("terminal is closed")

func New(ctx context.Context, t js.Value) *Terminal {
	tt := &Terminal{
		tw: &termWrapper{
			ctx:      ctx,
			xt:       t,
			dataCh:   make(chan []byte, 100),
			injectCh: make(chan []byte, 1),
			closeCh:  make(chan struct{}),
			resizeCh: make(chan resizeEvent, 10),
			onData:   make(map[int]func(k string) any),
		},
	}
	tt.vt = term.NewTerminal(newLineReadWriter(tt.tw), "")
	tt.Escape = tt.vt.Escape
	tt.setDefaultPrompt()

	bellCb := js.FuncOf(func(this js.Value, args []js.Value) any {
		fmt.Fprintf(os.Stderr, "onBell\n")
		return nil
	})
	disp := t.Call("onBell", bellCb)
	tt.tw.dispose = append(tt.tw.dispose, disp)
	tt.tw.funcs = append(tt.tw.funcs, bellCb)
	dataCb := js.FuncOf(func(this js.Value, args []js.Value) any {
		key := args[0].String()
		tt.tw.mu.Lock()
		for _, i := range tt.tw.onDataKeys {
			if r, ok := tt.tw.onData[i](key).(string); ok {
				key = r
			}
		}
		tt.tw.mu.Unlock()

		select {
		case <-tt.tw.ctx.Done():
			return tt.tw.Close()
		case <-tt.tw.closeCh:
		case tt.tw.dataCh <- []byte(key):
		default:
			fmt.Fprintf(os.Stderr, "input buffer full\n")
			return nil
		}
		return nil
	})
	disp = t.Call("onData", dataCb)
	tt.tw.dispose = append(tt.tw.dispose, disp)
	tt.tw.funcs = append(tt.tw.funcs, dataCb)
	resizeCb := js.FuncOf(func(this js.Value, args []js.Value) any {
		event := args[0]
		select {
		case <-tt.tw.ctx.Done():
		case <-tt.tw.closeCh:
		case tt.tw.resizeCh <- resizeEvent{cols: event.Get("cols").Int(), rows: event.Get("rows").Int()}:
		default:
			fmt.Fprintf(os.Stderr, "onresize buffer full\n")
			return nil
		}
		return nil
	})
	disp = t.Call("onResize", resizeCb)
	tt.tw.dispose = append(tt.tw.dispose, disp)
	tt.tw.funcs = append(tt.tw.funcs, resizeCb)

	tt.vt.SetSize(tt.Cols(), tt.Rows())
	go func() {
		for resize := range tt.tw.resizeCh {
			tt.tw.mu.Lock()
			tt.vt.SetSize(resize.cols, resize.rows)
			if tt.tw.onResize != nil {
				select {
				case <-tt.tw.onResizeCtx.Done():
				default:
					tt.tw.onResize(resize.rows, resize.cols)
				}
			}
			tt.tw.mu.Unlock()
		}
	}()
	return tt
}

var _ io.Reader = (*Terminal)(nil)
var _ io.Writer = (*Terminal)(nil)
var _ io.Closer = (*Terminal)(nil)

type Terminal struct {
	tw         *termWrapper
	vt         *term.Terminal
	lastPrompt string
	Escape     *term.EscapeCodes
}

var _ io.Reader = (*termWrapper)(nil)
var _ io.Writer = (*termWrapper)(nil)
var _ io.Closer = (*termWrapper)(nil)

type termWrapper struct {
	ctx      context.Context
	xt       js.Value // xterm.Terminal
	dataCh   chan []byte
	closeCh  chan struct{}
	resizeCh chan resizeEvent
	dispose  []js.Value
	funcs    []js.Func
	r        []byte

	// injectCh holds a line queued by Inject. It is only read while
	// acceptInject is set, i.e. by ReadCommandLine.
	injectCh     chan []byte
	acceptInject atomic.Bool

	mu          sync.Mutex
	onResizeCtx context.Context
	onResize    func(h, w int) error
	onData      map[int]func(k string) any
	onDataKeys  []int
	onDataCount int
	// promptHandler is protected by mu. See SetPromptHandler.
	promptHandler PromptHandler
}

func (t *termWrapper) isClosed() bool {
	select {
	case <-t.closeCh:
		return true
	default:
		return false
	}
}

func (t *termWrapper) Close() error {
	for _, d := range t.dispose {
		d.Call("dispose")
	}
	t.dispose = nil
	for _, f := range t.funcs {
		f.Release()
	}
	t.funcs = nil
	if !t.isClosed() {
		close(t.resizeCh)
		close(t.closeCh)
	}
	return nil
}

func (t *termWrapper) readChunk() error {
	// The input that the user typed comes first. An injected line is only
	// read when no typed input is waiting, so that it can't be inserted in
	// the middle of what the user is typing.
	select {
	case b := <-t.dataCh:
		t.r = append(t.r, b...)
		return nil
	default:
	}
	var injectCh chan []byte
	if len(t.r) == 0 && t.acceptInject.Load() {
		injectCh = t.injectCh
	}
	select {
	case <-t.ctx.Done():
		return t.ctx.Err()
	case b := <-t.dataCh:
		t.r = append(t.r, b...)
		return nil
	case b := <-injectCh:
		t.r = append(t.r, b...)
		return nil
	case <-t.closeCh:
		return io.EOF
	}
}

func (t *termWrapper) Read(b []byte) (int, error) {
	var err error
	for len(t.r) == 0 || (len(b) > len(t.r) && len(t.dataCh) > 0) {
		if err = t.readChunk(); err != nil {
			break
		}
	}
	n := copy(b, t.r)
	t.r = t.r[n:]
	return n, err
}

func (t *termWrapper) Write(b []byte) (int, error) {
	if t.isClosed() {
		return 0, ErrClosed
	}
	ch := make(chan struct{})
	var cb js.Func
	cb = js.FuncOf(func(this js.Value, args []js.Value) any {
		cb.Release()
		close(ch)
		return nil
	})
	t.xt.Call("write", jsutil.Uint8ArrayFromBytes(b), cb)
	<-ch
	return len(b), nil
}

type resizeEvent struct {
	cols int
	rows int
}

// Raw returns the input and output of the terminal for another line editor,
// e.g. a golang.org/x/term Terminal: a U+FFFD in the input is U+FFFF, which
// LineText rewrites back in its lines, see lineInput.
func (t *Terminal) Raw() io.ReadWriter {
	return newLineReadWriter(t.tw)
}

func (t *Terminal) defaultPrompt() string {
	return string(t.vt.Escape.Green) + "sshterm> " + string(t.vt.Escape.Reset)
}

func (t *Terminal) setDefaultPrompt() {
	t.SetPrompt(t.defaultPrompt())
}

func (t *Terminal) OnResize(ctx context.Context, f func(h, w int) error) {
	t.tw.mu.Lock()
	defer t.tw.mu.Unlock()
	t.tw.onResizeCtx = ctx
	t.tw.onResize = f
}

func (t *Terminal) OnData(f func(string) any) (cancel func()) {
	t.tw.mu.Lock()
	defer t.tw.mu.Unlock()
	count := t.tw.onDataCount
	t.tw.onData[count] = f
	t.tw.onDataCount++

	sort := func() {
		n := make([]int, 0, len(t.tw.onData))
		for k := range t.tw.onData {
			n = append(n, k)
		}
		sort.Sort(sort.Reverse(sort.IntSlice(n)))
		t.tw.onDataKeys = n
	}
	sort()

	return func() {
		t.tw.mu.Lock()
		defer t.tw.mu.Unlock()
		delete(t.tw.onData, count)
		sort()
	}
}

func (t *Terminal) Close() error {
	return t.tw.Close()
}

func (t *Terminal) Read(b []byte) (int, error) {
	return t.tw.Read(b)
}

func (t *Terminal) Write(b []byte) (int, error) {
	return t.vt.Write(b)
}

func (t *Terminal) Print(s string) {
	fmt.Fprint(t, s)
}

func (t *Terminal) Printf(f string, args ...any) {
	fmt.Fprintf(t, f, args...)
}

func (t *Terminal) Errorf(f string, args ...any) {
	s := fmt.Sprintf(f, args...)
	t.Printf("%s%s%s\n", t.vt.Escape.Red, s, t.vt.Escape.Reset)
}

func (t *Terminal) Greenf(f string, args ...any) {
	s := fmt.Sprintf(f, args...)
	t.Printf("%s%s%s", t.vt.Escape.Green, s, t.vt.Escape.Reset)
}

func (t *Terminal) ShowMessage(f string, args ...any) {
	if fn := t.tw.xt.Get("showMessage"); fn.Type() == js.TypeFunction {
		s := strings.TrimSpace(fmt.Sprintf(f, args...))
		t.tw.xt.Call("showMessage", s)
	}
}

func (t *Terminal) Focus() {
	t.tw.xt.Call("focus")
}

func (t *Terminal) Clear() {
	t.tw.xt.Call("clear")
}

// ResetSessionState resets terminal modes/colors that may have been altered by
// a remote session and drains any pending asynchronous query responses from the
// input buffer before returning to the local prompt.
func (t *Terminal) ResetSessionState() {
	_, _ = t.tw.Write([]byte(
		"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l" +
			"\x1b[?47l\x1b[!p" +
			"\x1b]104\x07\x1b]110\x07\x1b]111\x07\x1b]112\x07",
	))
	for {
		select {
		case <-t.tw.dataCh:
		default:
			t.tw.r = nil
			return
		}
	}
}

func (t *Terminal) Rows() int {
	return t.tw.xt.Get("rows").Int()
}

func (t *Terminal) Cols() int {
	return t.tw.xt.Get("cols").Int()
}

func (t *Terminal) SetAutoComplete(cb func(line string, pos int, key rune) (string, int, []string, bool)) {
	t.vt.AutoCompleteCallback = func(line string, pos int, key rune) (newLine string, newPos int, ok bool) {
		if t.lastPrompt == "" {
			return
		}
		var options []string
		newLine, newPos, options, ok = cb(line, pos, key)
		if len(options) > 0 {
			var w int
			for _, o := range options {
				w = max(len(o)+1, w)
			}
			step := max(t.Cols()/w, 1)
			fmt.Fprintf(t.tw, "\r\n")
			for i, o := range options {
				if (i+1)%step == 0 || i == len(options)-1 {
					fmt.Fprintf(t.tw, "%s\r\n", o)
				} else {
					fmt.Fprintf(t.tw, "%*s", -w, o)
				}
			}
			fmt.Fprintf(t.tw, "%s%s", t.defaultPrompt(), line)
			if d := len(line) - pos; d > 0 {
				fmt.Fprintf(t.tw, "\x1b[%dD", d) // Move left d cols (CSI CUB)
			}
		}
		return
	}
}

func (t *Terminal) SetPrompt(p string) {
	t.lastPrompt = p
	t.vt.SetPrompt(p)
}

func (t *Terminal) Prompt(prompt string) (line string, err error) {
	if h := t.promptHandler(); h != nil {
		return t.askHandler(h, PromptText, prompt)
	}
	t.Print(prompt)
	t.SetPrompt("")
	line, err = t.ReadLine()
	t.setDefaultPrompt()
	return
}

func (t *Terminal) Confirm(prompt string, defaultYes bool) bool {
	suffix := " [y/N] "
	if defaultYes {
		suffix = " [Y/n] "
	}
	if h := t.promptHandler(); h != nil {
		t.Print(prompt + suffix)
		req := newRequest(PromptConfirm, prompt)
		req.Default = "no"
		if defaultYes {
			req.Default = "yes"
		}
		answer, ok := h(req)
		yes := ok && answer == "yes"
		if yes {
			t.Print("y\n")
		} else {
			t.Print("n\n")
		}
		return yes
	}
	line, err := t.Prompt(prompt + suffix)
	if err != nil {
		return false
	}
	switch strings.ToUpper(line) {
	case "Y", "YES":
		return true
	case "N", "NO":
		return false
	default:
		return defaultYes
	}
}

func (t *Terminal) ReadLine() (line string, err error) {
	line, err = t.vt.ReadLine()
	line = LineText(strings.TrimRight(line, "\r\n"))
	return
}

// ReadCommandLine is like ReadLine, but a line queued with Inject while it
// waits is processed as if it was typed by the user.
func (t *Terminal) ReadCommandLine() (line string, err error) {
	return t.ReadCommandLineWith(t.ReadLine)
}

// ReadCommandLineWith is like ReadCommandLine, but it reads the line with
// read, e.g. the ReadLine of another line editor that reads from Raw.
func (t *Terminal) ReadCommandLineWith(read func() (string, error)) (line string, err error) {
	t.tw.acceptInject.Store(true)
	defer t.tw.acceptInject.Store(false)
	return read()
}

// MaxLineLength is the length, in runes, of the longest line that the
// terminal reads. It is the limit of golang.org/x/term, which drops the
// characters past it.
const MaxLineLength = 4096

// Inject queues line to be read by ReadCommandLine or ReadCommandLineWith as if
// it was typed by the user: it is echoed and added to the history. Any text
// that the user already typed on the current line is replaced. The line must not contain control
// characters, or more than MaxLineLength runes. Inject returns false if
// another line is already queued.
func (t *Terminal) Inject(line string) bool {
	// The line starts with the End key, ESC [ F. If the user's last input
	// was the start of an escape sequence, e.g. a lone ESC, golang.org/x/term
	// is waiting for the rest of it, and the F ends it. Otherwise, End
	// moves the cursor to the end of the line, like ^E.
	select {
	case t.tw.injectCh <- []byte("\x1b[F\x05\x15" + line + "\r"): // End ^E ^U line ENTER
		return true
	default:
		return false
	}
}

// DropInjected discards the line queued by Inject, if it was not read yet.
func (t *Terminal) DropInjected() {
	select {
	case <-t.tw.injectCh:
	default:
	}
}

func (t *Terminal) ReadPassword(prompt string) (line string, err error) {
	if h := t.promptHandler(); h != nil {
		return t.askHandler(h, PromptPassword, prompt)
	}
	// The line editor only redraws the last line of the prompt.
	if i := strings.LastIndex(prompt, "\n"); i >= 0 {
		t.Print(prompt[:i+1])
		prompt = prompt[i+1:]
	}
	line, err = t.vt.ReadPassword(prompt)
	line = LineText(strings.TrimRight(line, "\r\n"))
	return
}
