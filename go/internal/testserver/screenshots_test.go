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

//go:build docker

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/chromedp/chromedp/remote"
)

// The size of the browser window in the screenshots.
const (
	screenshotWidth  = 1024
	screenshotHeight = 640
)

// termTextJS is a javascript expression for the text in the terminal, with
// the trailing spaces of each line removed.
const termTextJS = `[...document.querySelectorAll('#terminal .xterm-rows > div')]
	.map(d => d.textContent.replace(/ /g, ' ').trimEnd())
	.join('\n').trimEnd()`

// takeScreenshots takes the screenshots of the README in dir: the terminal
// after "ssh -h", and the same terminal after "set gui on", with the command
// panel open.
func takeScreenshots(t *testing.T, dir string) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	ctx, cancel = remote.NewAllocator(ctx, *withChromeDP)
	defer cancel()

	var eventWG sync.WaitGroup
	defer eventWG.Wait()
	ctx, cancel = chromedp.NewContext(ctx,
		chromedp.WithErrorf(t.Logf),
		chromedp.WithLogf(t.Logf),
	)
	defer cancel()

	listenEvents(&eventWG, chromedp.Console(ctx), func(m chromedp.ConsoleMessage) {
		if m.IsException() {
			t.Logf("Exception: * %s", m.Text)
		}
	})

	// waitFor waits until the terminal's text ends with suffix.
	waitFor := func(suffix string) chromedp.Action[chromedp.Void] {
		return chromedp.Poll[chromedp.Void](
			fmt.Sprintf(`(%s).endsWith(%s)`, termTextJS, strconv.Quote(suffix)),
			chromedp.WithPollingTimeout(30*time.Second),
		)
	}
	// typeText types text in the element that has the focus. The text is
	// inserted like a paste or an IME would, because xterm reads the key
	// events that chromedp.KeyEvent sends twice.
	typeText := func(text string) chromedp.Action[chromedp.Void] {
		return chromedp.Func(func(ctx context.Context, tgt *chromedp.Target) error {
			_, err := cdp.Call(ctx, tgt, input.InsertText, input.InsertTextParams{Text: text})
			return err
		})
	}
	// pressEnter presses the Enter key, without the char event that
	// chromedp.KeyEvent adds.
	pressEnter := chromedp.Func(func(ctx context.Context, tgt *chromedp.Target) error {
		for _, k := range kb.Encode('\r') {
			if k.Type == kb.KeyChar {
				continue
			}
			if _, err := cdp.Call(ctx, tgt, input.DispatchKeyEvent, *k); err != nil {
				return err
			}
		}
		return nil
	})
	const prompt = "sshterm>"
	// typeLine types line in the terminal, and waits for its output to end
	// with suffix.
	typeLine := func(line, suffix string) []chromedp.Action[chromedp.Void] {
		return []chromedp.Action[chromedp.Void]{
			typeText(line),
			pressEnter,
			waitFor(suffix),
		}
	}
	steps := func(lists ...[]chromedp.Action[chromedp.Void]) []chromedp.Action[chromedp.Void] {
		var all []chromedp.Action[chromedp.Void]
		for _, l := range lists {
			all = append(all, l...)
		}
		return all
	}
	save := func(name string) chromedp.Action[chromedp.Void] {
		return func(ctx context.Context, tgt *chromedp.Target) (chromedp.Void, error) {
			// Let the terminal and the panel finish rendering.
			time.Sleep(500 * time.Millisecond)
			b, err := chromedp.CaptureScreenshot()(ctx, tgt)
			if err != nil {
				return chromedp.Void{}, err
			}
			file := filepath.Join(dir, name)
			t.Logf("Writing %s", file)
			return chromedp.Void{}, os.WriteFile(file, b, 0o644)
		}
	}

	if err := chromedp.Do(ctx, steps(
		[]chromedp.Action[chromedp.Void]{
			chromedp.EmulateViewport(screenshotWidth, screenshotHeight),
			// Like the overlay scrollbars of most browsers, which are
			// hidden until the user scrolls.
			chromedp.Func(func(ctx context.Context, tgt *chromedp.Target) error {
				_, err := cdp.Call(ctx, tgt, emulation.SetScrollbarsHidden, emulation.SetScrollbarsHiddenParams{Hidden: true})
				return err
			}),
			chromedp.Navigate("https://devtest.local:8443/"),
			waitFor(prompt),
			chromedp.Focus(".xterm-helper-textarea"),
		},
		typeLine("ssh -h", prompt),
		[]chromedp.Action[chromedp.Void]{save("sshterm.png")},

		// The panel is on by default: "set gui on" doesn't open it. The ☰
		// button does.
		typeLine("set gui on", prompt),
		[]chromedp.Action[chromedp.Void]{
			chromedp.Click("button.sshterm-gui-toggle"),
			chromedp.WaitVisible("aside.sshterm-gui"),
			// The mouse would be over the close button, where the ☰
			// button was.
			chromedp.Func(func(ctx context.Context, tgt *chromedp.Target) error {
				_, err := cdp.Call(ctx, tgt, input.DispatchMouseEvent, input.DispatchMouseEventParams{
					Type: input.DispatchMouseEventTypeMouseMoved,
					X:    10,
					Y:    screenshotHeight - 10,
				})
				return err
			}),
			chromedp.Focus("aside.sshterm-gui input[placeholder='username']"),
			typeText("alice"),
			chromedp.Focus("aside.sshterm-gui input[placeholder='host or endpoint']"),
			typeText("myserver"),
			save("sshterm-gui.png"),
		},
	)...); err != nil {
		text, _ := chromedp.Run(ctx, chromedp.Evaluate[string](termTextJS))
		html, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`document.body.innerHTML.substring(0, 3000)`))
		t.Fatalf("screenshots: %v\nTerminal:\n%s\nHTML:\n%s", err, text, html)
	}
}
