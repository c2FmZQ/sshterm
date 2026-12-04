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

// The preview module decodes and resizes images in a Web Worker, see
// docroot/preview-worker.js and internal/preview. It has no access to the
// keys, the network, or the storage of the app: it only gets the bytes of
// the images that the user views, and returns pixels.
//
// previewHandle(request) handles a request, and returns its result:
//
//	{op: 'decode', bytes, maxW, maxH} decodes the image and renders it all.
//	{op: 'view', x, y, w, h, maxW, maxH} renders a region of the image that
//	  was decoded last.
//
// The result is {width, height, rgba, imageWidth, imageHeight, format}: rgba
// is a Uint8ClampedArray of width×height non-premultiplied RGBA pixels, the
// region resized to fit in maxW×maxH, and imageWidth×imageHeight is the size
// of the image, as it is shown. Or it is {error}.
package main

import (
	"errors"
	"fmt"
	"image"
	"runtime/debug"
	"syscall/js"

	"github.com/c2FmZQ/sshterm/internal/preview"
)

func main() {
	// The garbage is collected before the memory reaches its maximum.
	debug.SetMemoryLimit(preview.SoftMemoryLimit)
	// The image that was decoded last, for the view requests.
	var current *preview.Image
	handle := js.FuncOf(func(this js.Value, args []js.Value) (result any) {
		defer func() {
			// E.g. a decoder bug: the worker reports it, and the page
			// terminates the worker.
			if r := recover(); r != nil {
				result = errorResult(fmt.Errorf("internal error: %v", r))
			}
		}()
		if len(args) != 1 || args[0].Type() != js.TypeObject {
			return errorResult(errors.New("invalid request"))
		}
		req := args[0]
		maxW, maxH := req.Get("maxW").Int(), req.Get("maxH").Int()
		switch req.Get("op").String() {
		case "decode":
			current = nil
			b := req.Get("bytes")
			data := make([]byte, b.Get("length").Int())
			js.CopyBytesToGo(data, b)
			im, err := preview.Decode(data)
			if err != nil {
				return errorResult(err)
			}
			current = im
			return render(im, im.Bounds(), maxW, maxH)
		case "view":
			if current == nil {
				return errorResult(errors.New("no image"))
			}
			x, y := req.Get("x").Int(), req.Get("y").Int()
			r := image.Rect(x, y, x+req.Get("w").Int(), y+req.Get("h").Int())
			return render(current, r, maxW, maxH)
		default:
			return errorResult(errors.New("invalid request"))
		}
	})
	js.Global().Set("previewHandle", handle)
	js.Global().Call("previewReady")
	select {}
}

func render(im *preview.Image, r image.Rectangle, maxW, maxH int) any {
	out, err := im.Render(r, maxW, maxH)
	if err != nil {
		return errorResult(err)
	}
	rgba := js.Global().Get("Uint8ClampedArray").New(len(out.Pix))
	js.CopyBytesToJS(rgba, out.Pix)
	return map[string]any{
		"width":       out.Rect.Dx(),
		"height":      out.Rect.Dy(),
		"rgba":        rgba,
		"imageWidth":  im.Width,
		"imageHeight": im.Height,
		"format":      im.Format,
		// The largest region that is rendered at its size.
		"maxSide": preview.MaxOutputSide,
	}
}

func errorResult(err error) any {
	return map[string]any{"error": err.Error()}
}
