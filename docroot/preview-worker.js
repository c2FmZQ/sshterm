/*
 * MIT License
 *
 * Copyright (c) 2026 TTBT Enterprises LLC
 * Copyright (c) 2026 Robin Thellend <rthellend@rthellend.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

// The worker of the image previews: it decodes and resizes the images of the
// sftp view command with preview.wasm, a Go module, see go/preview. The page
// starts one worker per preview, and terminates it when the preview closes.
// A request is a message, and its result is the reply: see go/preview for
// the requests. The pixels are transferred, not copied.

'use strict';

importScripts('wasm_exec.js');

const ready = new Promise((resolve, reject) => {
  // The Go program calls previewReady when previewHandle is set.
  self.previewReady = resolve;
  const go = new Go();
  WebAssembly.instantiateStreaming(fetch('preview.wasm'), go.importObject)
    .then(r => go.run(r.instance))
    // The Go program exited, e.g. it ran out of memory: if it wasn't
    // ready yet, the requests fail instead of waiting.
    .then(() => reject(new Error('the decoder stopped')))
    .catch(reject);
});

self.onmessage = async e => {
  let result;
  try {
    await ready;
    result = self.previewHandle(e.data);
    // The Go program exited, e.g. it ran out of memory: wasm_exec then
    // returns undefined.
    if (!result || typeof result !== 'object') throw new Error('the decoder stopped');
  } catch (err) {
    // E.g. preview.wasm didn't load, or the Go program exited: it ran out
    // of memory.
    result = { error: String(err?.message ?? err) };
  }
  self.postMessage(result, result.rgba ? [result.rgba.buffer] : []);
};
