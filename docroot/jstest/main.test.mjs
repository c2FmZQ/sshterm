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

// The tests of main.mjs. The SSO popup page is tested by the wasm tests, in
// go/internal/tests.

import { test, assert, waitFor, sleep } from './runner.mjs';

test('the app refuses to run in a frame', async t => {
  const frame = document.createElement('iframe');
  frame.src = 'index.html';
  document.body.appendChild(frame);
  t.cleanup(() => frame.remove());
  await new Promise(resolve => frame.addEventListener('load', resolve, { once: true }));
  const doc = frame.contentDocument;
  const elem = await waitFor(() => doc.getElementById('terminal')?.textContent && doc.getElementById('terminal'), 'the message');
  assert.equal(elem.textContent, 'SSH Term cannot run inside a frame.');
  // Neither the app nor the terminal start.
  await sleep(500);
  assert.equal(elem.children.length, 0, 'the terminal is in the frame');
  assert.equal(frame.contentWindow.sshApp?.start, undefined, 'the app started in the frame');
});
