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

// The tests of stream-helper.js, the service worker that serves the streams
// of the app, e.g. downloads. The wasm tests use it for real downloads.
//
// A request for /stream/<id> is answered by the service worker. It asks the
// page that made the request for the stream, with a message {streamId}, and
// the page answers with {streamId, body, options}.

import { test, assert, waitFor, sleep } from './runner.mjs';

// controller registers the service worker, and waits until it controls the
// page.
async function controller() {
  const sw = navigator.serviceWorker;
  await sw.register('stream-helper.js');
  await waitFor(() => sw.controller, 'the service worker to control the page');
  return sw;
}

function newId() {
  return [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join('');
}

// answer answers the requests of the service worker with f(id, event), until
// the end of the test. It returns the ids of the requests.
async function answer(t, f) {
  const sw = await controller();
  const ids = [];
  const listener = e => {
    const id = e.data?.streamId;
    if (!id) return;
    ids.push(id);
    const reply = f(id, e);
    // Streams are transferred, like the app does.
    if (reply) e.source.postMessage(reply, reply.body instanceof ReadableStream ? [reply.body] : []);
  };
  sw.addEventListener('message', listener);
  t.cleanup(() => sw.removeEventListener('message', listener));
  return ids;
}

test('stream-helper serves the stream', async t => {
  let body = () => new Blob(['hello world']).stream();
  const ids = await answer(t, id => ({
    streamId: id,
    body: body(),
    options: { headers: { 'content-type': 'text/plain', 'content-disposition': 'attachment; filename="x.txt"' } },
  }));
  const id = newId();
  const resp = await fetch(`stream/${id}`);
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get('content-type'), 'text/plain');
  assert.equal(resp.headers.get('content-disposition'), 'attachment; filename="x.txt"');
  assert.equal(await resp.text(), 'hello world');
  assert.deepEqual(ids, [id]);

  // Other bodies work too.
  body = () => 'text';
  assert.equal(await (await fetch(`stream/${newId()}`)).text(), 'text');
});

test('stream-helper fails without a stream', async t => {
  // The app answers like this when it doesn't know the id.
  await answer(t, id => ({ streamId: id }));
  const resp = await fetch(`stream/${newId()}`);
  assert.equal(resp.status, 500);
});

test('stream-helper fails with invalid options', async t => {
  let canceled = null;
  await answer(t, id => ({
    streamId: id,
    body: new ReadableStream({ cancel(reason) { canceled = String(reason); } }),
    options: { status: 99 },
  }));
  const resp = await fetch(`stream/${newId()}`);
  assert.equal(resp.status, 500);
  assert.equal(await resp.text(), 'Internal Server Error');
  // The stream is canceled, with the error.
  await waitFor(() => canceled, 'the stream to be canceled');
  assert.match(canceled, /RangeError/);
});

test('stream-helper times out when the page does not answer', async t => {
  const ids = await answer(t, () => null);
  const start = Date.now();
  const resp = await fetch(`stream/${newId()}`);
  assert.equal(resp.status, 504);
  assert.ok(Date.now() - start >= 4500, 'the timeout is too short');
  assert.equal(ids.length, 1);
});

test('stream-helper ignores the answers of other pages', async t => {
  // Another page knows the id, and answers first.
  const frame = document.createElement('iframe');
  frame.src = 'jstest/blank.html';
  document.body.appendChild(frame);
  t.cleanup(() => frame.remove());
  await new Promise(resolve => frame.addEventListener('load', resolve, { once: true }));
  const other = await waitFor(() => frame.contentWindow.navigator.serviceWorker.controller, 'the frame to be controlled');

  const asked = [];
  const ids = await answer(t, id => {
    asked.push(id);
    return null;
  });
  const id = newId();
  const p = fetch(`stream/${id}`);
  await waitFor(() => ids.length === 1, 'the request');
  other.postMessage({ streamId: id, body: 'evil' });
  // An unknown id is ignored too.
  navigator.serviceWorker.controller.postMessage({ streamId: newId(), body: 'other' });
  await sleep(200);
  navigator.serviceWorker.controller.postMessage({ streamId: id, body: 'good' });
  const resp = await p;
  assert.equal(resp.status, 200);
  assert.equal(await resp.text(), 'good');
});

test('stream-helper ignores the other requests', async t => {
  const ids = await answer(t, id => ({ streamId: id, body: 'from the service worker' }));
  for (const [url, init] of [
    [`stream/${newId()}`, { method: 'POST' }],
    ['stream/not-an-id', {}],
    [`stream/${newId()}/x`, {}],
    [`other/${newId()}`, {}],
  ]) {
    const resp = await fetch(url, init);
    assert.ok(resp.status !== 200 || (await resp.text()) !== 'from the service worker', `${init.method || 'GET'} ${url} was answered by the service worker`);
  }
  assert.deepEqual(ids, []);
});
