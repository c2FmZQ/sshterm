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

// A minimal test runner for the browser. Tests are registered with test(),
// and run one at a time, in order, by run(). Each test gets a context t with
// t.cleanup(f), to run f after the test, even if it fails, and t.skip(why),
// to end the test, which checked nothing, e.g. in a window that is too
// narrow: it is reported as skipped.
//
// When all the tests are done, window.jsTest has the results, and an element
// with id "done" is added to the page.

const tests = [];

const TIMEOUT = 30000;

export function test(name, fn) {
  tests.push({ name, fn });
}

export class AssertionError extends Error {}

class SkipError extends Error {}

function show(v) {
  if (typeof v === 'string') return JSON.stringify(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

export const assert = {
  ok(v, msg = 'expected a true value') {
    if (!v) throw new AssertionError(`${msg}: got ${show(v)}`);
  },
  equal(got, want, msg = 'not equal') {
    if (!Object.is(got, want)) throw new AssertionError(`${msg}: got ${show(got)}, want ${show(want)}`);
  },
  deepEqual(got, want, msg = 'not equal') {
    if (show(got) !== show(want)) throw new AssertionError(`${msg}: got ${show(got)}, want ${show(want)}`);
  },
  match(got, re, msg = 'no match') {
    if (!re.test(got)) throw new AssertionError(`${msg}: ${show(got)} doesn't match ${re}`);
  },
};

// waitFor waits until f returns a truthy value, and returns it.
export async function waitFor(f, what = 'condition', timeout = 10000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const v = f();
    if (v) return v;
    if (Date.now() > deadline) throw new AssertionError(`timed out waiting for ${what}`);
    await sleep(10);
  }
}

export function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// The uncaught errors fail the test that is running.
let uncaught = [];
window.addEventListener('error', e => uncaught.push(`uncaught error: ${e.message}`));
window.addEventListener('unhandledrejection', e => uncaught.push(`unhandled rejection: ${e.reason?.stack || e.reason}`));

export async function run() {
  const grep = new URLSearchParams(window.location.search).get('grep') || '';
  const list = document.getElementById('results');
  const results = [];
  for (const { name, fn } of tests) {
    if (!name.includes(grep)) continue;
    const cleanups = [];
    const t = {
      cleanup: f => cleanups.push(f),
      skip: why => {
        throw new SkipError(why);
      },
    };
    uncaught = [];
    let error = null;
    const start = performance.now();
    let timer;
    try {
      await Promise.race([
        fn(t),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new AssertionError(`timed out after ${TIMEOUT}ms`)), TIMEOUT);
        }),
      ]);
    } catch (err) {
      error = err;
    } finally {
      clearTimeout(timer);
    }
    for (const f of cleanups.reverse()) {
      try {
        await f();
      } catch (err) {
        error ??= err;
      }
    }
    // E.g. the errors of the rendering, after the test.
    await sleep(20);
    if (uncaught.length) error ??= new AssertionError(uncaught.join('\n'));
    const ms = Math.round(performance.now() - start);
    let skipped;
    if (error instanceof SkipError) {
      skipped = error.message;
      error = null;
    }
    const r = { name, ok: !error, ms, skipped };
    if (error) {
      r.error = error instanceof AssertionError ? error.message : String(error.stack || error);
      console.error('FAIL', name, error);
    }
    results.push(r);
    const li = document.createElement('li');
    li.className = r.ok ? 'pass' : 'fail';
    li.textContent = `${skipped !== undefined ? 'SKIP' : r.ok ? 'PASS' : 'FAIL'} ${name} (${ms}ms)${r.ok ? skipped ? ': ' + skipped : '' : '\n' + r.error}`;
    list.appendChild(li);
  }
  const failed = results.filter(r => !r.ok).length;
  window.jsTest = { results, passed: results.length - failed, failed };
  const done = document.createElement('div');
  done.id = 'done';
  done.textContent = failed ? `FAIL: ${failed} of ${results.length} tests failed` : `PASS: ${results.length} tests`;
  document.body.prepend(done);
}
