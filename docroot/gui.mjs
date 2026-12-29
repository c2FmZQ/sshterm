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

// The optional graphical command panel. It is enabled with "set gui on", or
// with "gui": true in config.json.
//
// The panel never changes the app's data itself. It shows the state that the
// app reports with onChange(), and runs CLI commands with exec(argv), which
// types them at the command prompt of the terminal. Commands that need more
// input, e.g. a passphrase or a confirmation, ask for it in dialogs, see
// prompt().
//
// During an sftp session, the panel is a file manager instead. It shows the
// session's current directory, which the app reports in state.sftp, and runs
// sftp commands with exec(argv, 'sftp'), at the sftp> prompt. It is docked
// next to the terminal, which stays visible: see onDock.
//
// All the text that the panel shows is set with textContent or input values,
// never as HTML. Names and errors may come from remote servers.

// h creates an element. Properties that start with "on" are event listeners.
// list, the id of a datalist, is an attribute.
function h(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null) continue;
    if (k.startsWith('on') && typeof v === 'function') {
      e.addEventListener(k.substring(2), v);
    } else if (k === 'class') {
      e.className = v;
    } else if (k in e && typeof e[k] !== 'function' && k !== 'list') {
      // Properties, e.g. spellcheck or hidden, may be false.
      e[k] = v;
    } else if (v !== false) {
      e.setAttribute(k, v === true ? '' : v);
    }
  }
  append(e, children);
  return e;
}

function append(e, children) {
  for (const c of children.flat()) {
    if (c === undefined || c === null || c === false) continue;
    e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
  }
}

// icon returns an SVG icon, the path d in a 16x16 box, drawn with the current
// text color.
function icon(d) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', d);
  path.setAttribute('stroke', 'currentColor');
  path.setAttribute('stroke-width', '2');
  path.setAttribute('stroke-linecap', 'round');
  path.setAttribute('fill', 'none');
  svg.appendChild(path);
  return svg;
}

// iconButton returns a button that goes with the tab buttons, with an icon,
// 'menu' or 'plus', and a label for screen readers and tooltips. See
// .sshterm-icon-button in gui.css.
export function iconButton(name, label, { class: cls, ...props } = {}) {
  const paths = {
    menu: 'M2 3.5h12M2 8h12M2 12.5h12',
    plus: 'M8 2.5v11M2.5 8h11',
  };
  const b = h('button', {
    type: 'button',
    class: cls ? 'sshterm-icon-button ' + cls : 'sshterm-icon-button',
    title: label,
    'aria-label': label,
    ...props,
  }, '\u2007', icon(paths[name]));
  b.style.fontFamily = 'monospace';
  return b;
}

function clear(e) {
  while (e.firstChild) e.removeChild(e.firstChild);
}

let idCount = 0;
function newId(prefix) {
  return `sshterm-gui-${prefix}-${++idCount}`;
}

// menuButton returns a ⋯ button that opens a menu of actions, each
// [label, function]. Only a click, Enter, or Space on an action runs it: the
// arrow keys only move between them, unlike in a <select>, which changes
// its value, and runs the action, with them. Escape, or a click elsewhere,
// closes it.
function menuButton(label, actions, disabled) {
  const list = h('div', { class: 'menu-list', role: 'menu', hidden: true });
  const button = h('button', {
    type: 'button', class: 'cmd menu', 'aria-label': label, 'aria-haspopup': 'menu', 'aria-expanded': 'false', disabled,
  }, '⋯');
  const wrap = h('span', { class: 'menu-wrap' }, button, list);
  // onScroll closes the menu, which would stay where the button was.
  const onScroll = e => {
    if (!list.contains(e.target)) close();
  };
  const close = () => {
    list.hidden = true;
    button.setAttribute('aria-expanded', 'false');
    window.removeEventListener('scroll', onScroll, true);
  };
  const items = actions.map(([text, fn]) => h('button', {
    type: 'button',
    role: 'menuitem',
    tabindex: '-1',
    onclick: () => {
      close();
      button.focus();
      fn();
    },
  }, text));
  append(list, items);
  const open = () => {
    // Fixed, under the button: the list of items scrolls, and would cut
    // it.
    const r = button.getBoundingClientRect();
    list.style.top = r.bottom + 'px';
    list.style.right = Math.max(0, window.innerWidth - r.right) + 'px';
    list.hidden = false;
    button.setAttribute('aria-expanded', 'true');
    window.addEventListener('scroll', onScroll, true);
    items[0].focus();
  };
  button.addEventListener('click', () => list.hidden ? open() : close());
  button.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      open();
    }
  });
  list.addEventListener('keydown', e => {
    const i = items.indexOf(document.activeElement);
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      close();
      button.focus();
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const n = items.length;
      items[(i + (e.key === 'ArrowDown' ? 1 : n - 1)) % n].focus();
    } else if (e.key === 'Tab') {
      close();
    }
  });
  wrap.addEventListener('focusout', e => {
    if (!wrap.contains(e.relatedTarget)) close();
  });
  return wrap;
}

// formDialog shows a modal dialog with the given fields. It returns a Promise
// for an object with the values of the fields, or null if the dialog was
// canceled.
//
// Each field has a name, a label, and a type: text, password, select,
// checkbox, or message. A field may also have a value, options (for select,
// as [value, label] pairs), placeholder, required, help, and visible, a
// function of the current values that returns whether the field is shown. A
// field without a label should have an ariaLabel. A message has a text. The
// value of a text field is trimmed, unless the field is raw, e.g. a file
// name, whose spaces are part of it.
//
// The labels of the buttons are submit and cancel. focus is the button that
// has the focus, 'submit' or 'cancel', if not the first field: by default,
// cancel when the dialog is danger. signal is an
// optional AbortSignal that cancels the dialog.
export function formDialog({ title, fields, submit = 'OK', cancel = 'Cancel', focus, theme = 'dark', danger = false, signal }) {
  return new Promise(resolve => {
    if (signal?.aborted) {
      resolve(null);
      return;
    }
    const inputs = {};
    const raw = new Set(fields.filter(f => f.raw).map(f => f.name));
    const rows = [];
    const form = h('form', { method: 'dialog' });
    const dialog = h('dialog', { class: 'sshterm-gui-dialog', 'data-theme': theme, 'aria-label': title });
    dialog.appendChild(form);
    form.appendChild(h('h2', {}, title));

    for (const f of fields) {
      if (f.type === 'message') {
        form.appendChild(h('p', { class: 'message' }, f.text));
        continue;
      }
      const id = newId('field');
      let input;
      if (f.type === 'select') {
        input = h('select', { id, name: f.name });
        for (const [value, label] of f.options) {
          input.appendChild(h('option', { value }, label));
        }
        if (f.value !== undefined) input.value = f.value;
      } else if (f.type === 'checkbox') {
        input = h('input', { id, name: f.name, type: 'checkbox', checked: !!f.value });
        // A null value is mixed: the checkbox is indeterminate until it is
        // clicked, and its value stays null.
        if (f.value === null) input.indeterminate = true;
      } else {
        input = h('input', {
          id,
          name: f.name,
          type: f.type || 'text',
          value: f.value ?? '',
          placeholder: f.placeholder,
          required: f.required,
          'aria-label': f.label ? undefined : f.ariaLabel,
          autocomplete: 'off',
          autocapitalize: 'off',
          spellcheck: false,
        });
      }
      inputs[f.name] = input;
      const label = f.label ? h('label', { htmlFor: id }, f.label) : null;
      const row = f.type === 'checkbox'
        ? h('div', { class: 'row checkbox' }, input, label)
        : h('div', { class: 'row' }, label, input);
      if (f.help) row.appendChild(h('div', { class: 'help' }, f.help));
      rows.push([f, row]);
      form.appendChild(row);
    }

    const values = () => {
      const v = {};
      for (const [name, input] of Object.entries(inputs)) {
        if (input.type === 'checkbox') {
          v[name] = input.indeterminate ? null : input.checked;
        } else if (input.type === 'password' || raw.has(name)) {
          // Spaces may be part of a password.
          v[name] = input.value;
        } else {
          v[name] = input.value.trim();
        }
      }
      return v;
    };
    const updateVisibility = () => {
      const v = values();
      for (const [f, row] of rows) {
        if (!f.visible) continue;
        const show = f.visible(v);
        row.hidden = !show;
        inputs[f.name].disabled = !show;
      }
    };
    // A required text field must have more than spaces, even a raw one,
    // whose value isn't trimmed: e.g. a name of spaces would look empty.
    // An empty field gets the browser's own message.
    const checkRequired = () => {
      for (const [f] of rows) {
        const input = inputs[f.name];
        if (!f.required || input.type === 'password' || input.type === 'checkbox' || input.tagName !== 'INPUT') continue;
        input.setCustomValidity(input.value && !input.value.trim() ? 'Enter more than spaces.' : '');
      }
    };
    const onInput = () => {
      updateVisibility();
      checkRequired();
    };
    form.addEventListener('input', onInput);
    form.addEventListener('change', onInput);
    onInput();

    const cancelButton = h('button', { type: 'button', value: 'cancel', onclick: () => dialog.close('cancel') }, cancel);
    const ok = h('button', { type: 'submit', value: 'ok', class: danger ? 'primary danger' : 'primary' }, submit);
    form.appendChild(h('div', { class: 'buttons' }, cancelButton, ok));
    // A dangerous action isn't the default: Enter, e.g. in a checkbox,
    // doesn't do it.
    focus ??= danger ? 'cancel' : undefined;
    if (focus === 'cancel') cancelButton.autofocus = true;
    if (focus === 'submit') ok.autofocus = true;

    const onAbort = () => dialog.close('cancel');
    signal?.addEventListener('abort', onAbort);
    dialog.addEventListener('close', () => {
      signal?.removeEventListener('abort', onAbort);
      const result = dialog.returnValue === 'ok' ? values() : null;
      dialog.remove();
      resolve(result);
    });
    document.body.appendChild(dialog);
    dialog.showModal();
  });
}

// choiceDialog shows a modal dialog with a message, and a button for each
// option. options is a list of {value, label}, and def is the value of the
// default option. It returns a Promise for the value of the chosen option,
// or null if the dialog was canceled. signal is an optional AbortSignal that
// cancels the dialog.
export function choiceDialog({ title, message, options, def, theme = 'dark', signal }) {
  return new Promise(resolve => {
    if (signal?.aborted) {
      resolve(null);
      return;
    }
    const form = h('form', { method: 'dialog' });
    const dialog = h('dialog', { class: 'sshterm-gui-dialog wide', 'data-theme': theme, 'aria-label': title }, form);
    form.appendChild(h('h2', {}, title));
    if (message) {
      form.appendChild(h('pre', { class: 'message' }, message));
    }
    const choices = h('div', { class: 'choices' });
    for (const o of options) {
      const b = h('button', { type: 'submit', value: 'option:' + o.value }, o.label);
      if (o.value === def) {
        b.classList.add('primary');
        b.autofocus = true;
      }
      choices.appendChild(b);
    }
    form.appendChild(choices);
    const onAbort = () => dialog.close('cancel');
    signal?.addEventListener('abort', onAbort);
    dialog.addEventListener('close', () => {
      signal?.removeEventListener('abort', onAbort);
      const v = dialog.returnValue;
      dialog.remove();
      resolve(v.startsWith('option:') ? v.substring(7) : null);
    });
    document.body.appendChild(dialog);
    dialog.showModal();
  });
}

// viewTextLimit is the number of characters of a text file that the viewer
// shows.
export const viewTextLimit = 1000000;

// imageSignatures are the first bytes of the image formats that the viewer
// knows. The type of a file is never taken from its name, or from the
// server.
const imageSignatures = [
  ['png', [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]],
  ['jpeg', [0xff, 0xd8, 0xff]],
  ['gif', [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]],
  ['gif', [0x47, 0x49, 0x46, 0x38, 0x39, 0x61]],
];

// classifyContent returns what the content of a file is, from its bytes:
// {kind: 'image', format}, {kind: 'text', text}, or {kind: 'binary'}. Text
// is valid UTF-8 without NUL characters.
export function classifyContent(bytes) {
  const starts = sig => sig.every((b, i) => bytes[i] === b);
  for (const [format, sig] of imageSignatures) {
    if (starts(sig)) return { kind: 'image', format };
  }
  // RIFF....WEBP
  if (starts([0x52, 0x49, 0x46, 0x46]) && [0x57, 0x45, 0x42, 0x50].every((b, i) => bytes[8 + i] === b)) {
    return { kind: 'image', format: 'webp' };
  }
  if (bytes.includes(0)) return { kind: 'binary' };
  try {
    // A byte order mark isn't shown.
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return { kind: 'text', text };
  } catch {
    return { kind: 'binary' };
  }
}

// viewText returns text, from a file, as the viewer shows it: the control
// characters are visible, as their Unicode pictures (e.g. ␛ for ESC), except
// tabs and newlines, and so are the invisible characters that change the
// direction of the text, which could make it look like other text ("Trojan
// Source"): they are shown as ⟦U+202E⟧. Line ends are newlines.
export function viewText(text) {
  return text
    .replace(/\r\n/g, '\n')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, c => String.fromCharCode(c === '\u007f' ? 0x2421 : 0x2400 + c.charCodeAt(0)))
    .replace(/[\u0080-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
      c => '⟦U+' + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0') + '⟧');
}

// previewCacheSize is the most memory that the preview cache of a tab uses,
// in bytes.
export const previewCacheSize = 100 * 1024 * 1024;

// PreviewCache keeps the files that the view command showed in a tab, during
// an sftp session, in memory, so that they can be shown again without
// reading them from the server: their content, and for the images, their
// fitted rendering. A file is identified by its session, path, size, and
// modification time, as the view command reports them; another session
// empties the cache. When the cache is full, the files that were shown the
// longest ago go first. Nothing is stored on disk.
export class PreviewCache {
  constructor(maxBytes = previewCacheSize) {
    this.maxBytes = maxBytes;
    this.bytes = 0;
    // The entries, the least recently used first.
    this.entries = new Map();
    this.session = undefined;
  }

  key(file) {
    if (file.session !== this.session) {
      this.clear();
      this.session = file.session;
    }
    return JSON.stringify([file.path, file.size, file.mtime]);
  }

  // get returns the entry of the file, {content, fitted}, or undefined.
  get(file) {
    const k = this.key(file);
    const e = this.entries.get(k);
    if (e) {
      // The most recently used now.
      this.entries.delete(k);
      this.entries.set(k, e);
    }
    return e;
  }

  // put adds the content of the file, and returns its entry, or null if it
  // is too large.
  put(file, content) {
    const k = this.key(file);
    this.remove(k);
    const e = { key: k, content, fitted: null, size: content.byteLength };
    if (e.size > this.maxBytes) return null;
    this.entries.set(k, e);
    this.bytes += e.size;
    this.evict();
    return e;
  }

  // setFitted adds the fitted rendering of an image to its entry, if it is
  // still in the cache.
  setFitted(e, fitted) {
    if (this.entries.get(e.key) !== e) return;
    // It was just shown: the most recently used.
    this.entries.delete(e.key);
    this.entries.set(e.key, e);
    const size = e.content.byteLength + fitted.imageData.data.byteLength;
    this.bytes += size - e.size;
    e.size = size;
    e.fitted = fitted;
    this.evict();
  }

  remove(k) {
    const e = this.entries.get(k);
    if (!e) return;
    this.entries.delete(k);
    this.bytes -= e.size;
  }

  evict() {
    for (const k of this.entries.keys()) {
      if (this.bytes <= this.maxBytes) break;
      this.remove(k);
    }
  }

  clear() {
    this.entries.clear();
    this.bytes = 0;
  }
}

// minFilesWidth is the smallest width of the docked file manager, in CSS
// pixels, like minFilesWidth in the Go app, which doesn't save a smaller one.
const minFilesWidth = 260;

// filesWidth returns size, a width of the docked file manager, within its
// limits: it leaves at least 160 pixels to the terminal.
function filesWidth(size) {
  return Math.round(Math.max(minFilesWidth, Math.min(size, window.innerWidth - 160)));
}

// previewTimeout is how long the worker of an image preview has to answer,
// in milliseconds.
const previewTimeout = 60000;

// imagePreview shows an image, from its bytes, in box. The image is decoded
// and resized by preview.wasm in a worker: see preview-worker.js. It is
// shown to fit in box, and at its actual size, one pixel of the image per
// pixel of the screen, when the user clicks it, where it can be dragged.
// fitted, if set, is a fitted rendering from the cache, {imageData, info},
// that is shown until the image is decoded again; onFitted gets the new one.
// It returns a function that stops the preview, and terminates the worker.
function imagePreview(box, bytes, { onInfo, onError, fitted: cached, onFitted }) {
  const canvas = h('canvas', { class: 'image' });
  const loading = h('p', { class: 'help' }, 'Loading…');
  box.append(loading, canvas);
  const worker = new Worker('preview-worker.js');
  let closed = false;
  let reply = null;
  // broken is the error of the worker, e.g. it failed to load, if any: the
  // next request fails at once.
  let broken = null;
  const stop = () => {
    closed = true;
    worker.terminate();
    reply?.({ error: 'stopped' });
  };
  // request sends a request to the worker, and returns its result. Only one
  // request is sent at a time.
  const request = (msg, transfer = []) => new Promise(resolve => {
    if (broken) {
      resolve({ error: broken });
      return;
    }
    // The error stops the preview.
    const timer = setTimeout(() => {
      reply = null;
      resolve({ error: 'timed out' });
    }, previewTimeout);
    reply = r => {
      reply = null;
      clearTimeout(timer);
      resolve(r);
    };
    worker.postMessage(msg, transfer);
  });
  worker.onmessage = e => reply?.(e.data);
  worker.onerror = e => {
    // E.g. preview.wasm didn't load, maybe while no request was waiting.
    e.preventDefault();
    broken = 'the preview failed to load';
    reply?.({ error: broken });
  };
  worker.onmessageerror = () => {
    broken = 'invalid reply from the decoder';
    reply?.({ error: broken });
  };
  const fail = err => {
    if (closed) return;
    stop();
    loading.remove();
    canvas.remove();
    onError(displayText(err));
  };

  const dpr = window.devicePixelRatio || 1;
  // The size of the box, in pixels of the screen. The decoder renders at
  // most image.maxSide, MaxOutputSide in the Go code, in each direction: a
  // region of the actual size is at most that, so that it is rendered at
  // its size.
  const rect = box.getBoundingClientRect();
  const maxW = Math.max(1, Math.round(rect.width * dpr));
  const maxH = Math.max(1, Math.round(rect.height * dpr));
  const draw = (data, w, h) => {
    canvas.width = w;
    canvas.height = h;
    canvas.getContext('2d').putImageData(data, 0, 0);
    canvas.style.width = w / dpr + 'px';
    canvas.style.height = h / dpr + 'px';
  };

  // The image, its fitted rendering, and the center of the region that is
  // shown at the actual size, in pixels of the image.
  let image = null;
  let fitted = null;
  let actual = false;
  let cx = 0;
  let cy = 0;
  // region returns the region that is shown at the actual size.
  const region = () => {
    const w = Math.min(image.width, maxW, image.maxSide);
    const h = Math.min(image.height, maxH, image.maxSide);
    cx = Math.min(Math.max(cx, w / 2), image.width - w / 2);
    cy = Math.min(Math.max(cy, h / 2), image.height - h / 2);
    return { x: Math.round(cx - w / 2), y: Math.round(cy - h / 2), w, h };
  };
  // show shows the region of the actual size. While the worker renders
  // one, the next one waits: only the last one is rendered.
  let busy = false;
  let again = false;
  const show = async () => {
    if (busy) {
      again = true;
      return;
    }
    busy = true;
    try {
      do {
        again = false;
        const r = region();
        const res = await request({ op: 'view', ...r, maxW: r.w, maxH: r.h });
        if (closed) return;
        if (res.error) {
          fail(res.error);
          return;
        }
        if (actual) draw(new ImageData(res.rgba, res.width, res.height), res.width, res.height);
      } while (again);
    } catch (err) {
      // E.g. a reply that isn't an image.
      fail(err?.message ?? err);
      return;
    }
    busy = false;
  };
  const setActual = (on, x, y) => {
    if (!image || on === actual || !image.zoom) return;
    actual = on;
    box.classList.toggle('actual', on);
    if (on) {
      cx = x;
      cy = y;
      show();
    } else {
      draw(fitted, fitted.width, fitted.height);
    }
    onInfo({ ...image, actual });
  };

  // Clicking the fitted image shows that point at the actual size. At the
  // actual size, the image is dragged, or moved with the arrow keys.
  let drag = null;
  canvas.addEventListener('pointerdown', e => {
    if (!image || e.button !== 0) return;
    if (!actual) {
      const r = canvas.getBoundingClientRect();
      setActual(true, (e.clientX - r.left) / r.width * image.width, (e.clientY - r.top) / r.height * image.height);
      return;
    }
    e.preventDefault();
    canvas.setPointerCapture(e.pointerId);
    drag = { x: e.clientX, y: e.clientY };
  });
  canvas.addEventListener('pointermove', e => {
    if (!drag || !canvas.hasPointerCapture(e.pointerId)) return;
    cx -= (e.clientX - drag.x) * dpr;
    cy -= (e.clientY - drag.y) * dpr;
    drag = { x: e.clientX, y: e.clientY };
    show();
  });
  canvas.addEventListener('pointerup', () => {
    drag = null;
  });
  box.addEventListener('keydown', e => {
    const step = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
    if (!actual || !step) return;
    e.preventDefault();
    cx += step[0] * maxW / 4;
    cy += step[1] * maxH / 4;
    show();
  });

  if (cached) {
    loading.remove();
    draw(cached.imageData, cached.imageData.width, cached.imageData.height);
    // It can be shown larger once the worker has the image.
    onInfo({ ...cached.info, zoom: false, actual: false });
  }
  // A copy of the bytes goes to the worker: the cache may keep them.
  const data = bytes.slice();
  request({ op: 'decode', bytes: data, maxW, maxH }, [data.buffer]).then(res => {
    if (closed) return;
    if (res.error) {
      fail(res.error);
      return;
    }
    loading.remove();
    fitted = new ImageData(res.rgba, res.width, res.height);
    draw(fitted, res.width, res.height);
    // The image can be shown larger when it doesn't fit.
    const zoom = res.imageWidth > res.width || res.imageHeight > res.height;
    image = { width: res.imageWidth, height: res.imageHeight, format: res.format, zoom, maxSide: res.maxSide };
    box.classList.toggle('zoom', zoom);
    onInfo({ ...image, actual });
    onFitted?.({ imageData: fitted, info: { width: image.width, height: image.height, format: image.format } });
  }).catch(err => fail(err?.message ?? err));
  return { stop, setActual: on => setActual(on, image?.width / 2, image?.height / 2) };
}

// viewDialog shows a file of the sftp view command: file is a ViewFile, see
// the Go app, and content its bytes, which come from the server. Text is
// shown with textContent. onDownload, if set, is called by the Download
// button. fitted and onFitted are for the cache, see imagePreview. It
// returns a Promise that resolves when the dialog is closed.
export function viewDialog({ file, content, theme = 'dark', onDownload, fitted, onFitted }) {
  return new Promise(resolve => {
    const name = file.pathSafe ? displayName(file.name) : displayAs(file.path, file.shown);
    const form = h('form', { method: 'dialog' });
    const dialog = h('dialog', { class: 'sshterm-gui-dialog viewer', 'data-theme': theme, 'aria-label': name }, form);
    // shown is called after the dialog is shown.
    let shown = () => {};
    form.appendChild(h('h2', {}, name));
    form.appendChild(h('p', { class: 'help' }, `${displayAs(file.path, file.shown)} · ${formatSize(file.size)}`));
    const c = classifyContent(content);
    if (c.kind === 'text') {
      let text = c.text;
      const long = text.length > viewTextLimit;
      if (long) {
        // Not in the middle of a surrogate pair.
        const end = viewTextLimit - (/[\ud800-\udbff]/.test(text[viewTextLimit - 1]) ? 1 : 0);
        text = text.substring(0, end);
      }
      form.appendChild(h('pre', { class: 'view-text', tabIndex: 0 }, viewText(text)));
      if (long) form.appendChild(h('p', { class: 'help' }, `Only the first ${viewTextLimit} characters are shown.`));
    } else if (c.kind === 'image') {
      const box = h('div', { class: 'view-image', tabIndex: 0, 'aria-label': 'Image' });
      const info = h('span', { class: 'help' });
      const zoom = h('button', { type: 'button', hidden: true }, 'Actual size');
      form.append(box, h('div', { class: 'view-controls' }, info, zoom));
      dialog.addEventListener('close', () => preview?.stop());
      // The box has its size once the dialog is shown.
      let preview;
      shown = () => {
        preview = imagePreview(box, content, {
          fitted,
          onFitted,
          onInfo: ({ width, height, format, zoom: canZoom, actual }) => {
            info.textContent = `${width} × ${height} · ${format.toUpperCase()}`;
            zoom.hidden = !canZoom;
            zoom.textContent = actual ? 'Fit' : 'Actual size';
            zoom.onclick = () => preview.setActual(!actual);
          },
          onError: err => {
            box.replaceWith(h('p', { class: 'message' }, `No preview available: ${err}.`));
            // E.g. the size of the image from the cache.
            info.textContent = '';
            zoom.hidden = true;
          },
        });
      };
    } else {
      form.appendChild(h('p', { class: 'message' }, "No preview available: this isn't a text file."));
    }
    const buttons = h('div', { class: 'buttons' });
    if (onDownload) {
      buttons.appendChild(h('button', { type: 'submit', value: 'download' }, 'Download'));
    }
    const close = h('button', { type: 'submit', value: 'close', class: 'primary' }, 'Close');
    close.autofocus = true;
    buttons.appendChild(close);
    form.appendChild(buttons);
    dialog.addEventListener('close', () => {
      const download = dialog.returnValue === 'download';
      dialog.remove();
      if (download) onDownload();
      resolve();
    });
    document.body.appendChild(dialog);
    dialog.showModal();
    shown();
  });
}

function confirmDialog(title, text, submit, theme) {
  return formDialog({ title, fields: [{ type: 'message', text }], submit, theme, danger: true })
    .then(v => v !== null);
}

// splitWords splits a list of words separated by spaces or commas.
function splitWords(s) {
  return s.split(/[\s,]+/).filter(w => w !== '');
}

// args appends the positional arguments pos to argv and returns argv. It puts
// "--" before them only when the first one would otherwise be parsed as a
// flag: flag parsing stops at the first positional argument.
function args(argv, ...pos) {
  if (pos[0]?.startsWith('-')) argv.push('--');
  argv.push(...pos);
  return argv;
}

// unsafeChar is a character that termsafe.Name replaces: the C0 and C1
// controls, DEL, and the bidi overrides and isolates, which can make a name
// look like another one, e.g. "invoice\u202efdp.exe".
const unsafeChar = /^[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]$/;
// invisibleChar returns whether c can't be seen, or can't be told apart from
// other characters, in a name, like termsafe.Invisible: displayName escapes
// it, and nameError refuses it.
const invisibleChar = c => !printableChar.test(c) || ignorableChar.test(c);
// printableChar is a character that Go's unicode.IsPrint accepts: letters,
// marks, numbers, punctuation, symbols, and the ASCII space.
const printableChar = /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]$/u;
// graphicChar is a character that Go's unicode.IsGraphic accepts: the
// printable ones, and the other spaces.
const graphicChar = /^[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}]$/u;
// ignorableChar is a printable character that is usually not shown, or that
// can't be told apart, like termsafe.Invisible: the default-ignorable code
// points, e.g. U+034F and the variation selectors, the braille blank,
// U+2800, which looks like a space, and the replacement character, U+FFFD,
// which looks like a byte that isn't valid UTF-8.
const ignorableChar = /^[\p{Default_Ignorable_Code_Point}\u2800\ufffd]$/u;

// escape returns the escape of the character c, \uXXXX or \UXXXXXXXX.
const escape = c => {
  const cp = c.codePointAt(0);
  return cp < 0x10000 ? '\\u' + hex(cp, 4) : '\\U' + hex(cp, 8);
};

const hex = (n, w) => n.toString(16).padStart(w, '0');

// displayName returns s, e.g. a file name or a path from a server, as it is
// shown, like termsafe.DisplayName: as is if all its characters are printable and
// visible, it has no quotes or backslashes, and its spaces can't be confused,
// i.e. none at its start or end, and no two in a row; or else quoted like
// goQuote, e.g. "report\u200b.pdf". Two different names never look the same.
export function displayName(s) {
  s = String(s ?? '');
  const quoted = goQuote(s);
  if (quoted.slice(1, -1) === s && !s.startsWith(' ') && !s.endsWith(' ') && !s.includes('  ')) return s;
  return quoted;
}

// goQuote returns s quoted like termsafe.GoQuote, i.e. Go's strconv.Quote:
// in double quotes, with the quotes and backslashes escaped, and the
// characters that aren't printable, or are invisible, e.g.
// "report\u200b.pdf". A string isn't valid UTF-8 here: a lone surrogate is
// escaped like a code point.
export function goQuote(s) {
  const named = { 7: 'a', 8: 'b', 9: 't', 10: 'n', 11: 'v', 12: 'f', 13: 'r' };
  let quoted = '';
  for (const c of s) {
    const cp = c.codePointAt(0);
    if (c === '"' || c === '\\') {
      quoted += '\\' + c;
    } else if (!invisibleChar(c)) {
      quoted += c;
    } else if (named[cp]) {
      quoted += '\\' + named[cp];
    } else if (cp < 0x20 || cp === 0x7f) {
      quoted += '\\x' + hex(cp, 2);
    } else {
      quoted += escape(c);
    }
  }
  return `"${quoted}"`;
}

// textEscapedChar returns whether c can't be seen in a message, and
// displayText escapes it, like termsafe.Text: e.g. a zero-width space, or
// U+034F. The spaces, e.g. a no-break space, aren't escaped.
const textEscapedChar = c => !graphicChar.test(c) || ignorableChar.test(c);

// displayText returns s, e.g. a message of the preview's decoder, as it is
// shown, like termsafe.Text: the control characters, but tabs and newlines,
// and the bidi overrides and isolates, replaced with '#', carriage returns
// removed, the other characters that can't be seen, e.g. zero-width spaces,
// escaped like \u200b, and backslashes doubled: the escapes are always those
// of displayText. The messages of the Go app, e.g. the errors of the
// commands, are already escaped like this, see errorText: they are shown as
// they are.
export function displayText(s) {
  let out = '';
  for (const c of String(s ?? '')) {
    if (c === '\t' || c === '\n') {
      out += c;
    } else if (c === '\r') {
      continue;
    } else if (unsafeChar.test(c)) {
      out += '#';
    } else if (c === '\\') {
      out += '\\\\';
    } else if (textEscapedChar(c)) {
      out += escape(c);
    } else {
      out += c;
    }
  }
  return out;
}

// commandLabel returns the command argv as it is shown: its arguments shown
// like displayName, and in quotes if they have a space, or are empty, so that
// they can be told apart.
export function commandLabel(argv) {
  return argv.map(a => {
    const shown = displayName(a);
    return shown === a && (a === '' || a.includes(' ')) ? goQuote(a) : shown;
  }).join(' ');
}

// displayAs returns raw, a name or a path from the Go app, as it is shown:
// with displayName, or as shown, the form that the Go app sent when raw can't
// be used as is, e.g. GUIFileEntry.Shown: JSON changes the bytes that aren't
// valid UTF-8, e.g. "bad\xff" and "bad\xfe" both arrive as "bad\ufffd".
export function displayAs(raw, shown) {
  return shown || displayName(raw);
}

// nameError returns why name can't be the name of a new remote file, or ''.
export function nameError(name) {
  if (!name) return 'The name is empty.';
  if (name === '.' || name === '..') return `The name can't be ${name}.`;
  if (name.includes('/')) return 'The name can\'t contain "/".';
  // The characters that displayName escapes, like termsafe.Invisible:
  // e.g. the controls, a zero-width space, or a no-break space.
  if ([...name].some(invisibleChar)) return 'The name has characters that can\'t be seen, e.g. control or invisible characters, or spaces other than the ASCII space.';
  return '';
}

// joinPath returns the path of name in the directory dir, an absolute path.
export function joinPath(dir, name) {
  return dir === '/' ? '/' + name : dir + '/' + name;
}

// pathParts returns the directories of the absolute path p, from the root,
// as {label, path}.
export function pathParts(p) {
  const parts = [{ label: '/', path: '/' }];
  let path = '';
  for (const name of p.split('/').filter(n => n !== '')) {
    path += '/' + name;
    parts.push({ label: name, path });
  }
  return parts;
}

// formatSize returns a file size, e.g. 1.5 KiB. The size comes from the
// server: it is only shown.
export function formatSize(n) {
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return i === 0 ? `${n} B` : `${n.toFixed(n < 10 ? 1 : 0)} ${units[i]}`;
}

function formatTime(seconds) {
  const d = new Date(seconds * 1000);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleString();
}

// isDirEntry returns whether the entry of a remote directory is a directory,
// or a link to one.
function isDirEntry(e) {
  return e.type === 'dir' || (e.type === 'link' && e.linkType === 'dir');
}

// isFileEntry returns whether the entry is a regular file, or a link to one.
function isFileEntry(e) {
  return e.type === 'file' || (e.type === 'link' && e.linkType === 'file');
}

// permBits are the permissions that the Permissions dialog shows.
const permBits = [
  ['ur', 'Owner: read', 0o400], ['uw', 'Owner: write', 0o200], ['ux', 'Owner: execute', 0o100],
  ['gr', 'Group: read', 0o040], ['gw', 'Group: write', 0o020], ['gx', 'Group: execute', 0o010],
  ['or', 'Others: read', 0o004], ['ow', 'Others: write', 0o002], ['ox', 'Others: execute', 0o001],
];

export class GuiPanel {
  // The panel is shown over the terminal when the toggle button is clicked,
  // and it is hidden when the user closes it or runs a command. During an
  // sftp session, it is the file manager, docked next to the terminal.
  constructor() {
    this.screen = null;
    this.open = false;
    // lastGui is the last value of state.gui in the current tab, to open the
    // panel when the user turns it on.
    this.lastGui = undefined;
    // onDock is called with true when the panel is docked next to the
    // terminal, i.e. when it is open as a file manager, and with false when
    // it isn't anymore. The terminal must then make room for it. It is
    // called with true again when the user resizes the panel.
    this.onDock = null;
    this.docked = false;
    // filesShown is the tab whose files the panel shows, if any. Its app
    // only reads the directory while they are shown.
    this.filesShown = null;
    // wasFiles is whether the panel was a file manager in the current tab.
    this.wasFiles = false;
    // The file manager's selection, by name, and its sort order.
    this.fmSelected = new Set();
    this.fmSort = { key: 'name', desc: false };
    this.fmDir = undefined;

    this.root = h('aside', {
      class: 'sshterm-gui',
      hidden: true,
      'aria-label': 'SSH Term commands',
      onkeydown: e => {
        if (e.key === 'Escape') this.setOpen(false);
      },
    });
    // The toggle button goes with the tab buttons.
    this.toggleButton = iconButton('menu', 'Command panel', {
      class: 'sshterm-gui-toggle',
      hidden: true,
      onclick: () => this.setOpen(!this.open),
    });
    this.build();
  }

  get element() {
    return this.root;
  }

  get state() {
    return this.screen?.state;
  }

  get theme() {
    return this.state?.theme || 'dark';
  }

  // filesMode returns whether the panel is a file manager: the tab has an
  // sftp session.
  get filesMode() {
    return !!this.state?.gui && !!this.state?.sftp;
  }

  // setScreen sets the tab that the panel controls. screen has app, term, and
  // state, the last state that the app reported.
  setScreen(screen) {
    if (screen !== this.screen) {
      // Switching to a tab where the panel is on doesn't open it.
      this.lastGui = screen?.state ? !!screen.state.gui : undefined;
      // Whether the panel was the file manager, in the previous tab: if
      // the new tab has no sftp session, it closes, like when the session
      // ends, instead of covering the terminal.
      this.wasFiles = this.filesMode;
      // The selection is about the previous tab's files. The files are
      // shown again, even when the state is the same, e.g. in two tabs in
      // the same folder, to clear it.
      this.fmSelected.clear();
      this.fmDir = undefined;
      this.shownState = undefined;
      // The status is about the previous tab.
      this.setStatus('');
    }
    this.screen = screen;
    this.update();
  }

  setOpen(open) {
    this.open = open;
    this.updateVisibility();
    if (this.open) {
      this.focusOpened();
    } else {
      this.screen?.term?.focus();
    }
  }

  // focusOpened gives the focus to the panel that just opened.
  focusOpened() {
    if (this.filesMode) {
      this.focusFiles();
    } else {
      this.closeButton.focus();
    }
  }

  // openConnect opens the panel with the focus on the first field of the
  // connect form, or on the files during an sftp session. It is called by the
  // keyboard shortcut of the panel. It does nothing while the panel is off.
  openConnect() {
    if (!this.state?.gui) return;
    if (this.filesMode) {
      this.setOpen(true);
      return;
    }
    this.setOpen(true);
    this.connectSection.open = true;
    this.content.scrollTop = 0;
    this.connectUser.focus();
  }

  updateVisibility() {
    const state = this.state;
    // Until the tab reports its state, the panel is hidden.
    const gui = !!state?.gui;
    let opened = false;
    const files = this.filesMode;
    if (!gui) {
      this.open = false;
    } else if (this.lastGui === false && !this.open) {
      // The user just turned on the panel.
      this.open = opened = true;
    } else if (files && this.screen?.openFiles) {
      // The session that the panel started is ready.
      this.open = opened = true;
    } else if (!files && this.wasFiles && this.open) {
      // The session ended: the panel was the file manager.
      this.open = false;
      this.screen?.term?.focus();
    }
    if (files && this.screen) delete this.screen.openFiles;
    if (state) this.lastGui = gui;
    this.wasFiles = files;
    this.toggleButton.hidden = !gui;
    this.toggleButton.setAttribute('aria-expanded', this.open ? 'true' : 'false');
    this.root.hidden = !this.open;
    this.root.classList.toggle('files', files);
    const docked = this.open && files;
    if (docked !== this.docked) {
      this.docked = docked;
      this.onDock?.(docked);
    }
    const shown = docked ? this.screen : null;
    if (shown !== this.filesShown) {
      this.filesShown?.app?.setFilesShown?.(false);
      shown?.app?.setFilesShown?.(true);
      this.filesShown = shown;
    }
    return opened;
  }

  // prompt answers a prompt of a command that the panel started, see
  // terminal.PromptRequest. It returns a Promise for the answer, or null if
  // the user canceled. signal is an AbortSignal that is aborted when the
  // command is canceled.
  prompt(req, signal) {
    const theme = this.theme;
    const message = req.message ? [{ type: 'message', text: req.message }] : [];
    switch (req.kind) {
      case 'text':
      case 'password':
        return formDialog({
          title: req.question || 'Input',
          theme,
          signal,
          // The answer is used as is, like one typed in the terminal.
          fields: [...message, { name: 'answer', type: req.kind, ariaLabel: req.question, raw: true }],
        }).then(v => (v ? v.answer : null));
      case 'confirm': {
        const yes = req.default === 'yes';
        return formDialog({
          title: 'Confirm',
          theme,
          fields: [...message, { type: 'message', text: req.question }],
          submit: 'Yes',
          cancel: 'No',
          focus: yes ? 'submit' : 'cancel',
          danger: !yes,
          signal,
        }).then(v => (v ? 'yes' : 'no'));
      }
      case 'choice': {
        // The first line of the message is the title.
        const lines = (req.message || '').split('\n');
        return choiceDialog({
          title: lines[0] || 'Choose',
          message: lines.slice(1).join('\n').trim(),
          options: req.options || [],
          def: req.default,
          theme,
          signal,
        });
      }
      default:
        return Promise.resolve(null);
    }
  }

  // run runs a command in the terminal of the current tab. The panel is
  // closed to show the command's output in the terminal. The command's
  // prompts, if any, are shown in dialogs. With screen, the tab that was
  // current when, e.g., its dialog opened, it does nothing if the user
  // switched to another tab since.
  async run(argv, screen = this.screen) {
    if (screen !== this.screen) {
      this.setStatus('The tab changed: nothing was done.', 'error');
      return false;
    }
    if (!screen?.app || !screen.state) {
      this.setStatus('The terminal is not ready.', 'error');
      return false;
    }
    if (!screen.state.ready) {
      this.setStatus('A command is already running.', 'error');
      return false;
    }
    // The panel covers the terminal, where the command runs.
    this.setOpen(false);
    this.setStatus('Running: ' + commandLabel(argv));
    // When the sftp session starts, the panel opens as the file manager.
    if (argv[0] === 'sftp') screen.openFiles = true;
    // The panel is shared by the tabs: the user may have switched to another
    // tab while the command ran, and its result isn't about that tab.
    try {
      await screen.app.exec(argv);
      if (this.screen === screen) this.setStatus('Done: ' + commandLabel(argv), 'ok');
      return true;
    } catch (err) {
      if (this.screen === screen) {
        // The Go app escapes its errors, see errorText.
        this.setStatus(err.message, 'error');
        if (err.notRun) {
          // The terminal doesn't show this error.
          this.setOpen(true);
        }
      }
      return false;
    } finally {
      // The session ended, or never started, e.g. the connection failed.
      delete screen.openFiles;
    }
  }

  // view shows a file of the sftp view command of the current tab, which
  // runs in the terminal or in the file manager. Its Download button gets
  // the file with the get command. The files are kept in the tab's preview
  // cache: when content is null, view shows the file from the cache, and
  // returns whether it could. See SetGUIViewHandler in the Go app.
  view(file, content) {
    const screen = this.screen;
    if (!screen) return false;
    const cache = screen.previewCache ??= new PreviewCache();
    let entry;
    if (content === null) {
      entry = file.pathSafe ? cache.get(file) : undefined;
      if (!entry) return false;
      content = entry.content;
    } else if (content.byteLength === file.size && file.pathSafe) {
      // Not when the file changed while it was read, nor when its path
      // isn't safe: it may not be the path on the server, e.g. when it
      // isn't UTF-8, and another one could look the same.
      entry = cache.put(file, content);
    }
    // The file's session, in any folder: the path is absolute, but may be
    // another file in another session. runSFTP says when the tab changed.
    const onDownload = file.pathSafe && screen.state?.sftp
      ? () => this.runSFTP(['get', file.path], { screen, session: file.session, cwd: screen.state?.sftp?.cwd })
      : null;
    viewDialog({
      file,
      content,
      theme: this.theme,
      onDownload,
      fitted: entry?.fitted,
      onFitted: f => entry && cache.setFitted(entry, f),
    });
    return true;
  }

  // runSFTP runs an sftp command at the sftp> prompt of the current tab. The
  // panel stays open: it doesn't cover the terminal. It runs only if the
  // tab, the sftp session, and its current directory are still those of
  // where, from this.where() when the command was prepared, e.g. before a
  // dialog, or now: e.g. another tab may be selected to show its prompt, or
  // the file that it viewed. The app checks the session and the directory
  // again when it queues the command, see ExecSFTPIn.
  async runSFTP(argv, where = this.where(), inBatch = false) {
    if (!this.canRun(where, inBatch)) return false;
    const screen = this.screen;
    const label = commandLabel(argv);
    this.setStatus('Running: ' + label);
    try {
      await screen.app.exec(argv, 'sftp', { session: where.session, cwd: where.cwd });
      if (this.screen === screen) this.setStatus('Done: ' + label, 'ok');
      return true;
    } catch (err) {
      // The Go app escapes its errors, see errorText.
      if (this.screen === screen) this.setStatus(err.message, 'error');
      return false;
    }
  }

  // canRun returns whether a command of the panel can run at the sftp>
  // prompt of where, the tab, session, and folder that it was built from,
  // see where(). If not, it says why in the status line. A command of a
  // batch, see batch, runs between the others of the batch.
  canRun(where, inBatch = false) {
    const screen = this.screen;
    const sftp = screen?.state?.sftp;
    if (where.screen !== screen || (sftp && (sftp.session !== where.session || sftp.cwd !== where.cwd))) {
      this.setStatus('The tab, the session, or the folder changed: nothing was done.', 'error');
      return false;
    }
    if (!screen?.app || !sftp) {
      this.setStatus('The sftp session has ended.', 'error');
      return false;
    }
    if (!sftp.ready || (screen.batching && !inBatch)) {
      this.setStatus('A command is already running.', 'error');
      return false;
    }
    return true;
  }

  // sftpReady returns whether the panel can run a command at the sftp>
  // prompt of the tab: the prompt is ready, and no batch runs.
  sftpReady() {
    return !!this.state?.sftp?.ready && !this.screen?.batching;
  }

  // batch runs fn, which runs commands one after the other at the sftp>
  // prompt of where. Between them, the prompt is ready, but the panel
  // stays busy: a click would run its command before the next one of the
  // batch, which would then stop. It returns the result of fn.
  async batch(where, fn) {
    const screen = where.screen;
    screen.batching = (screen.batching || 0) + 1;
    if (this.screen === screen) this.render();
    try {
      return await fn();
    } finally {
      screen.batching--;
      if (this.screen === screen) this.render();
    }
  }

  // stopped says in the status line that a batch stopped, unless the user
  // went to another tab, whose status line it isn't about.
  stopped(where) {
    if (this.screen === where.screen) this.setStatus('Stopped: the sftp prompt isn\'t ready.', 'error');
  }

  // runSFTPAll runs argv with the paths, in as many commands as the length
  // of a command line requires, one after the other, see batch. It stops
  // at the first error.
  async runSFTPAll(argv, paths, where) {
    // E.g. the tab was closed while a dialog was open.
    if (!this.canRun(where)) return false;
    return this.batch(where, () => this.runBatches(argv, paths, where));
  }

  async runBatches(argv, paths, where) {
    // At most the length of a command line, in runes, see
    // GUIState.MaxLineLength, with the quotes that the app may add, see
    // shellwords.Quote in the Go app, which quotes like goQuote, or not at
    // all, or keeps a ~/ out of the quotes, and a space.
    const max = where.screen.state.maxLineLength;
    const length = args => args.reduce((n, a) => n + [...goQuote(a)].length + 1, 0);
    const batches = [];
    let batch = [];
    for (const p of paths) {
      if (batch.length && length([...argv, ...batch, p]) > max) {
        batches.push(batch);
        batch = [];
      }
      batch.push(p);
    }
    if (batch.length) batches.push(batch);
    for (const [i, b] of batches.entries()) {
      if (i > 0 && !await this.waitReady(where.screen)) {
        this.stopped(where);
        return false;
      }
      if (!await this.runSFTP([...argv, ...b], where, true)) return false;
    }
    return true;
  }

  // waitReady waits until the sftp> prompt of the tab is ready for another
  // command: the app says so in the state, after the previous command
  // returns. It returns false if the tab changed, or the session ended.
  async waitReady(screen, timeout = 10000) {
    const end = Date.now() + timeout;
    while (!screen.state?.sftp?.ready) {
      if (screen !== this.screen || !screen.state?.sftp || Date.now() > end) return false;
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    return true;
  }

  // copy puts text in the clipboard. The panel stays open, and what is
  // the description of the text in the status line.
  async copy(text, what) {
    try {
      if (!navigator.clipboard) throw new Error('the clipboard is not available');
      await navigator.clipboard.writeText(text);
      this.setStatus('Copied ' + what, 'ok');
    } catch (err) {
      this.setStatus(`Can't copy ${what}: ${err.message}`, 'error');
    }
  }

  setStatus(text, kind = '') {
    this.status.textContent = text;
    this.status.className = 'status ' + kind;
  }

  // build creates the parts of the panel that don't depend on the state.
  build() {
    this.version = h('span', { class: 'version' });
    this.busy = h('span', { class: 'busy', hidden: true }, 'busy');
    this.root.appendChild(h('header', {},
      this.title = h('span', { class: 'title' }, 'SSH Term'),
      this.version,
      this.busy,
      this.closeButton = h('button', {
        type: 'button',
        class: 'close',
        title: 'Close the panel',
        'aria-label': 'Close the panel',
        onclick: () => this.setOpen(false),
      }, '×'),
    ));
    this.content = h('div', { class: 'content' });
    this.root.appendChild(this.content);
    this.status = h('div', { class: 'status', role: 'status' });
    this.root.appendChild(this.status);

    this.buildConnect();
    this.keysList = this.section('Keys', [
      this.cmdButton('Generate…', () => this.generateKey()),
      this.cmdButton('Import…', () => this.importKey()),
      this.cmdButton('Discover…', () => this.discoverKey()),
    ]);
    this.agentList = this.section('SSH agent', [
      this.addToAgentButton = this.cmdButton('Add key…', () => this.addToAgent()),
      this.removeAllButton = this.cmdButton('Remove all', async () => {
        const screen = this.screen;
        if (await confirmDialog('Remove all from the agent', 'Remove all the keys from the SSH agent?', 'Remove all', this.theme)) {
          this.run(['agent', 'remove', '--all'], screen);
        }
      }),
      this.lockButton = this.cmdButton('Lock', () => this.run(['agent', 'lock'])),
      this.unlockButton = this.cmdButton('Unlock', () => this.run(['agent', 'unlock'])),
    ]);
    this.endpointsList = this.section('Endpoints', [
      this.cmdButton('Add…', () => this.addEndpoint()),
    ]);
    this.hostsList = this.section('Known hosts', []);
    this.authoritiesList = this.section('Certificate authorities', [
      this.cmdButton('Import…', () => this.importAuthority()),
    ]);
    this.buildDatabase();
    this.buildSettings();
    this.buildFiles();
    this.buildSplitter();
  }

  // section adds a collapsible section to the panel. It returns the element
  // where the section's items go.
  section(title, actions, open = false) {
    const body = h('div', { class: 'section-body' });
    const list = h('ul', { class: 'items' });
    body.appendChild(list);
    if (actions.length) {
      body.appendChild(h('div', { class: 'actions' }, actions));
    }
    this.content.appendChild(h('details', { open }, h('summary', {}, title), body));
    return list;
  }

  // cmdButton returns a button that is disabled while a command is running.
  cmdButton(label, onclick, props = {}) {
    return h('button', { type: 'button', class: 'cmd', onclick, ...props }, label);
  }

  buildConnect() {
    const field = (label, input) => {
      input.id = newId('connect');
      return h('div', { class: 'row' }, h('label', { htmlFor: input.id }, label), input);
    };
    const text = props => h('input', { type: 'text', autocomplete: 'off', autocapitalize: 'off', spellcheck: false, ...props });

    this.hostsDatalist = h('datalist', { id: newId('hosts') });
    this.jumpDatalist = h('datalist', { id: newId('jump') });
    this.connectUser = text({ required: true, placeholder: 'username' });
    this.connectHost = text({ required: true, placeholder: 'host or endpoint', list: this.hostsDatalist.id });
    this.connectIdentity = h('select', {});
    this.connectJump = text({ placeholder: 'default', list: this.jumpDatalist.id });
    this.connectAgent = h('input', { type: 'checkbox', id: newId('connect') });
    this.connectZmodem = h('input', { type: 'checkbox', id: newId('connect') });
    this.connectCommand = text({ placeholder: 'interactive shell' });

    // The Enter key starts an SSH connection.
    const form = h('form', {
      class: 'connect',
      onsubmit: e => {
        e.preventDefault();
        this.connect('ssh');
      },
    },
      this.hostsDatalist,
      this.jumpDatalist,
      field('User', this.connectUser),
      field('Host', this.connectHost),
      field('Key', this.connectIdentity),
      field('Jump hosts', this.connectJump),
      field('Command (ssh)', this.connectCommand),
      h('div', { class: 'row checkbox' }, this.connectAgent, h('label', { htmlFor: this.connectAgent.id }, 'Forward agent (ssh)')),
      h('div', { class: 'row checkbox' }, this.connectZmodem, h('label', { htmlFor: this.connectZmodem.id }, 'ZMODEM transfers (ssh)')),
      h('div', { class: 'actions' },
        h('button', { type: 'submit', class: 'cmd primary' }, 'SSH'),
        this.cmdButton('SFTP', () => this.connect('sftp')),
      ),
    );
    this.connectSection = h('details', { open: true }, h('summary', {}, 'Connect'), h('div', { class: 'section-body' }, form));
    this.content.appendChild(this.connectSection);
  }

  connect(cmd) {
    const user = this.connectUser.value.trim();
    const host = this.connectHost.value.trim();
    if (!user || !host) {
      this.setStatus('The user and the host are required.', 'error');
      (user ? this.connectHost : this.connectUser).focus();
      return;
    }
    const argv = [cmd];
    if (this.connectIdentity.value) argv.push('--identity=' + this.connectIdentity.value);
    const jump = this.connectJump.value.trim();
    if (jump) argv.push('--jump-hosts=' + jump);
    if (cmd === 'ssh') {
      if (this.connectAgent.checked) argv.push('--forward-agent');
      if (this.connectZmodem.checked) argv.push('--zmodem');
    }
    args(argv, user + '@' + host);
    const command = this.connectCommand.value.trim();
    if (cmd === 'ssh' && command) argv.push(command);
    this.run(argv);
  }

  buildDatabase() {
    this.persist = h('input', {
      type: 'checkbox',
      id: newId('persist'),
      class: 'cmd',
      // refresh() shows the actual setting, e.g. if the command failed.
      onchange: () => this.run(['db', 'persist', this.persist.checked ? 'on' : 'off']).then(() => this.refresh()),
    });
    const body = h('div', { class: 'section-body' },
      h('div', { class: 'row checkbox' }, this.persist, h('label', { htmlFor: this.persist.id }, 'Save data in this browser')),
      h('div', { class: 'actions' },
        this.cmdButton('Backup', () => this.run(['db', 'backup'])),
        this.cmdButton('Restore', () => this.run(['db', 'restore'])),
        this.cmdButton('Wipe', () => this.run(['db', 'wipe']), { class: 'cmd danger' }),
      ),
    );
    this.content.appendChild(h('details', {}, h('summary', {}, 'Database'), body));
  }

  buildSettings() {
    this.themeSelect = h('select', {
      id: newId('theme'),
      class: 'cmd',
      onchange: () => this.run(['set', 'theme', this.themeSelect.value]).then(() => this.refresh()),
    }, ['dark', 'light', 'green'].map(t => h('option', { value: t }, t)));
    this.shortcuts = h('input', {
      type: 'checkbox',
      id: newId('shortcuts'),
      class: 'cmd',
      // refresh() shows the actual setting, e.g. if the command failed.
      onchange: () => this.run(['set', 'shortcuts', this.shortcuts.checked ? 'on' : 'off']).then(() => this.refresh()),
    });
    this.jumpHostsInput = h('input', { type: 'text', id: newId('jumphosts'), placeholder: 'none', autocomplete: 'off', spellcheck: false, list: this.jumpDatalist.id });
    this.idpInput = h('input', { type: 'text', id: newId('idp'), placeholder: 'none', autocomplete: 'off', spellcheck: false });
    // The Enter key saves the setting, like the Save button.
    const setting = (input, name) => h('form', {
      class: 'inline',
      onsubmit: e => {
        e.preventDefault();
        this.run(args(['set', name], input.value.trim() || 'none'));
      },
    },
      input,
      h('button', { type: 'submit', class: 'cmd' }, 'Save'),
    );
    const body = h('div', { class: 'section-body' },
      h('div', { class: 'row' }, h('label', { htmlFor: this.themeSelect.id }, 'Theme'), this.themeSelect),
      h('div', { class: 'row checkbox' }, this.shortcuts, h('label', { htmlFor: this.shortcuts.id }, 'Keyboard shortcuts')),
      h('div', { class: 'row' },
        h('label', { htmlFor: this.jumpHostsInput.id }, 'Default jump hosts'),
        setting(this.jumpHostsInput, 'jump-hosts'),
      ),
      h('div', { class: 'row' },
        h('label', { htmlFor: this.idpInput.id }, 'Default identity provider'),
        setting(this.idpInput, 'idp'),
      ),
      h('div', { class: 'actions' },
        this.cmdButton('Clear terminal', () => this.run(['clear'])),
        this.cmdButton('Help', () => this.run(['help'])),
        this.cmdButton('Version', () => this.run(['version'])),
        this.cmdButton('Reload', () => this.run(['reload'])),
        this.cmdButton('Turn off panel', () => this.run(['set', 'gui', 'off'])),
      ),
    );
    this.content.appendChild(h('details', {}, h('summary', {}, 'Settings'), body));
  }

  // refresh shows the current state, even if it didn't change, e.g. to undo
  // what the user changed in a setting when its command failed.
  refresh() {
    this.shownState = undefined;
    this.update();
  }

  // update shows the current state.
  update() {
    const opened = this.updateVisibility();
    this.render();
    // The panel covers the terminal, so it takes the keys, e.g. Escape to
    // close it. If another window turned it on, this window doesn't have the
    // focus, and the panel only has it when the user comes back.
    if (opened) this.focusOpened();
  }

  // render shows the state.
  render() {
    const state = this.state;
    // While the GUI is off, the state only has gui: false, the shortcuts,
    // and the theme.
    if (!state?.gui) return;
    // Rebuilding the lists would close their menus, so it is only done when
    // the state changed, e.g. not when another tab ran a command that
    // changed nothing here.
    const json = JSON.stringify(state) + (this.screen?.batching ? ' batching' : '');
    if (json === this.shownState) return;
    this.shownState = json;

    this.root.dataset.theme = this.theme;
    this.applyWidth(state);
    this.version.textContent = state.version || '';
    const files = !!state.sftp;
    this.content.hidden = files;
    this.filesView.hidden = !files;
    this.title.textContent = files ? 'SFTP ' + displayName(state.sftp.target) : 'SSH Term';
    this.busy.hidden = files ? this.sftpReady() : state.ready;
    if (files) this.updateFiles(state.sftp);
    for (const e of this.root.querySelectorAll('.cmd')) {
      e.disabled = !state.ready;
    }

    this.updateConnect(state);
    this.updateKeys(state);
    this.updateAgent(state);
    this.updateEndpoints(state);
    this.updateHosts(state);
    this.updateAuthorities(state);

    this.persist.checked = state.persist;
    this.persist.disabled = !state.ready || state.persistLocked;
    this.themeSelect.value = state.theme || 'dark';
    this.shortcuts.checked = state.shortcuts;
    // Keep what the user is typing, unless the saved value changed.
    if (state.jumpHosts !== this.shownJumpHosts) {
      this.shownJumpHosts = state.jumpHosts;
      this.jumpHostsInput.value = state.jumpHosts;
    }
    if (state.idp !== this.shownIdp) {
      this.shownIdp = state.idp;
      this.idpInput.value = state.idp;
    }
  }

  // buildSplitter creates the divider between the docked file manager and
  // the terminal, to resize them with the mouse or the arrow keys. The size
  // is a CSS variable of the page, for all the tabs, see gui.css.
  buildSplitter() {
    const narrow = () => window.matchMedia('(max-width: 700px)').matches;
    const resize = size => {
      if (narrow()) {
        size = Math.round(Math.max(120, Math.min(size, window.innerHeight - 100)));
        document.documentElement.style.setProperty('--sshterm-files-height', size + 'px');
      } else {
        size = filesWidth(size);
        document.documentElement.style.setProperty('--sshterm-files-width', size + 'px');
        // Saved when the user is done, see saveWidth.
        this.newWidth = size;
      }
      this.splitter.setAttribute('aria-valuenow', size);
      // The terminal fits itself in the rest, once per frame.
      if (!this.resizing) {
        this.resizing = requestAnimationFrame(() => {
          this.resizing = 0;
          if (this.docked) this.onDock?.(true);
        });
      }
    };
    const size = () => {
      const r = this.root.getBoundingClientRect();
      return narrow() ? r.height : r.width;
    };
    this.splitter = h('div', {
      class: 'splitter',
      role: 'separator',
      tabIndex: 0,
      title: 'Drag to resize',
      'aria-label': 'Resize the file manager',
      onpointerdown: e => {
        if (e.button !== 0) return;
        e.preventDefault();
        this.splitter.setPointerCapture(e.pointerId);
        this.splitter.classList.add('dragging');
      },
      onpointermove: e => {
        if (!this.splitter.hasPointerCapture(e.pointerId)) return;
        resize(narrow() ? window.innerHeight - e.clientY : window.innerWidth - e.clientX);
      },
      onpointerup: e => {
        // E.g. the right button, which doesn't start a drag.
        if (!this.splitter.hasPointerCapture(e.pointerId)) return;
        this.splitter.releasePointerCapture(e.pointerId);
        this.splitter.classList.remove('dragging');
        this.saveWidth();
      },
      onlostpointercapture: () => {
        this.splitter.classList.remove('dragging');
        this.saveWidth();
      },
      onfocus: () => this.splitter.setAttribute('aria-orientation', narrow() ? 'horizontal' : 'vertical'),
      onkeydown: e => {
        // The panel is on the right, or at the bottom: moving the divider
        // left or up makes it bigger.
        const grow = narrow() ? { ArrowUp: 1, ArrowDown: -1 } : { ArrowLeft: 1, ArrowRight: -1 };
        const d = grow[e.key];
        if (!d) return;
        e.preventDefault();
        e.stopPropagation();
        resize(size() + d * 32);
        // Saved when the user stops pressing the keys.
        clearTimeout(this.saveTimer);
        this.saveTimer = setTimeout(() => this.saveWidth(), 500);
      },
    });
    this.root.appendChild(this.splitter);
  }

  // saveWidth saves the width of the file manager that the user chose. The
  // app saves it in its database, when the database is persisted, and the
  // state then has it, see applyWidth. During an sftp session, the state has
  // the width that was saved before: the app saves the last one after the
  // session, and skips it if it didn't change. sentWidth is that width,
  // until a state has it. The height, on a narrow screen, isn't saved.
  saveWidth() {
    clearTimeout(this.saveTimer);
    const w = this.newWidth;
    this.newWidth = undefined;
    if (w === undefined) return;
    // Until a state has it, see applyWidth.
    this.sentWidth = w;
    this.screen?.app?.setFilesWidth?.(w);
  }

  // applyWidth sets the width of the file manager that the state has, i.e.
  // the saved one, when it changed: e.g. when the page loads, or when
  // another window saved another one. Without one, e.g. after "db wipe",
  // the width is the default. It is when it changed in the tab's state:
  // during an sftp session, the state of a tab has the width saved before,
  // which another tab may have changed since.
  applyWidth(state) {
    const w = state.filesWidth;
    const seen = this.screen ?? this;
    // Not while the user changes it, nor before the new one is saved,
    // e.g. when a new tab opens meanwhile: it would snap back.
    if (w === seen.appliedWidth || this.splitter.classList.contains('dragging') || this.newWidth !== undefined) return;
    if (w === this.sentWidth) {
      this.sentWidth = undefined;
    } else if (this.sentWidth !== undefined && seen.appliedWidth === undefined) {
      // The first state of a tab, e.g. a new one, before the width that
      // the user chose is saved, after the sftp session: it has the one
      // saved before, which isn't a change.
      seen.appliedWidth = w;
      return;
    }
    seen.appliedWidth = w;
    const root = document.documentElement;
    if (typeof w === 'number' && w > 0) {
      root.style.setProperty('--sshterm-files-width', filesWidth(w) + 'px');
    } else {
      root.style.removeProperty('--sshterm-files-width');
    }
    if (this.docked) this.onDock?.(true);
  }

  // buildFiles creates the file manager, which the panel shows instead of its
  // sections during an sftp session.
  buildFiles() {
    const tool = (label, onclick, props = {}) => h('button', { type: 'button', class: 'fcmd', onclick, ...props }, label);
    this.fmUp = tool('Up', () => this.runSFTP(['cd', '..']), { title: 'Parent folder (Backspace)' });
    this.fmHome = tool('Home', () => this.runSFTP(['cd']), { title: 'Home folder' });
    this.fmRefresh = tool('Refresh', () => this.runSFTP(['pwd']), { title: 'Read the folder again' });
    this.fmNewFolder = tool('New folder…', () => this.newFolder());
    this.fmUpload = tool('Upload…', () => this.upload(), { title: 'Upload files to this folder. You can also drop them here.' });
    this.fmView = tool('View', () => this.viewFile(), { title: 'Preview the file (Enter)' });
    this.fmDownload = tool('Download', () => this.download());
    this.fmRename = tool('Rename…', () => this.rename(), { title: 'Rename (F2)' });
    this.fmChmod = tool('Permissions…', () => this.chmod());
    this.fmDelete = tool('Delete…', () => this.deleteFiles(), { title: 'Delete (Delete key)', class: 'fcmd danger' });

    this.fmPath = h('nav', { class: 'path', 'aria-label': 'Current folder' });
    this.fmNotice = h('div', { class: 'notice', role: 'status' });
    this.fmSelectAll = h('input', {
      type: 'checkbox',
      'aria-label': 'Select all',
      onchange: () => {
        this.fmSelected.clear();
        if (this.fmSelectAll.checked) {
          for (const e of this.state?.sftp?.entries || []) {
            if (e.safe) this.fmSelected.add(e.name);
          }
        }
        this.syncSelection();
      },
    });
    const sortButton = (key, label) => {
      const b = h('button', {
        type: 'button',
        class: 'sort',
        onclick: () => {
          this.fmSort = { key, desc: this.fmSort.key === key && !this.fmSort.desc };
          this.renderFiles();
        },
      }, label);
      b.dataset.key = key;
      return b;
    };
    this.fmBody = h('tbody', { onkeydown: e => this.filesKey(e) });
    this.fmTable = h('table', { class: 'files' },
      h('thead', {}, h('tr', {},
        h('th', { class: 'check' }, this.fmSelectAll),
        h('th', {}, sortButton('name', 'Name')),
        h('th', { class: 'size' }, sortButton('size', 'Size')),
        h('th', { class: 'mtime' }, sortButton('mtime', 'Modified')),
        h('th', { class: 'mode' }, 'Mode'),
      )),
      this.fmBody,
    );
    this.filesView = h('div', {
      class: 'files-view',
      hidden: true,
      // Files dropped here are uploaded like files dropped on the terminal,
      // to the current folder.
      ondragover: e => {
        if (!this.screen?.term?.element) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = 'copy';
      },
      ondrop: e => {
        const target = this.screen?.term?.element;
        if (!target) return;
        e.preventDefault();
        target.dispatchEvent(new DragEvent('drop', { dataTransfer: e.dataTransfer, bubbles: true, cancelable: true }));
      },
    },
      h('div', { class: 'toolbar' },
        this.fmUp, this.fmHome, this.fmRefresh, this.fmNewFolder, this.fmUpload,
        this.fmView, this.fmDownload, this.fmRename, this.fmChmod, this.fmDelete,
      ),
      this.fmPath,
      this.fmNotice,
      h('div', { class: 'table-wrap' }, this.fmTable),
    );
    this.root.insertBefore(this.filesView, this.status);
  }

  // updateFiles shows the state of the sftp session.
  updateFiles(sftp) {
    // The selection is about the entries of one directory, of one
    // session.
    const where = [sftp.session, sftp.cwd, sftp.dir].join('\0');
    if (where !== this.fmDir) {
      this.fmDir = where;
      this.fmSelected.clear();
    }
    this.updatePath(sftp);
    const notices = [];
    if (sftp.loading) notices.push('Loading…');
    // The Go app escapes the error, see GUISFTP.Error.
    if (sftp.error) notices.push(`Can't read ${displayAs(sftp.dir, sftp.dirShown)}: ${sftp.error}`);
    if (sftp.truncated) notices.push(`Only the first ${sftp.entries.length} entries are shown. Use ls in the terminal to see the others.`);
    if (!sftp.cwdSafe) notices.push('The name of this folder has characters that can\'t be shown: use the terminal.');
    this.fmNotice.textContent = notices.join(' ');
    this.fmNotice.hidden = !notices.length;
    this.renderFiles();
  }

  updatePath(sftp) {
    // A path button that had the focus is replaced: the files get it, as
    // when a button is disabled, see syncSelection.
    const hadFocus = this.fmPath.contains(document.activeElement);
    clear(this.fmPath);
    if (hadFocus) this.focusFiles();
    if (!sftp.cwdSafe) {
      this.fmPath.appendChild(h('span', { class: 'current' }, displayAs(sftp.cwd, sftp.cwdShown)));
      return;
    }
    const parts = pathParts(sftp.cwd);
    parts.forEach((part, i) => {
      if (i > 1) this.fmPath.appendChild(h('span', { class: 'sep' }, '/'));
      if (i === parts.length - 1) {
        this.fmPath.appendChild(h('span', { class: 'current', 'aria-current': 'location' }, displayName(part.label)));
      } else {
        this.fmPath.appendChild(h('button', {
          type: 'button',
          class: 'fcmd crumb',
          disabled: !this.sftpReady(),
          onclick: () => this.runSFTP(['cd', part.path]),
        }, displayName(part.label)));
      }
    });
  }

  // renderFiles shows the entries of the directory, sorted, with the
  // selection, and keeps the focus on the same entry.
  renderFiles() {
    const sftp = this.state?.sftp;
    if (!sftp) return;
    // The focus stays on the same entry, on its row or its checkbox, or
    // in the panel.
    const active = document.activeElement;
    const hadFocus = this.fmBody.contains(active);
    const focusedRow = hadFocus ? active.closest('tr') : null;
    const focused = focusedRow?.entry?.name;
    const onCheck = hadFocus && active === focusedRow?.check;
    const { key, desc } = this.fmSort;
    const value = e => (key === 'size' ? e.size : key === 'mtime' ? e.mtime : 0);
    const entries = [...sftp.entries].sort((a, b) => {
      // The directories first, in any order.
      const d = isDirEntry(b) - isDirEntry(a);
      if (d) return d;
      let c = value(a) - value(b);
      if (!c) c = a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
      return desc ? -c : c;
    });
    for (const b of this.fmTable.querySelectorAll('button.sort')) {
      b.classList.toggle('sorted', b.dataset.key === key);
      b.classList.toggle('desc', b.dataset.key === key && desc);
    }
    const safe = new Set(entries.filter(e => e.safe).map(e => e.name));
    for (const n of [...this.fmSelected]) {
      if (!safe.has(n)) this.fmSelected.delete(n);
    }
    clear(this.fmBody);
    this.fmBody.classList.toggle('stale', !!sftp.loading || sftp.dir !== sftp.cwd);
    if (!entries.length && !sftp.loading && !sftp.error && sftp.dir === sftp.cwd) {
      this.fmBody.appendChild(h('tr', { class: 'empty' }, h('td', { colSpan: 5 }, 'Empty folder')));
    }
    for (const e of entries) {
      this.fmBody.appendChild(this.fileRow(e));
    }
    this.syncSelection();
    if (hadFocus) {
      const rows = [...this.fmBody.rows].filter(r => r.entry);
      const row = rows.find(r => r.entry.name === focused) || rows[0];
      if (!row) {
        // E.g. the folder is empty now.
        this.closeButton.focus();
      } else if (onCheck && !row.check.disabled) {
        row.check.focus();
      } else {
        row.focus();
      }
    }
  }

  fileRow(e) {
    const name = displayAs(e.name, e.shown);
    const check = h('input', {
      type: 'checkbox',
      'aria-label': 'Select ' + name,
      disabled: !e.safe,
      onclick: ev => ev.stopPropagation(),
      onchange: () => {
        if (check.checked) this.fmSelected.add(e.name);
        else this.fmSelected.delete(e.name);
        this.syncSelection();
      },
    });
    const nameCell = h('td', { class: 'name' },
      h('span', { class: 'fname' }, name + (isDirEntry(e) ? '/' : '')),
      // The Go app quotes the target, see GUIFileEntry.Link.
      e.type === 'link' && h('span', { class: 'link' }, ' → ' + (e.link || '(unreadable)')),
      !e.safe && h('span', { class: 'badge unsafe', title: 'This name has characters that can\'t be shown. Use the terminal.' }, 'unsafe name'),
    );
    const tr = h('tr', {
      tabIndex: -1,
      class: 'type-' + e.type,
      // A click only moves the focus: the checkboxes, or Space, select
      // the entries.
      onclick: ev => ev.currentTarget.focus(),
      ondblclick: () => this.openFile(e),
    },
      h('td', { class: 'check' }, check),
      nameCell,
      h('td', { class: 'size' }, isDirEntry(e) ? '' : formatSize(e.size)),
      h('td', { class: 'mtime' }, formatTime(e.mtime)),
      h('td', { class: 'mode' }, displayText(e.mode)),
    );
    tr.entry = e;
    tr.check = check;
    return tr;
  }

  // entriesUsable returns whether the panel can act on the entries that it
  // shows: they are the entries of the current directory, which has a safe
  // name. After a cd, the state has the new directory before its entries,
  // and the entries are those of the previous one until they are read: their
  // paths aren't in the current directory.
  entriesUsable() {
    const sftp = this.state?.sftp;
    return this.cwdUsable() && sftp.dir === sftp.cwd;
  }

  // selectedFiles returns the selected entries, in the order shown.
  selectedFiles() {
    if (!this.entriesUsable()) return [];
    return [...this.fmBody.rows].map(r => r.entry).filter(e => e?.safe && this.fmSelected.has(e.name));
  }

  // syncSelection shows the selection, and enables the actions that apply
  // to it.
  syncSelection() {
    const sftp = this.state?.sftp;
    if (!sftp) return;
    for (const row of this.fmBody.rows) {
      if (!row.entry) continue;
      row.check.checked = this.fmSelected.has(row.entry.name);
      row.classList.toggle('selected', row.check.checked);
    }
    const ready = this.sftpReady();
    // A button that is disabled loses the focus, e.g. while its command
    // runs: the files get it, instead of the page.
    const active = document.activeElement;
    // New folder and Upload are in the current directory, the others are
    // about the entries.
    const ok = ready && this.cwdUsable();
    const usable = this.entriesUsable();
    const sel = this.selectedFiles();
    const selectable = sftp.entries.filter(e => e.safe).length;
    this.fmUp.disabled = this.fmHome.disabled = this.fmRefresh.disabled = !ready;
    this.fmNewFolder.disabled = this.fmUpload.disabled = !ok;
    this.fmView.disabled = !ok || sel.length !== 1 || !isFileEntry(sel[0]);
    this.fmDownload.disabled = !ok || !sel.length || !sel.every(isFileEntry);
    this.fmRename.disabled = !ok || sel.length !== 1;
    this.fmDelete.disabled = !ok || !sel.length;
    // chmod changes the target of a link, whose mode isn't in the listing.
    this.fmChmod.disabled = !ok || !sel.length || sel.some(e => e.type === 'link');
    this.fmSelectAll.disabled = !ok || !usable || !selectable;
    this.fmSelectAll.checked = selectable > 0 && sel.length === selectable;
    this.fmSelectAll.indeterminate = sel.length > 0 && sel.length < selectable;
    for (const row of this.fmBody.rows) {
      if (row.check) row.check.disabled = !row.entry.safe || !usable;
    }
    if (active?.disabled && this.filesView.contains(active)) this.focusFiles();
  }

  // focusFiles gives the focus to the selected entry, or the first one.
  focusFiles() {
    const rows = [...this.fmBody.rows].filter(r => r.entry);
    (rows.find(r => this.fmSelected.has(r.entry.name)) || rows[0] || this.closeButton).focus();
  }

  // openFile opens a directory, or shows a file with the view command.
  // Files are only downloaded on request.
  openFile(e) {
    const sftp = this.state?.sftp;
    if (!this.sftpReady() || !this.entriesUsable() || !e.safe) return;
    if (isDirEntry(e)) {
      this.runSFTP(['cd', joinPath(sftp.dir, e.name)]);
    } else if (isFileEntry(e)) {
      this.runSFTP(['view', joinPath(sftp.dir, e.name)]);
    }
  }

  filesKey(ev) {
    // E.g. CTRL-Backspace, which isn't Backspace.
    if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.shiftKey) return;
    const rows = [...this.fmBody.rows].filter(r => r.entry);
    // The focus is on a row, or on the checkbox of a row.
    const row = document.activeElement?.closest?.('tr');
    const i = rows.indexOf(row);
    switch (ev.key) {
      case 'ArrowDown':
        rows[Math.min(i + 1, rows.length - 1)]?.focus();
        break;
      case 'ArrowUp':
        rows[Math.max(i - 1, 0)]?.focus();
        break;
      case 'Enter':
        if (i >= 0) this.openFile(row.entry);
        break;
      case ' ':
        // The checkbox toggles itself.
        if (document.activeElement === row?.check) return;
        if (i >= 0 && !row.check.disabled) row.check.click();
        break;
      case 'Backspace':
        if (this.sftpReady()) this.runSFTP(['cd', '..']);
        break;
      case 'Delete':
        if (!this.fmDelete.disabled) this.deleteFiles();
        break;
      case 'F2':
        if (!this.fmRename.disabled) this.rename();
        break;
      default:
        return;
    }
    ev.preventDefault();
  }

  // paths returns the absolute paths of the entries, in the directory that
  // they were read from.
  // paths returns the paths of the entries of the directory dir.
  paths(dir, entries) {
    return entries.map(e => joinPath(dir, e.name));
  }

  // where returns where a command is prepared, e.g. before a dialog: see
  // runSFTP.
  where() {
    const sftp = this.state?.sftp;
    return { screen: this.screen, session: sftp?.session, cwd: sftp?.cwd };
  }

  // cwdUsable returns whether commands can be built from the current
  // directory, see GUISFTP.CwdSafe.
  cwdUsable() {
    return !!this.state?.sftp?.cwdSafe;
  }

  async newFolder() {
    if (!this.cwdUsable()) return;
    const where = this.where();
    const cwd = where.cwd;
    const v = await formDialog({
      title: 'New folder',
      theme: this.theme,
      submit: 'Create',
      // The name is used as is, like Rename's: spaces are part of names.
      fields: [{ name: 'name', label: 'Name', required: true, raw: true }],
    });
    if (!v) return;
    const err = nameError(v.name);
    if (err) {
      this.setStatus(err, 'error');
      return;
    }
    this.runSFTP(['mkdir', joinPath(cwd, v.name)], where);
  }

  upload() {
    if (!this.cwdUsable()) return;
    this.runSFTP(['put', this.state.sftp.cwd]);
  }

  viewFile() {
    const [e] = this.selectedFiles();
    if (e && isFileEntry(e)) this.openFile(e);
  }

  download() {
    const sel = this.selectedFiles().filter(isFileEntry);
    if (sel.length) this.runSFTPAll(['get'], this.paths(this.state.sftp.dir, sel), this.where());
  }

  async rename() {
    const [e] = this.selectedFiles();
    if (!e) return;
    // The directory of the entry, while the dialog is open.
    const dir = this.state.sftp.dir;
    const where = this.where();
    const v = await formDialog({
      title: 'Rename ' + displayName(e.name),
      theme: this.theme,
      submit: 'Rename',
      // The name is used as is: e.g. "notes.txt " isn't "notes.txt".
      fields: [{ name: 'name', label: 'New name', required: true, raw: true, value: e.name }],
    });
    if (!v || v.name === e.name) return;
    const err = nameError(v.name);
    if (err) {
      this.setStatus(err, 'error');
      return;
    }
    // -T: never move into a directory with the new name. -n: never replace
    // an existing file.
    this.runSFTP(['mv', '-T', '-n', joinPath(dir, e.name), joinPath(dir, v.name)], where);
  }

  async deleteFiles() {
    const sel = this.selectedFiles();
    if (!sel.length) return;
    const dir = this.state.sftp.dir;
    const where = this.where();
    const dirs = sel.filter(e => e.type === 'dir');
    // One name per line: displayName doesn't quote commas, e.g. "a, b"
    // and "c" would look like "a" and "b, c".
    const names = sel.map(e => displayName(e.name) + (e.type === 'dir' ? '/' : '')).join('\n');
    const fields = sel.length === 1
      ? [{ type: 'message', text: `Delete ${names} from ${displayName(dir)}?` }]
      : [
        { type: 'message', text: `Delete these ${sel.length} items from ${displayName(dir)}?` },
        { type: 'message', text: names },
      ];
    if (dirs.length) {
      fields.push({ name: 'recursive', type: 'checkbox', label: 'Also delete everything in the folders' });
    }
    const v = await formDialog({ title: 'Delete', theme: this.theme, submit: 'Delete', danger: true, fields });
    if (!v) return;
    // Without -R, rm deletes files, links, and empty directories.
    const others = sel.filter(e => e.type !== 'dir');
    if (v.recursive) {
      // A second, explicit confirmation. rm -R doesn't follow links: it
      // deletes the links themselves. Only the folders that it names are
      // deleted with -R: another item may have become a folder since.
      const folders = dirs.map(e => displayName(e.name) + '/').join('\n');
      const sure = await confirmDialog('Delete folders and their contents',
        dirs.length === 1
          ? `Delete ${folders} and everything in it? This can't be undone.`
          : `Delete these ${dirs.length} folders and everything in them? This can't be undone.\n${folders}`,
        'Delete everything', this.theme);
      if (!sure || !this.canRun(where)) return;
      // One batch: the panel stays busy between the two.
      this.batch(where, async () => {
        if (!await this.runBatches(['rm', '-R'], this.paths(dir, dirs), where)) return;
        if (!others.length) return;
        if (!await this.waitReady(where.screen)) {
          this.stopped(where);
          return;
        }
        await this.runBatches(['rm'], this.paths(dir, others), where);
      });
      return;
    }
    this.runSFTPAll(['rm'], this.paths(dir, sel), where);
  }

  // chmod changes the permissions of the selected items. A box is checked
  // when they all have the bit, and mixed when only some do. Only the boxes
  // that the user changed are changed, on each item: the command's mode is
  // symbolic, e.g. g+w,o-r, and keeps the other bits, setuid, setgid, and
  // sticky included. Links are refused: chmod changes their target, whose
  // mode the listing doesn't have.
  async chmod() {
    const sel = this.selectedFiles();
    if (!sel.length || sel.some(e => e.type === 'link')) return;
    const dir = this.state.sftp.dir;
    const where = this.where();
    const fields = permBits.map(([name, label, bit]) => {
      const n = sel.filter(e => e.perm & bit).length;
      return { name, label, type: 'checkbox', value: n === sel.length ? true : n ? null : false };
    });
    const v = await formDialog({
      title: sel.length === 1 ? 'Permissions of ' + displayName(sel[0].name) : `Permissions of ${sel.length} items`,
      theme: this.theme,
      submit: 'Change',
      fields,
    });
    if (!v) return;
    let set = 0, clear = 0;
    permBits.forEach(([name, , bit], i) => {
      if (v[name] === null || v[name] === fields[i].value) return;
      if (v[name]) set |= bit; else clear |= bit;
    });
    const mode = [['u', 6], ['g', 3], ['o', 0]].map(([who, shift]) => {
      const perms = bits => [...'rwx'].filter((_, i) => bits & (4 >> i) << shift).join('');
      const add = perms(set), remove = perms(clear);
      return add || remove ? who + (add && '+' + add) + (remove && '-' + remove) : '';
    }).filter(Boolean).join(',');
    // The items that the listing says change.
    const changed = sel.filter(e => ((e.perm & ~clear) | set) !== e.perm);
    if (mode && changed.length) this.runSFTPAll(['chmod', mode], this.paths(dir, changed), where);
  }

  updateConnect(state) {
    const hosts = new Set([...state.endpoints.map(e => e.name), ...state.hosts.map(h => h.name)]);
    clear(this.hostsDatalist);
    append(this.hostsDatalist, [...hosts].sort().map(n => h('option', { value: n })));
    clear(this.jumpDatalist);
    append(this.jumpDatalist, [h('option', { value: 'none' }), ...state.endpoints.map(e => h('option', { value: e.name }))]);
    this.connectJump.placeholder = state.jumpHosts || 'none';

    const selected = this.connectIdentity.value;
    clear(this.connectIdentity);
    this.connectIdentity.appendChild(h('option', { value: '' }, 'Automatic'));
    for (const k of state.keys) {
      this.connectIdentity.appendChild(h('option', { value: k.name }, k.name));
    }
    if (state.keys.some(k => k.name === selected)) {
      this.connectIdentity.value = selected;
    }
  }

  // item returns a list item with a name, details, badges, and a menu of
  // actions. Each action is [label, function], and is skipped if null.
  item(name, details, badges, actions) {
    const main = h('div', { class: 'item-main' },
      h('span', { class: 'name' }, name),
      badges.filter(b => b).map(b => h('span', { class: 'badge' }, b)),
      details.filter(d => d).map(d => h('div', { class: 'detail' }, d)),
    );
    const li = h('li', {}, main);
    actions = actions.filter(a => a);
    if (actions.length) li.appendChild(menuButton('Actions for ' + name, actions, !this.state.ready));
    return li;
  }

  emptyItem(text) {
    return h('li', { class: 'empty' }, text);
  }

  updateKeys(state) {
    clear(this.keysList);
    if (!state.keys.length) {
      this.keysList.appendChild(this.emptyItem('No keys'));
    }
    for (const k of state.keys) {
      this.keysList.appendChild(this.item(k.name, [`${k.type} ${k.fingerprint}`, k.provider && 'Identity provider: ' + k.provider], [
        k.inAgent && 'agent',
        k.certificate && 'cert',
        k.webauthn && 'security key',
      ], [
        ['Show', () => this.run(args(['keys', 'show'], k.name))],
        k.publicKey && ['Copy public key', () => this.copy(k.publicKey, `the public key of ${k.name}`)],
        k.authorityKey && [k.provider ? 'Copy IdP public key' : 'Copy CA public key',
          () => this.copy(k.authorityKey, `the public key of the authority of ${k.name}`)],
        k.certAuthority && ['Copy cert-authority line',
          () => this.copy(k.certAuthority, `the cert-authority line of the authority of ${k.name}`)],
        k.inAgent
          ? ['Remove from agent', () => this.run(args(['agent', 'remove'], k.name))]
          : ['Add to agent', () => this.run(args(['agent', 'add'], k.name))],
        ['Export public key', () => this.run(args(['keys', 'export'], k.name))],
        ['Export private key', () => this.run(args(['keys', 'export', '--private'], k.name))],
        ['Change passphrase', () => this.run(args(['keys', 'change-pass'], k.name))],
        !k.provider && ['Import certificate', () => this.run(args(['keys', 'import-cert'], k.name))],
        ['Delete', () => this.run(args(['keys', 'delete'], k.name))],
      ]));
    }
  }

  async generateKey() {
    // The dialog may close after the user switched to another tab.
    const screen = this.screen;
    const bits = {
      ecdsa: [['256', '256'], ['384', '384'], ['521', '521']],
      ecdsaSK: [['256', '256'], ['384', '384']],
      rsa: [['2048', '2048'], ['3072', '3072'], ['4096', '4096']],
    };
    const v = await formDialog({
      title: 'Generate a new key',
      theme: this.theme,
      submit: 'Generate',
      fields: [
        { name: 'name', label: 'Name', required: true },
        {
          name: 'type', label: 'Type', type: 'select', value: 'ed25519', options: [
            ['ed25519', 'ed25519'],
            ['ecdsa', 'ecdsa'],
            ['rsa', 'rsa'],
            ['ecdsa-sk', 'ecdsa-sk (security key or passkey)'],
            ['mldsa44-ed25519', 'mldsa44-ed25519'],
          ],
        },
        { name: 'ecdsaBits', label: 'Bits', type: 'select', value: '384', options: bits.ecdsa, visible: v => v.type === 'ecdsa' },
        { name: 'ecdsaSKBits', label: 'Bits', type: 'select', value: '256', options: bits.ecdsaSK, visible: v => v.type === 'ecdsa-sk' },
        { name: 'rsaBits', label: 'Bits', type: 'select', value: '3072', options: bits.rsa, visible: v => v.type === 'rsa' },
        { name: 'resident', label: 'Discoverable (resident) key', type: 'checkbox', visible: v => v.type === 'ecdsa-sk' },
        { name: 'idp', label: 'Identity provider URL (optional)', placeholder: 'https://…', value: this.state?.idp },
        { type: 'message', text: 'You will be asked for a passphrase next.' },
      ],
    });
    if (!v) return;
    const argv = ['keys', 'generate', '--type=' + v.type];
    if (v.type === 'ecdsa') argv.push('--bits=' + v.ecdsaBits);
    if (v.type === 'ecdsa-sk') argv.push('--bits=' + v.ecdsaSKBits);
    if (v.type === 'rsa') argv.push('--bits=' + v.rsaBits);
    if (v.type === 'ecdsa-sk' && v.resident) argv.push('--resident');
    argv.push(...this.idpFlag(v.idp));
    args(argv, v.name);
    this.run(argv, screen);
  }

  // idpFlag returns the --idp flag of a new key with the identity provider
  // of a dialog, which starts with the default. When the user clears it,
  // the key has none.
  idpFlag(idp) {
    idp = (idp || '').trim();
    if (idp) return ['--idp=' + idp];
    return this.state?.idp ? ['--idp=none'] : [];
  }

  async importKey() {
    // The dialog may close after the user switched to another tab.
    const screen = this.screen;
    const v = await formDialog({
      title: 'Import a key',
      theme: this.theme,
      submit: 'Choose file…',
      fields: [
        { name: 'name', label: 'Name', required: true },
        { type: 'message', text: 'The private key file is selected next.' },
      ],
    });
    if (v) this.run(args(['keys', 'import'], v.name), screen);
  }

  async discoverKey() {
    // The dialog may close after the user switched to another tab.
    const screen = this.screen;
    const v = await formDialog({
      title: 'Discover a key on a security key',
      theme: this.theme,
      submit: 'Discover',
      fields: [
        { name: 'name', label: 'Name (optional)' },
        { name: 'idp', label: 'Identity provider URL (optional)', placeholder: 'https://…', value: this.state?.idp },
      ],
    });
    if (!v) return;
    const argv = ['keys', 'discover', ...this.idpFlag(v.idp)];
    if (v.name) args(argv, v.name);
    this.run(argv, screen);
  }

  updateAgent(state) {
    const agent = state.agent;
    clear(this.agentList);
    if (agent.locked) {
      this.agentList.appendChild(this.emptyItem('The agent is locked'));
    } else if (!agent.keys.length) {
      this.agentList.appendChild(this.emptyItem('No keys in the agent'));
    }
    for (const k of agent.keys) {
      this.agentList.appendChild(this.item(k.name, [`${k.type} ${k.fingerprint}`], [], [
        ['Remove', async () => {
          const screen = this.screen;
          if (await confirmDialog('Remove from the agent', `Remove ${k.name} from the SSH agent?`, 'Remove', this.theme)) {
            this.run(args(['agent', 'remove'], k.name), screen);
          }
        }],
      ]));
    }
    this.lockButton.hidden = agent.locked;
    this.unlockButton.hidden = !agent.locked;
    this.removeAllButton.hidden = agent.locked || !agent.keys.length;
    this.addToAgentButton.hidden = agent.locked || !state.keys.some(k => !k.inAgent);
  }

  async addToAgent() {
    // The dialog may close after the user switched to another tab.
    const screen = this.screen;
    const keys = (this.state?.keys || []).filter(k => !k.inAgent);
    const v = await formDialog({
      title: 'Add a key to the agent',
      theme: this.theme,
      submit: 'Add',
      fields: [{ name: 'name', label: 'Key', type: 'select', options: keys.map(k => [k.name, k.name]) }],
    });
    if (v) this.run(args(['agent', 'add'], v.name), screen);
  }

  updateEndpoints(state) {
    clear(this.endpointsList);
    if (!state.endpoints.length) {
      this.endpointsList.appendChild(this.emptyItem('No endpoints'));
    }
    for (const ep of state.endpoints) {
      this.endpointsList.appendChild(this.item(ep.name, [ep.url, ep.hostname && 'Hostname: ' + ep.hostname], [], [
        ['Connect…', () => this.prefillConnect(ep.name)],
        ['Delete', async () => {
          const screen = this.screen;
          if (await confirmDialog('Delete endpoint', `Delete endpoint ${ep.name}?`, 'Delete', this.theme)) {
            this.run(args(['ep', 'delete'], ep.name), screen);
          }
        }],
      ]));
    }
  }

  prefillConnect(host) {
    this.connectHost.value = host;
    this.connectSection.open = true;
    this.connectSection.scrollIntoView({ block: 'nearest' });
    (this.connectUser.value ? this.connectHost : this.connectUser).focus();
  }

  async addEndpoint() {
    // The dialog may close after the user switched to another tab.
    const screen = this.screen;
    const v = await formDialog({
      title: 'Add an endpoint',
      theme: this.theme,
      submit: 'Add',
      fields: [
        { name: 'name', label: 'Name', required: true },
        { name: 'url', label: 'WebSocket URL', required: true, placeholder: 'wss://ssh.example.com/myserver' },
        { name: 'hostname', label: 'Hostname (optional)', help: 'The name in the server\'s host certificate, if it differs from the name.' },
      ],
    });
    if (!v) return;
    const argv = ['ep', 'add'];
    if (v.hostname) argv.push('--hostname=' + v.hostname);
    args(argv, v.name, v.url);
    this.run(argv, screen);
  }

  updateHosts(state) {
    clear(this.hostsList);
    if (!state.hosts.length) {
      this.hostsList.appendChild(this.emptyItem('No known hosts'));
    }
    for (const host of state.hosts) {
      const several = host.keys.length > 1;
      const hostKeys = `the host ${several ? 'keys' : 'key'} of ${host.name}`;
      this.hostsList.appendChild(this.item(host.name, host.keys.map(k => `${k.type} ${k.fingerprint}`), [], [
        ['Connect…', () => this.prefillConnect(host.name)],
        host.keys.length && [several ? 'Copy public keys' : 'Copy public key',
          () => this.copy(host.keys.map(k => k.publicKey).join('\n'), hostKeys)],
        ['Delete', async () => {
          const screen = this.screen;
          if (await confirmDialog('Delete known host', `Delete ${hostKeys}?`, 'Delete', this.theme)) {
            this.run(args(['hosts', 'delete'], host.name), screen);
          }
        }],
      ]));
    }
  }

  updateAuthorities(state) {
    clear(this.authoritiesList);
    if (!state.authorities.length) {
      this.authoritiesList.appendChild(this.emptyItem('No certificate authorities'));
    }
    for (const ca of state.authorities) {
      this.authoritiesList.appendChild(this.item(ca.name, [ca.fingerprint, 'Hostnames: ' + (ca.hostnames.join(', ') || 'none')], [], [
        ca.publicKey && ['Copy public key', () => this.copy(ca.publicKey, `the public key of ${ca.name}`)],
        ['Add hostnames…', () => this.addAuthorityHostnames(ca)],
        ca.hostnames.length && ['Remove a hostname…', () => this.removeAuthorityHostname(ca)],
        ['Delete', () => this.run(args(['ca', 'delete'], ca.name))],
      ]));
    }
  }

  async importAuthority() {
    // The dialog may close after the user switched to another tab.
    const screen = this.screen;
    const v = await formDialog({
      title: 'Import a certificate authority',
      theme: this.theme,
      submit: 'Choose file…',
      fields: [
        { name: 'name', label: 'Name', required: true },
        { name: 'hostnames', label: 'Hostnames', placeholder: '*.example.com', help: 'Separated by spaces. Wildcards are allowed.' },
        { type: 'message', text: 'The public key file of the authority is selected next.' },
      ],
    });
    if (v) this.run(args(['ca', 'import'], v.name, ...splitWords(v.hostnames)), screen);
  }

  async addAuthorityHostnames(ca) {
    // The dialog may close after the user switched to another tab.
    const screen = this.screen;
    const v = await formDialog({
      title: `Add hostnames to ${ca.name}`,
      theme: this.theme,
      submit: 'Add',
      fields: [
        { name: 'hostnames', label: 'Hostnames', required: true, placeholder: '*.example.com', help: 'Separated by spaces. Wildcards are allowed.' },
      ],
    });
    const hostnames = v ? splitWords(v.hostnames) : [];
    if (hostnames.length) this.run(args(['ca', 'add-hostname'], ca.name, ...hostnames), screen);
  }

  async removeAuthorityHostname(ca) {
    // The dialog may close after the user switched to another tab.
    const screen = this.screen;
    const v = await formDialog({
      title: `Remove a hostname from ${ca.name}`,
      theme: this.theme,
      submit: 'Remove',
      danger: true,
      fields: [{ name: 'hostname', label: 'Hostname', type: 'select', options: ca.hostnames.map(n => [n, n]) }],
    });
    if (v) this.run(args(['ca', 'remove-hostname'], ca.name, v.hostname), screen);
  }
}
