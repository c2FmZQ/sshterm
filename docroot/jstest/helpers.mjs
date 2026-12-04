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

// Helpers for the tests of the command panel.

import { GuiPanel } from '../gui.mjs';
import { assert, waitFor } from './runner.mjs';

// openDialog waits for the open dialog, and returns it.
export function openDialog(what = 'a dialog') {
  return waitFor(() => document.querySelector('dialog.sshterm-gui-dialog[open]'), what);
}

// dialogClosed waits until no dialog is left: the dialogs are removed when
// they close.
export function dialogClosed() {
  return waitFor(() => !document.querySelector('dialog.sshterm-gui-dialog'), 'the dialog is removed');
}

// setupPanel returns a panel that controls a tab with a fake app, whose state
// is st, and that is open if open is set. docks has what the panel passed to
// onDock.
export function setupPanel(t, st, { open = false } = {}) {
  const panel = new GuiPanel();
  document.body.append(panel.toggleButton, panel.element);
  const docks = [];
  panel.onDock = d => docks.push(d);
  const app = new FakeApp();
  const screen = { app, term: fakeTerm(), state: st };
  panel.setScreen(screen);
  if (open) panel.setOpen(true);
  t.cleanup(() => {
    closeDialogs();
    panel.element.remove();
    panel.toggleButton.remove();
  });
  return {
    panel,
    app,
    screen,
    docks,
    setState(s) {
      screen.state = s;
      panel.setScreen(screen);
    },
  };
}

// status returns the status line of the panel.
export function status(panel) {
  return panel.element.querySelector('.status');
}

// noDialog asserts that no dialog is open.
export function noDialog() {
  assert.equal(document.querySelector('dialog.sshterm-gui-dialog'), null, 'a dialog is open');
}

// closeDialogs closes the dialogs that a failed test left open.
export function closeDialogs() {
  for (const d of document.querySelectorAll('dialog.sshterm-gui-dialog')) {
    d.close('cancel');
  }
}

export function title(dialog) {
  return dialog.querySelector('h2').textContent;
}

export function input(dialog, name) {
  const e = dialog.querySelector(`[name="${name}"]`);
  assert.ok(e, `no field ${name}`);
  return e;
}

// fill sets the value of a field, like the user would.
export function fill(dialog, name, value) {
  const e = input(dialog, name);
  if (e.type === 'checkbox') {
    // As a click does.
    e.indeterminate = false;
    e.checked = value;
  } else {
    e.value = value;
  }
  e.dispatchEvent(new Event('input', { bubbles: true }));
  e.dispatchEvent(new Event('change', { bubbles: true }));
}

export function buttons(dialog) {
  return [...dialog.querySelectorAll('button')];
}

export function button(root, label) {
  const b = [...root.querySelectorAll('button')].find(b => b.textContent === label);
  assert.ok(b, `no button ${label}`);
  return b;
}

// submit clicks the primary button of the dialog.
export function submit(dialog) {
  dialog.querySelector('button.primary').click();
}

// cancel clicks the cancel button of the form dialog.
export function cancel(dialog) {
  dialog.querySelector('button[value="cancel"]').click();
}

export function messages(dialog) {
  return [...dialog.querySelectorAll('.message')].map(e => e.textContent);
}

// FakeApp is the part of the app that the panel uses. exec records the
// commands, and returns the result of this.result(argv), a Promise.
export class FakeApp {
  constructor() {
    this.calls = [];
    this.prompts = [];
    // shown records the calls to setFilesShown.
    this.shown = [];
    this.result = () => Promise.resolve();
  }

  setFilesShown(shown) {
    this.shown.push(shown);
  }

  // setFilesWidth records the widths to save in this.widths.
  setFilesWidth(width) {
    (this.widths ??= []).push(width);
  }

  // exec records argv, the prompt where it runs: undefined for the main
  // prompt, or 'sftp', and where, the session and directory of an sftp
  // command, in this.wheres.
  exec(argv, prompt, where) {
    this.calls.push(argv);
    this.prompts.push(prompt);
    (this.wheres ??= []).push(where);
    return this.result(argv);
  }

  // next waits for the next command, and returns it.
  async next() {
    const n = this.calls.length;
    await waitFor(() => this.calls.length > n, 'a command');
    return this.calls[n];
  }
}

// fakeTerm records the calls to focus.
export function fakeTerm() {
  return { focused: 0, focus() { this.focused++; } };
}

// state returns a state like the one that the app reports, with overrides.
export function state(overrides = {}) {
  return {
    gui: true,
    ready: true,
    version: 'v1.2.3',
    maxLineLength: 4096,
    persist: false,
    persistLocked: false,
    theme: 'dark',
    shortcuts: true,
    jumpHosts: '',
    idp: '',
    keys: [],
    endpoints: [],
    hosts: [],
    authorities: [],
    agent: { locked: false, keys: [] },
    ...overrides,
  };
}

// notRunError returns an error like the one that exec rejects with when the
// command didn't run.
export function notRunError(message) {
  const e = new Error(message);
  e.notRun = true;
  return e;
}

// texts returns the text of the elements that match selector in root.
export function texts(root, selector) {
  return [...root.querySelectorAll(selector)].map(e => e.textContent);
}
