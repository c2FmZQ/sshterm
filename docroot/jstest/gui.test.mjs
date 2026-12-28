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

// The tests of gui.mjs, with a fake app.

import { GuiPanel, formDialog, choiceDialog } from '../gui.mjs';
import { test, assert, waitFor, sleep } from './runner.mjs';
import {
  FakeApp, button, buttons, cancel, closeDialogs, fakeTerm, fill, input, messages,
  noDialog, notRunError, openDialog, setupPanel, state, status, submit, texts, title,
} from './helpers.mjs';

// setup returns a panel that controls a tab with a fake app.
function setup(t, st = state()) {
  return setupPanel(t, st);
}

function section(panel, name) {
  const d = [...panel.element.querySelectorAll('details')].find(d => d.querySelector('summary').textContent === name);
  assert.ok(d, `no section ${name}`);
  return d;
}

function items(panel, name) {
  return [...section(panel, name).querySelectorAll('ul.items > li')];
}

function item(panel, sectionName, name) {
  const li = items(panel, sectionName).find(li => li.querySelector('.name')?.textContent === name);
  assert.ok(li, `no item ${name} in ${sectionName}`);
  return li;
}

function menuLabels(li) {
  return [...li.querySelectorAll('.menu-list [role=menuitem]')].map(o => o.textContent);
}

// choose chooses an action in the menu of an item: it opens the menu, and
// clicks the action.
function choose(panel, sectionName, name, action) {
  const li = item(panel, sectionName, name);
  const button = li.querySelector('button.menu');
  button.click();
  const list = li.querySelector('.menu-list');
  assert.equal(list.hidden, false, 'the menu is open');
  const opt = [...list.querySelectorAll('[role=menuitem]')].find(o => o.textContent === action);
  assert.ok(opt, `no action ${action} for ${name}`);
  opt.click();
  assert.equal(list.hidden, true, 'the menu is closed');
}

// field returns the input of a section that has the label.
function field(panel, sectionName, label) {
  const l = [...section(panel, sectionName).querySelectorAll('label')].find(l => l.textContent === label);
  assert.ok(l, `no field ${label}`);
  return document.getElementById(l.htmlFor);
}

function isOpen(panel) {
  return !panel.element.hidden;
}

// The state of a tab with some of everything.
function fullState(overrides = {}) {
  return state({
    keys: [
      {
        name: 'k1', type: 'ssh-ed25519', fingerprint: 'SHA256:aaa', certificate: true, inAgent: true,
        publicKey: 'ssh-ed25519 AAAAk1 k1', authorityKey: 'ssh-ed25519 AAAAca', certAuthority: 'cert-authority,principals="alice" ssh-ed25519 AAAAca',
      },
      { name: 'k2', type: 'sk-ecdsa-sha2-nistp256@openssh.com', fingerprint: 'SHA256:bbb', provider: 'https://idp.example.com', webauthn: true },
    ],
    endpoints: [
      { name: 'ep1', url: 'wss://ssh.example.com/ep1', hostname: 'real.example.com' },
      { name: 'ep2', url: './websocket' },
    ],
    hosts: [
      { name: 'ep1', keys: [{ type: 'ssh-ed25519', fingerprint: 'SHA256:hhh', publicKey: 'ssh-ed25519 AAAAhhh ep1' }] },
      { name: 'nokey', keys: [] },
      {
        name: 'other', keys: [
          { type: 'ssh-rsa', fingerprint: 'SHA256:iii', publicKey: 'ssh-rsa AAAAiii other' },
          { type: 'ssh-ed25519', fingerprint: 'SHA256:jjj', publicKey: 'ssh-ed25519 AAAAjjj other' },
        ],
      },
    ],
    authorities: [
      { name: 'ca1', fingerprint: 'SHA256:ccc', hostnames: ['a.example.com', '*.b.example.com'], publicKey: 'ssh-ed25519 AAAAccc ca1' },
      { name: 'ca2', fingerprint: 'SHA256:ddd', hostnames: [] },
    ],
    agent: { locked: false, keys: [{ name: 'k1', type: 'ssh-ed25519', fingerprint: 'SHA256:aaa' }] },
    ...overrides,
  });
}

// expectRun waits for the command that f starts, and checks it.
async function expectRun(app, f, want) {
  const n = app.calls.length;
  await f();
  await waitFor(() => app.calls.length > n, `command ${want.join(' ')}`);
  assert.deepEqual(app.calls.slice(n), [want]);
}

// --- formDialog ---

test('formDialog returns the values of the fields', async () => {
  const p = formDialog({
    title: 'The title',
    submit: 'Go',
    fields: [
      { type: 'message', text: 'Some text.' },
      { name: 'name', label: 'Name' },
      { name: 'pass', label: 'Passphrase', type: 'password' },
      { name: 'type', label: 'Type', type: 'select', value: 'b', options: [['a', 'A'], ['b', 'B']] },
      { name: 'flag', label: 'Flag', type: 'checkbox' },
      { name: 'other', label: 'Other', value: 'default', help: 'Some help' },
    ],
  });
  const d = await openDialog();
  assert.equal(title(d), 'The title');
  assert.equal(d.getAttribute('aria-label'), 'The title');
  assert.equal(d.dataset.theme, 'dark');
  assert.deepEqual(messages(d), ['Some text.']);
  assert.deepEqual(texts(d, 'label'), ['Name', 'Passphrase', 'Type', 'Flag', 'Other']);
  assert.deepEqual(texts(d, '.help'), ['Some help']);
  for (const l of d.querySelectorAll('label')) {
    assert.ok(document.getElementById(l.htmlFor), `label ${l.textContent} has no input`);
  }
  assert.deepEqual(buttons(d).map(b => b.textContent), ['Cancel', 'Go']);
  assert.equal(input(d, 'type').value, 'b');
  assert.equal(input(d, 'flag').checked, false);
  assert.equal(input(d, 'pass').type, 'password');

  fill(d, 'name', '  my key  ');
  fill(d, 'pass', ' p w ');
  fill(d, 'type', 'a');
  fill(d, 'flag', true);
  submit(d);
  // Text is trimmed, but spaces may be part of a password.
  assert.deepEqual(await p, { name: 'my key', pass: ' p w ', type: 'a', flag: true, other: 'default' });
  noDialog();
});

test('formDialog returns null when canceled', async () => {
  const p = formDialog({ title: 'T', fields: [{ name: 'name', label: 'Name' }] });
  const d = await openDialog();
  fill(d, 'name', 'x');
  cancel(d);
  assert.equal(await p, null);
  noDialog();

  // E.g. with the Escape key.
  const p2 = formDialog({ title: 'T', fields: [{ name: 'name', label: 'Name' }] });
  (await openDialog()).close();
  assert.equal(await p2, null);
});

test('formDialog requires the required fields', async () => {
  const p = formDialog({ title: 'T', fields: [{ name: 'name', label: 'Name', required: true }] });
  const d = await openDialog();
  submit(d);
  await sleep(50);
  assert.ok(d.open, 'the dialog was closed without the required field');
  fill(d, 'name', 'x');
  submit(d);
  assert.deepEqual(await p, { name: 'x' });
});

test('formDialog shows only the visible fields', async () => {
  const p = formDialog({
    title: 'T',
    fields: [
      { name: 'type', label: 'Type', type: 'select', value: 'a', options: [['a', 'A'], ['b', 'B']] },
      { name: 'bits', label: 'Bits', required: true, visible: v => v.type === 'b' },
    ],
  });
  const d = await openDialog();
  const bits = input(d, 'bits');
  assert.ok(bits.closest('.row').hidden, 'bits is shown');
  assert.ok(bits.disabled, 'bits is enabled');
  // A hidden required field doesn't prevent the submission.
  fill(d, 'type', 'b');
  assert.ok(!bits.closest('.row').hidden, 'bits is hidden');
  assert.ok(!bits.disabled, 'bits is disabled');
  fill(d, 'bits', '42');
  fill(d, 'type', 'a');
  submit(d);
  assert.equal((await p).type, 'a');
});

test('formDialog is canceled by its signal', async () => {
  const ac = new AbortController();
  ac.abort();
  assert.equal(await formDialog({ title: 'T', fields: [], signal: ac.signal }), null);
  noDialog();

  const ac2 = new AbortController();
  const p = formDialog({ title: 'T', fields: [{ name: 'name', label: 'Name' }], signal: ac2.signal });
  await openDialog();
  ac2.abort();
  assert.equal(await p, null);
  noDialog();
});

test('formDialog focus, danger, and theme', async () => {
  const p = formDialog({ title: 'T', fields: [{ type: 'message', text: 'Sure?' }], focus: 'cancel', danger: true, theme: 'green' });
  let d = await openDialog();
  assert.equal(document.activeElement, button(d, 'Cancel'), 'focus');
  assert.ok(button(d, 'OK').classList.contains('danger'), 'danger');
  assert.equal(d.dataset.theme, 'green');
  cancel(d);
  await p;

  const p2 = formDialog({ title: 'T', fields: [{ type: 'message', text: 'Sure?' }], focus: 'submit' });
  d = await openDialog();
  assert.equal(document.activeElement, button(d, 'OK'), 'focus');
  assert.ok(!button(d, 'OK').classList.contains('danger'), 'danger');
  submit(d);
  assert.deepEqual(await p2, {});
});

test('formDialog shows text, not HTML', async () => {
  const html = '<img src="x"><b>bold</b>';
  const p = formDialog({
    title: html,
    fields: [{ type: 'message', text: html }, { name: 'n', label: html, help: html, placeholder: html, value: html }],
  });
  const d = await openDialog();
  assert.equal(d.querySelector('img, b'), null, 'HTML was parsed');
  assert.equal(title(d), html);
  assert.deepEqual(messages(d), [html]);
  assert.equal(input(d, 'n').value, html);
  cancel(d);
  await p;
});

// --- choiceDialog ---

test('choiceDialog returns the chosen option', async () => {
  const p = choiceDialog({
    title: 'Choose one',
    message: 'line 1\nline 2',
    options: [{ value: '1', label: 'One' }, { value: '2', label: 'Two' }, { value: '3', label: 'Three' }],
    def: '1',
    theme: 'light',
  });
  const d = await openDialog();
  assert.equal(title(d), 'Choose one');
  assert.equal(d.querySelector('pre.message').textContent, 'line 1\nline 2');
  assert.deepEqual(buttons(d).map(b => b.textContent), ['One', 'Two', 'Three']);
  assert.deepEqual(texts(d, 'button.primary'), ['One']);
  assert.equal(document.activeElement, button(d, 'One'), 'focus');
  assert.equal(d.dataset.theme, 'light');
  button(d, 'Three').click();
  assert.equal(await p, '3');
  noDialog();
});

test('choiceDialog returns null when closed or aborted', async () => {
  const options = [{ value: '1', label: 'One' }];
  const p = choiceDialog({ title: 'T', options, def: '1' });
  (await openDialog()).close();
  assert.equal(await p, null);

  const ac = new AbortController();
  const p2 = choiceDialog({ title: 'T', options, def: '1', signal: ac.signal });
  await openDialog();
  ac.abort();
  assert.equal(await p2, null);
  noDialog();

  ac.abort();
  assert.equal(await choiceDialog({ title: 'T', options, def: '1', signal: ac.signal }), null);
  noDialog();
});

// --- prompt ---

test('prompt asks for text', async t => {
  const { panel } = setup(t, state({ theme: 'light' }));
  const p = panel.prompt({ kind: 'text', message: 'Line 1\nLine 2', question: 'Your name' });
  const d = await openDialog();
  assert.equal(title(d), 'Your name');
  assert.equal(d.dataset.theme, 'light');
  assert.deepEqual(messages(d), ['Line 1\nLine 2']);
  const answer = input(d, 'answer');
  assert.equal(answer.type, 'text');
  assert.equal(answer.getAttribute('aria-label'), 'Your name');
  // The answer is used as is, like one typed in the terminal.
  fill(d, 'answer', ' bob ');
  submit(d);
  assert.equal(await p, ' bob ');

  const p2 = panel.prompt({ kind: 'text', question: '' });
  const d2 = await openDialog();
  assert.equal(title(d2), 'Input');
  assert.deepEqual(messages(d2), []);
  cancel(d2);
  assert.equal(await p2, null);
});

test('prompt asks for a password', async t => {
  const { panel } = setup(t);
  const p = panel.prompt({ kind: 'password', question: 'Enter a passphrase' });
  const d = await openDialog();
  assert.equal(input(d, 'answer').type, 'password');
  fill(d, 'answer', ' s3 cr3t ');
  submit(d);
  assert.equal(await p, ' s3 cr3t ');

  // An empty passphrase is an answer.
  const p2 = panel.prompt({ kind: 'password', question: 'Enter a passphrase' });
  submit(await openDialog());
  assert.equal(await p2, '');

  const p3 = panel.prompt({ kind: 'password', question: 'Enter a passphrase' });
  cancel(await openDialog());
  assert.equal(await p3, null);
});

test('prompt asks for a confirmation', async t => {
  const { panel } = setup(t);
  // The default is no.
  let p = panel.prompt({ kind: 'confirm', message: 'You are about to WIPE the database.', question: 'Continue?', default: 'no' });
  let d = await openDialog();
  assert.equal(title(d), 'Confirm');
  assert.deepEqual(messages(d), ['You are about to WIPE the database.', 'Continue?']);
  assert.deepEqual(buttons(d).map(b => b.textContent), ['No', 'Yes']);
  assert.equal(document.activeElement, button(d, 'No'), 'focus');
  assert.ok(button(d, 'Yes').classList.contains('danger'), 'danger');
  button(d, 'Yes').click();
  assert.equal(await p, 'yes');

  p = panel.prompt({ kind: 'confirm', question: 'Continue?', default: 'no' });
  button(await openDialog(), 'No').click();
  assert.equal(await p, 'no');

  // The default is yes.
  p = panel.prompt({ kind: 'confirm', question: 'Continue?', default: 'yes' });
  d = await openDialog();
  assert.equal(document.activeElement, button(d, 'Yes'), 'focus');
  assert.ok(!button(d, 'Yes').classList.contains('danger'), 'danger');
  d.close();
  assert.equal(await p, 'no');
});

test('prompt asks for a choice', async t => {
  const { panel } = setup(t);
  const req = {
    kind: 'choice',
    message: 'Host key for test-server is not trusted\nssh-ed25519 SHA256:xxx\n\nhost key changed',
    default: '1',
    options: [
      { value: '1', label: 'Abort the connection' },
      { value: '2', label: 'Continue, this time only.' },
      { value: '3', label: 'Continue, and trust this host key in the future.' },
    ],
  };
  const p = panel.prompt(req);
  const d = await openDialog();
  assert.equal(title(d), 'Host key for test-server is not trusted');
  assert.equal(d.querySelector('pre.message').textContent, 'ssh-ed25519 SHA256:xxx\n\nhost key changed');
  assert.deepEqual(texts(d, 'button.primary'), ['Abort the connection']);
  button(d, 'Continue, and trust this host key in the future.').click();
  assert.equal(await p, '3');

  // Canceled with the command.
  const ac = new AbortController();
  const p2 = panel.prompt(req, ac.signal);
  await openDialog();
  ac.abort();
  assert.equal(await p2, null);

  const p3 = panel.prompt({ kind: 'choice', options: [{ value: '1', label: 'One' }] });
  const d3 = await openDialog();
  assert.equal(title(d3), 'Choose');
  assert.equal(d3.querySelector('pre'), null);
  d3.close();
  assert.equal(await p3, null);
});

test('prompt is canceled with the command', async t => {
  const { panel } = setup(t);
  for (const req of [{ kind: 'text', question: 'Q' }, { kind: 'password', question: 'Q' }, { kind: 'confirm', question: 'Q' }]) {
    const ac = new AbortController();
    const p = panel.prompt(req, ac.signal);
    await openDialog();
    ac.abort();
    // A canceled confirmation is a no.
    assert.equal(await p, req.kind === 'confirm' ? 'no' : null, req.kind);
    noDialog();
  }
});

test('prompt of an unknown kind is canceled', async t => {
  const { panel } = setup(t);
  assert.equal(await panel.prompt({ kind: 'something new', question: 'Q' }), null);
  noDialog();
});

// --- visibility ---

test('panel is hidden until the tab reports its state', async t => {
  const panel = new GuiPanel();
  document.body.append(panel.toggleButton, panel.element);
  t.cleanup(() => {
    panel.element.remove();
    panel.toggleButton.remove();
  });
  assert.ok(panel.element.hidden, 'panel');
  assert.ok(panel.toggleButton.hidden, 'toggle');
  panel.setScreen({ app: new FakeApp(), term: fakeTerm() });
  assert.ok(panel.element.hidden, 'panel');
  assert.ok(panel.toggleButton.hidden, 'toggle');
  panel.setScreen(null);
  assert.ok(panel.element.hidden, 'panel');
});

test('panel opens when the user turns it on', async t => {
  const { panel, setState } = setup(t, state({ gui: false }));
  assert.ok(!isOpen(panel), 'open');
  assert.ok(panel.toggleButton.hidden, 'toggle');

  setState(state());
  assert.ok(isOpen(panel), 'open');
  assert.ok(!panel.toggleButton.hidden, 'toggle');
  assert.equal(panel.toggleButton.getAttribute('aria-expanded'), 'true');
  // It has the focus, so that Escape closes it.
  assert.equal(document.activeElement, panel.element.querySelector('button.close'), 'focus');
  panel.element.querySelector('button.close').dispatchEvent(
    new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.ok(!isOpen(panel), 'open after Escape');
  panel.setOpen(true);

  // It stays open.
  setState(state({ ready: false }));
  assert.ok(isOpen(panel), 'open');

  setState(state({ gui: false }));
  assert.ok(!isOpen(panel), 'open');
  assert.ok(panel.toggleButton.hidden, 'toggle');
  assert.equal(panel.toggleButton.getAttribute('aria-expanded'), 'false');
});

test('panel does not open when switching tabs', async t => {
  const { panel } = setup(t, state());
  assert.ok(!isOpen(panel), 'open with gui on at start');

  // A tab where the state arrives after the tab is shown.
  const screen = { app: new FakeApp(), term: fakeTerm() };
  panel.setScreen(screen);
  screen.state = state();
  panel.setScreen(screen);
  assert.ok(!isOpen(panel), 'open when the state arrives');
  assert.ok(!panel.toggleButton.hidden, 'toggle');

  // An open panel stays open on a tab where it is on, and closes on a tab
  // where it is off.
  panel.setOpen(true);
  panel.setScreen({ app: new FakeApp(), term: fakeTerm(), state: state() });
  assert.ok(isOpen(panel), 'open');
  panel.setScreen({ app: new FakeApp(), term: fakeTerm(), state: state({ gui: false }) });
  assert.ok(!isOpen(panel), 'open');
});

test('panel is opened and closed by the user', async t => {
  const { panel, screen } = setup(t);
  panel.toggleButton.click();
  assert.ok(isOpen(panel), 'open');
  assert.equal(document.activeElement, panel.element.querySelector('button.close'), 'focus');

  panel.toggleButton.click();
  assert.ok(!isOpen(panel), 'open');
  assert.equal(screen.term.focused, 1, 'term focus');

  panel.toggleButton.click();
  panel.element.querySelector('button.close').click();
  assert.ok(!isOpen(panel), 'open');
  assert.equal(screen.term.focused, 2, 'term focus');

  panel.toggleButton.click();
  field(panel, 'Connect', 'User').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.ok(!isOpen(panel), 'open');
  assert.equal(screen.term.focused, 3, 'term focus');
});

test('panel is opened by its keyboard shortcut', async t => {
  const { panel, setState } = setup(t);
  // The focus goes to the first field of the connect form, even when the
  // form is collapsed.
  section(panel, 'Connect').open = false;
  panel.openConnect();
  assert.ok(isOpen(panel), 'open');
  assert.ok(section(panel, 'Connect').open, 'the connect form is collapsed');
  assert.equal(document.activeElement, field(panel, 'Connect', 'User'), 'focus');

  // Also when the panel is already open.
  panel.closeButton.focus();
  panel.openConnect();
  assert.ok(isOpen(panel), 'open');
  assert.equal(document.activeElement, field(panel, 'Connect', 'User'), 'focus');

  // Not while the panel is off.
  setState(state({ gui: false }));
  panel.openConnect();
  assert.ok(!isOpen(panel), 'open while off');
});

// --- rendering ---

test('panel shows the keys', async t => {
  const { panel, setState } = setup(t, fullState());
  const k1 = item(panel, 'Keys', 'k1');
  assert.deepEqual(texts(k1, '.badge'), ['agent', 'cert']);
  assert.deepEqual(texts(k1, '.detail'), ['ssh-ed25519 SHA256:aaa']);
  assert.deepEqual(menuLabels(k1), ['Show', 'Copy public key', 'Copy CA public key', 'Copy cert-authority line',
    'Remove from agent', 'Export public key', 'Export private key', 'Change passphrase', 'Import certificate', 'Delete']);
  assert.equal(k1.querySelector('button.menu').getAttribute('aria-label'), 'Actions for k1');

  const k2 = item(panel, 'Keys', 'k2');
  assert.deepEqual(texts(k2, '.badge'), ['security key']);
  assert.deepEqual(texts(k2, '.detail'), ['sk-ecdsa-sha2-nistp256@openssh.com SHA256:bbb', 'Identity provider: https://idp.example.com']);
  // The certificates of keys with an identity provider come from the provider.
  assert.deepEqual(menuLabels(k2), ['Show', 'Add to agent', 'Export public key', 'Export private key', 'Change passphrase', 'Delete']);

  // The authority of a key with an identity provider is the provider.
  setState(fullState({
    keys: [{
      name: 'k3', type: 'ssh-ed25519', fingerprint: 'SHA256:eee', provider: 'https://idp.example.com', certificate: true,
      publicKey: 'ssh-ed25519 AAAAk3 k3', authorityKey: 'ssh-ed25519 AAAAidp https://idp.example.com',
      certAuthority: 'cert-authority ssh-ed25519 AAAAidp https://idp.example.com',
    }],
  }));
  assert.deepEqual(menuLabels(item(panel, 'Keys', 'k3')).slice(0, 4), ['Show', 'Copy public key', 'Copy IdP public key', 'Copy cert-authority line']);

  setState(state());
  assert.deepEqual(items(panel, 'Keys').map(li => li.textContent), ['No keys']);
});

test('panel shows the agent', async t => {
  const { panel, setState } = setup(t, fullState());
  const agent = section(panel, 'SSH agent');
  // The buttons of the section, not those of the items' menus.
  const visible = () => buttons(agent).filter(b => !b.hidden && !b.closest('.menu-wrap')).map(b => b.textContent);
  assert.deepEqual(texts(agent, '.name'), ['k1']);
  assert.deepEqual(texts(agent, '.detail'), ['ssh-ed25519 SHA256:aaa']);
  assert.deepEqual(menuLabels(item(panel, 'SSH agent', 'k1')), ['Remove']);
  assert.deepEqual(visible(), ['Add key…', 'Remove all', 'Lock']);

  // All the keys are in the agent.
  setState(fullState({ keys: [fullState().keys[0]] }));
  assert.deepEqual(visible(), ['Remove all', 'Lock']);

  setState(fullState({ agent: { locked: false, keys: [] } }));
  assert.deepEqual(items(panel, 'SSH agent').map(li => li.textContent), ['No keys in the agent']);
  assert.deepEqual(visible(), ['Add key…', 'Lock']);

  setState(fullState({ agent: { locked: true, keys: [] } }));
  assert.deepEqual(items(panel, 'SSH agent').map(li => li.textContent), ['The agent is locked']);
  assert.deepEqual(visible(), ['Unlock']);
});

test('panel shows the endpoints, hosts, and authorities', async t => {
  const { panel, setState } = setup(t, fullState());
  assert.deepEqual(texts(item(panel, 'Endpoints', 'ep1'), '.detail'), ['wss://ssh.example.com/ep1', 'Hostname: real.example.com']);
  assert.deepEqual(texts(item(panel, 'Endpoints', 'ep2'), '.detail'), ['./websocket']);
  assert.deepEqual(menuLabels(item(panel, 'Endpoints', 'ep1')), ['Connect…', 'Delete']);

  assert.deepEqual(texts(item(panel, 'Known hosts', 'other'), '.detail'), ['ssh-rsa SHA256:iii', 'ssh-ed25519 SHA256:jjj']);
  assert.deepEqual(menuLabels(item(panel, 'Known hosts', 'other')), ['Connect…', 'Copy public keys', 'Delete']);
  assert.deepEqual(texts(item(panel, 'Known hosts', 'nokey'), '.detail'), []);
  assert.deepEqual(menuLabels(item(panel, 'Known hosts', 'nokey')), ['Connect…', 'Delete']);
  assert.deepEqual(menuLabels(item(panel, 'Known hosts', 'ep1')), ['Connect…', 'Copy public key', 'Delete']);

  assert.deepEqual(texts(item(panel, 'Certificate authorities', 'ca1'), '.detail'), ['SHA256:ccc', 'Hostnames: a.example.com, *.b.example.com']);
  assert.deepEqual(menuLabels(item(panel, 'Certificate authorities', 'ca1')), ['Copy public key', 'Add hostnames…', 'Remove a hostname…', 'Delete']);
  assert.deepEqual(texts(item(panel, 'Certificate authorities', 'ca2'), '.detail'), ['SHA256:ddd', 'Hostnames: none']);
  assert.deepEqual(menuLabels(item(panel, 'Certificate authorities', 'ca2')), ['Add hostnames…', 'Delete']);

  setState(state());
  assert.deepEqual(items(panel, 'Endpoints').map(li => li.textContent), ['No endpoints']);
  assert.deepEqual(items(panel, 'Known hosts').map(li => li.textContent), ['No known hosts']);
  assert.deepEqual(items(panel, 'Certificate authorities').map(li => li.textContent), ['No certificate authorities']);
});

test('panel shows the settings and the connect options', async t => {
  const { panel, setState } = setup(t, fullState({ theme: 'green', persist: true, persistLocked: true, jumpHosts: 'ep2', idp: './cert' }));
  assert.equal(panel.element.querySelector('.version').textContent, 'v1.2.3');
  assert.equal(panel.element.dataset.theme, 'green');
  assert.equal(field(panel, 'Settings', 'Theme').value, 'green');
  assert.equal(field(panel, 'Settings', 'Default jump hosts').value, 'ep2');
  assert.equal(field(panel, 'Settings', 'Default identity provider').value, './cert');
  const persist = field(panel, 'Database', 'Save data in this browser');
  assert.ok(persist.checked, 'persist');
  // The config sets it.
  assert.ok(persist.disabled, 'persist is enabled');
  const shortcuts = field(panel, 'Settings', 'Keyboard shortcuts');
  assert.ok(shortcuts.checked, 'shortcuts');

  const options = e => [...e.options].map(o => o.value);
  assert.deepEqual(options(field(panel, 'Connect', 'Key')), ['', 'k1', 'k2']);
  assert.equal(field(panel, 'Connect', 'Key').options[0].textContent, 'Automatic');
  const host = field(panel, 'Connect', 'Host');
  assert.deepEqual(options(host.list), ['ep1', 'ep2', 'nokey', 'other']);
  const jump = field(panel, 'Connect', 'Jump hosts');
  assert.deepEqual(options(jump.list), ['none', 'ep1', 'ep2']);
  assert.equal(jump.placeholder, 'ep2');
  assert.equal(field(panel, 'Settings', 'Default jump hosts').list, jump.list);

  setState(fullState({ shortcuts: false }));
  assert.ok(!shortcuts.checked, 'shortcuts');
});

test('panel disables the commands while a command runs', async t => {
  const { panel, setState } = setup(t, fullState());
  const cmds = () => [...panel.element.querySelectorAll('.cmd')];
  assert.ok(cmds().length > 20, 'too few commands');
  assert.ok(panel.element.querySelector('.busy').hidden, 'busy');
  assert.deepEqual(cmds().filter(e => e.disabled), []);

  setState(fullState({ ready: false }));
  assert.ok(!panel.element.querySelector('.busy').hidden, 'busy');
  assert.deepEqual(cmds().filter(e => !e.disabled), []);
  assert.ok(item(panel, 'Keys', 'k1').querySelector('button.menu').disabled, 'menu');

  setState(fullState());
  assert.deepEqual(cmds().filter(e => e.disabled), []);
});

test('panel keeps what the user is typing', async t => {
  const { panel, setState } = setup(t, fullState({ jumpHosts: 'ep1', idp: './cert' }));
  const jumpHosts = field(panel, 'Settings', 'Default jump hosts');
  const idp = field(panel, 'Settings', 'Default identity provider');
  const key = field(panel, 'Connect', 'Key');
  const user = field(panel, 'Connect', 'User');
  jumpHosts.value = 'ep2, ep';
  idp.value = 'https://idp';
  key.value = 'k2';
  user.value = 'bob';

  setState(fullState({ jumpHosts: 'ep1', idp: './cert', version: 'v2' }));
  assert.equal(jumpHosts.value, 'ep2, ep');
  assert.equal(idp.value, 'https://idp');
  assert.equal(key.value, 'k2');
  assert.equal(user.value, 'bob');

  // The saved value changed.
  setState(fullState({ jumpHosts: '', idp: '', version: 'v2' }));
  assert.equal(jumpHosts.value, '');
  assert.equal(idp.value, '');
  // The key was deleted.
  setState(fullState({ keys: [fullState().keys[0]] }));
  assert.equal(key.value, '');
});

test('panel does not rebuild the lists when the state is the same', async t => {
  const { panel, setState } = setup(t, fullState());
  const li = item(panel, 'Keys', 'k1');
  setState(fullState());
  assert.equal(item(panel, 'Keys', 'k1'), li, 'the list was rebuilt');
  setState(fullState({ version: 'v2' }));
  assert.ok(item(panel, 'Keys', 'k1') !== li, 'the list was not rebuilt');
});

test('panel shows names as text, not HTML', async t => {
  const html = '<img src="x"><b>bold</b>';
  const { panel } = setup(t, state({
    version: html,
    keys: [{ name: html, type: html, fingerprint: html, provider: html }],
    endpoints: [{ name: html, url: html, hostname: html }],
    hosts: [{ name: html, keys: [{ type: html, fingerprint: html, publicKey: html }] }],
    authorities: [{ name: html, fingerprint: html, hostnames: [html] }],
    agent: { locked: false, keys: [{ name: html, type: html, fingerprint: html }] },
  }));
  assert.equal(panel.element.querySelector('img, b'), null, 'HTML was parsed');
  assert.deepEqual(texts(panel.element, '.name'), [html, html, html, html, html]);
});

// --- run ---

test('run shows the progress of the command', async t => {
  const { panel, app } = setup(t);
  let resolve;
  app.result = () => new Promise(r => { resolve = r; });
  panel.setOpen(true);
  button(section(panel, 'Settings'), 'Help').click();
  assert.deepEqual(app.calls, [['help']]);
  // The command runs in the terminal, under the panel.
  assert.ok(!isOpen(panel), 'open');
  assert.equal(status(panel).textContent, 'Running: help');
  resolve();
  await waitFor(() => status(panel).textContent === 'Done: help', 'done');
  assert.equal(status(panel).className, 'status ok');
  assert.ok(!isOpen(panel), 'open');
});

test('run shows the errors', async t => {
  const { panel, app } = setup(t);
  // The terminal shows the command's own errors.
  app.result = () => Promise.reject(new Error('key not found'));
  panel.setOpen(true);
  button(section(panel, 'Settings'), 'Help').click();
  await waitFor(() => status(panel).textContent === 'key not found', 'error');
  assert.equal(status(panel).className, 'status error');
  assert.ok(!isOpen(panel), 'open');

  // The terminal doesn't show the errors of commands that didn't run.
  app.result = () => Promise.reject(notRunError('busy'));
  panel.setOpen(true);
  button(section(panel, 'Settings'), 'Help').click();
  await waitFor(() => status(panel).textContent === 'busy', 'error');
  assert.ok(isOpen(panel), 'open');
});

// The status is about the current tab: the result of a command that the user
// left in another tab isn't shown, and the panel stays closed.
test('run shows the result only in the tab of the command', async t => {
  const { panel, app, screen } = setup(t);
  for (const [what, settle] of [
    ['an error', (_, reject) => reject(notRunError('busy'))],
    ['a success', resolve => resolve()],
  ]) {
    panel.setScreen(screen);
    let done;
    app.result = () => new Promise((resolve, reject) => { done = () => settle(resolve, reject); });
    panel.setOpen(true);
    button(section(panel, 'Settings'), 'Help').click();
    assert.equal(status(panel).textContent, 'Running: help', what);
    panel.setScreen({ app: new FakeApp(), term: fakeTerm(), state: state() });
    assert.equal(status(panel).textContent, '', what);
    done();
    await new Promise(r => setTimeout(r, 0));
    assert.equal(status(panel).textContent, '', what);
    assert.ok(!isOpen(panel), `${what}: open`);
  }
});

// A dialog of the panel does nothing after the tab changed.
test('a dialog does nothing after the tab changed', async t => {
  const { panel, app } = setup(t);
  panel.setOpen(true);
  button(panel.element, 'Add…').click();
  const d = await openDialog();
  fill(d, 'name', 'ep');
  fill(d, 'url', 'wss://example.com/');
  panel.setScreen({ app: new FakeApp(), term: fakeTerm(), state: state() });
  submit(d);
  await waitFor(() => status(panel).classList.contains('error'), 'the error');
  assert.equal(status(panel).textContent, 'The tab changed: nothing was done.');
  assert.deepEqual(app.calls, []);
});

test('run refuses to run when the tab is not ready', async t => {
  const { panel, app, setState } = setup(t, state({ ready: false }));
  // The buttons are disabled, but the state may change before the click.
  assert.ok(button(section(panel, 'Settings'), 'Help').disabled, 'Help is enabled');
  assert.equal(await panel.run(['help']), false);
  assert.equal(status(panel).textContent, 'A command is already running.');
  assert.equal(status(panel).className, 'status error');

  setState(undefined);
  assert.equal(await panel.run(['help']), false);
  assert.equal(status(panel).textContent, 'The terminal is not ready.');
  panel.setScreen(null);
  assert.equal(await panel.run(['help']), false);
  assert.deepEqual(app.calls, []);
});

// --- connect ---

test('connect runs ssh with the options', async t => {
  const { panel, app } = setup(t, fullState());
  field(panel, 'Connect', 'User').value = ' bob ';
  field(panel, 'Connect', 'Host').value = ' ep1 ';
  field(panel, 'Connect', 'Key').value = 'k1';
  field(panel, 'Connect', 'Jump hosts').value = 'ep2';
  field(panel, 'Connect', 'Command (ssh)').value = 'ls -l';
  field(panel, 'Connect', 'Forward agent (ssh)').checked = true;
  field(panel, 'Connect', 'ZMODEM transfers (ssh)').checked = true;
  await expectRun(app, () => button(section(panel, 'Connect'), 'SSH').click(),
    ['ssh', '--identity=k1', '--jump-hosts=ep2', '--forward-agent', '--zmodem', 'bob@ep1', 'ls -l']);
  // The options of sftp.
  await expectRun(app, () => button(section(panel, 'Connect'), 'SFTP').click(),
    ['sftp', '--identity=k1', '--jump-hosts=ep2', 'bob@ep1']);
});

test('connect runs ssh with the Enter key', async t => {
  const { panel, app } = setup(t);
  field(panel, 'Connect', 'User').value = 'bob';
  field(panel, 'Connect', 'Host').value = 'host';
  await expectRun(app, () => section(panel, 'Connect').querySelector('form').requestSubmit(), ['ssh', 'bob@host']);
});

test('connect requires the user and the host', async t => {
  const { panel, app } = setup(t);
  panel.setOpen(true);
  const user = field(panel, 'Connect', 'User');
  const host = field(panel, 'Connect', 'Host');
  button(section(panel, 'Connect'), 'SFTP').click();
  assert.equal(status(panel).textContent, 'The user and the host are required.');
  assert.equal(document.activeElement, user, 'focus');
  user.value = 'bob';
  button(section(panel, 'Connect'), 'SFTP').click();
  assert.equal(document.activeElement, host, 'focus');
  assert.deepEqual(app.calls, []);
  assert.ok(isOpen(panel), 'open');
});

test('Connect… fills the host', async t => {
  const { panel } = setup(t, fullState());
  panel.setOpen(true);
  const connect = section(panel, 'Connect');
  connect.open = false;
  choose(panel, 'Endpoints', 'ep2', 'Connect…');
  assert.equal(field(panel, 'Connect', 'Host').value, 'ep2');
  assert.ok(connect.open, 'the section is closed');
  assert.equal(document.activeElement, field(panel, 'Connect', 'User'), 'focus');

  field(panel, 'Connect', 'User').value = 'bob';
  choose(panel, 'Known hosts', 'other', 'Connect…');
  assert.equal(field(panel, 'Connect', 'Host').value, 'other');
  assert.equal(document.activeElement, field(panel, 'Connect', 'Host'), 'focus');
});

// --- commands ---

test('names that start with - are not flags', async t => {
  const name = '-oProxyCommand=x';
  const { panel, app } = setup(t, state({
    keys: [{ name, type: 't', fingerprint: 'f' }],
    endpoints: [{ name, url: 'u' }],
  }));
  await expectRun(app, () => choose(panel, 'Keys', name, 'Show'), ['keys', 'show', '--', name]);
  await expectRun(app, () => choose(panel, 'Keys', name, 'Export private key'), ['keys', 'export', '--private', '--', name]);
  field(panel, 'Connect', 'User').value = name;
  field(panel, 'Connect', 'Host').value = 'host';
  field(panel, 'Connect', 'Command (ssh)').value = '-v';
  await expectRun(app, () => button(section(panel, 'Connect'), 'SSH').click(), ['ssh', '--', name + '@host', '-v']);
  field(panel, 'Settings', 'Default jump hosts').value = '-x';
  await expectRun(app, () => button(section(panel, 'Settings'), 'Save').click(), ['set', 'jump-hosts', '--', '-x']);
  // Only the first positional argument can be taken for a flag.
  panel.addAuthorityHostnames({ name: 'ca', hostnames: [] });
  const d = await openDialog();
  fill(d, 'hostnames', '-a -b');
  await expectRun(app, () => submit(d), ['ca', 'add-hostname', 'ca', '-a', '-b']);
});

// fakeClipboard replaces the clipboard during the test. It returns the
// texts that were copied. With fail, copying fails.
function fakeClipboard(t, fail) {
  const copied = [];
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: {
      writeText: async text => {
        if (fail) throw new Error('denied');
        copied.push(text);
      },
    },
  });
  t.cleanup(() => delete navigator.clipboard);
  return copied;
}

test('copy the public keys', async t => {
  const copied = fakeClipboard(t);
  const { panel, app } = setup(t, fullState());
  panel.setOpen(true);
  // copy waits for the copy that f does, and checks it.
  const copy = async (f, want, wantStatus) => {
    copied.length = 0;
    f();
    await waitFor(() => copied.length, 'the copy');
    assert.deepEqual(copied, [want]);
    await waitFor(() => status(panel).textContent === wantStatus, wantStatus);
  };
  await copy(() => choose(panel, 'Keys', 'k1', 'Copy public key'), 'ssh-ed25519 AAAAk1 k1', 'Copied the public key of k1');
  await copy(() => choose(panel, 'Keys', 'k1', 'Copy CA public key'), 'ssh-ed25519 AAAAca', 'Copied the public key of the authority of k1');
  await copy(() => choose(panel, 'Keys', 'k1', 'Copy cert-authority line'), 'cert-authority,principals="alice" ssh-ed25519 AAAAca',
    'Copied the cert-authority line of the authority of k1');
  await copy(() => choose(panel, 'Known hosts', 'ep1', 'Copy public key'), 'ssh-ed25519 AAAAhhh ep1', 'Copied the host key of ep1');
  await copy(() => choose(panel, 'Known hosts', 'other', 'Copy public keys'), 'ssh-rsa AAAAiii other\nssh-ed25519 AAAAjjj other', 'Copied the host keys of other');
  await copy(() => choose(panel, 'Certificate authorities', 'ca1', 'Copy public key'), 'ssh-ed25519 AAAAccc ca1', 'Copied the public key of ca1');
  // Copying runs no command, and the panel stays open.
  assert.equal(app.calls.length, 0, 'commands');
  assert.ok(isOpen(panel), 'the panel is closed');
});

test('copy fails', async t => {
  fakeClipboard(t, true);
  const { panel } = setup(t, fullState());
  choose(panel, 'Keys', 'k1', 'Copy public key');
  await waitFor(() => status(panel).classList.contains('error'), 'the error');
  assert.equal(status(panel).textContent, "Can't copy the public key of k1: denied");
});

test('key commands', async t => {
  const { panel, app } = setup(t, fullState());
  for (const [action, want] of [
    ['Show', ['keys', 'show', 'k1']],
    ['Remove from agent', ['agent', 'remove', 'k1']],
    ['Export public key', ['keys', 'export', 'k1']],
    ['Export private key', ['keys', 'export', '--private', 'k1']],
    ['Change passphrase', ['keys', 'change-pass', 'k1']],
    ['Import certificate', ['keys', 'import-cert', 'k1']],
    ['Delete', ['keys', 'delete', 'k1']],
  ]) {
    await expectRun(app, () => choose(panel, 'Keys', 'k1', action), want);
  }
  await expectRun(app, () => choose(panel, 'Keys', 'k2', 'Add to agent'), ['agent', 'add', 'k2']);
});

test('generate a key', async t => {
  const { panel, app, setState } = setup(t);
  const keys = section(panel, 'Keys');
  // values is a list of [field, value], filled in order.
  const generate = async (values, want) => {
    button(keys, 'Generate…').click();
    const d = await openDialog();
    assert.equal(title(d), 'Generate a new key');
    for (const [k, v] of values) fill(d, k, v);
    await expectRun(app, () => button(d, 'Generate').click(), want);
  };
  await generate([['name', 'k1']], ['keys', 'generate', '--type=ed25519', 'k1']);
  await generate([['name', 'k2'], ['type', 'ecdsa']], ['keys', 'generate', '--type=ecdsa', '--bits=384', 'k2']);
  await generate([['name', 'k3'], ['type', 'ecdsa'], ['ecdsaBits', '521']], ['keys', 'generate', '--type=ecdsa', '--bits=521', 'k3']);
  await generate([['name', 'k4'], ['type', 'rsa']], ['keys', 'generate', '--type=rsa', '--bits=3072', 'k4']);
  await generate([['name', 'k5'], ['type', 'ecdsa-sk'], ['resident', true], ['idp', 'https://idp.example.com']],
    ['keys', 'generate', '--type=ecdsa-sk', '--bits=256', '--resident', '--idp=https://idp.example.com', 'k5']);
  await generate([['name', 'k5a'], ['type', 'ecdsa-sk'], ['ecdsaSKBits', '384']],
    ['keys', 'generate', '--type=ecdsa-sk', '--bits=384', 'k5a']);
  await generate([['name', 'k5b'], ['type', 'mldsa44-ed25519']], ['keys', 'generate', '--type=mldsa44-ed25519', 'k5b']);
  // The options of other types are ignored.
  await generate([['name', 'k6'], ['type', 'ecdsa'], ['ecdsaBits', '384'], ['resident', true], ['type', 'ed25519']],
    ['keys', 'generate', '--type=ed25519', 'k6']);

  // The dialog starts with the default identity provider.
  setState(state({ idp: './cert' }));
  button(keys, 'Generate…').click();
  let d = await openDialog();
  assert.equal(input(d, 'idp').value, './cert');
  cancel(d);
  await sleep(50);
  await generate([['name', 'k7']], ['keys', 'generate', '--type=ed25519', '--idp=./cert', 'k7']);
  await generate([['name', 'k8'], ['idp', 'https://other']], ['keys', 'generate', '--type=ed25519', '--idp=https://other', 'k8']);
  // Without the default.
  await generate([['name', 'k9'], ['idp', ' ']], ['keys', 'generate', '--type=ed25519', '--idp=none', 'k9']);
  setState(state());

  // The fields of the type.
  button(keys, 'Generate…').click();
  d = await openDialog();
  const shown = () => [...d.querySelectorAll('.row')].filter(r => !r.hidden).map(r => r.querySelector('label').textContent);
  assert.deepEqual(shown(), ['Name', 'Type', 'Identity provider URL (optional)']);
  fill(d, 'type', 'rsa');
  assert.deepEqual(shown(), ['Name', 'Type', 'Bits', 'Identity provider URL (optional)']);
  fill(d, 'type', 'ecdsa-sk');
  assert.deepEqual(shown(), ['Name', 'Type', 'Bits', 'Discoverable (resident) key', 'Identity provider URL (optional)']);
  fill(d, 'type', 'mldsa44-ed25519');
  assert.deepEqual(shown(), ['Name', 'Type', 'Identity provider URL (optional)']);
  cancel(d);
  await sleep(50);
  noDialog();
});

test('import and discover keys', async t => {
  const { panel, app, setState } = setup(t);
  const keys = section(panel, 'Keys');
  button(keys, 'Import…').click();
  let d = await openDialog();
  fill(d, 'name', 'imported');
  await expectRun(app, () => button(d, 'Choose file…').click(), ['keys', 'import', 'imported']);

  button(keys, 'Discover…').click();
  d = await openDialog();
  await expectRun(app, () => button(d, 'Discover').click(), ['keys', 'discover']);

  button(keys, 'Discover…').click();
  d = await openDialog();
  fill(d, 'name', 'found');
  fill(d, 'idp', 'https://idp.example.com');
  await expectRun(app, () => button(d, 'Discover').click(), ['keys', 'discover', '--idp=https://idp.example.com', 'found']);

  // The dialog starts with the default identity provider.
  setState(state({ idp: './cert' }));
  button(keys, 'Discover…').click();
  d = await openDialog();
  assert.equal(input(d, 'idp').value, './cert');
  await expectRun(app, () => button(d, 'Discover').click(), ['keys', 'discover', '--idp=./cert']);
  button(keys, 'Discover…').click();
  d = await openDialog();
  fill(d, 'idp', '');
  await expectRun(app, () => button(d, 'Discover').click(), ['keys', 'discover', '--idp=none']);

  // Canceled.
  button(keys, 'Import…').click();
  cancel(await openDialog());
  await sleep(50);
  assert.equal(app.calls.length, 5);
});

test('agent commands', async t => {
  const k3 = { name: 'k3', type: 't', fingerprint: 'f' };
  const { panel, app, setState } = setup(t, fullState({ keys: [...fullState().keys, k3] }));
  const agent = section(panel, 'SSH agent');
  // Removing keys from the agent is confirmed.
  button(agent, 'Remove all').click();
  let d = await openDialog();
  assert.equal(title(d), 'Remove all from the agent');
  cancel(d);
  await sleep(50);
  assert.equal(app.calls.length, 0);
  button(agent, 'Remove all').click();
  await expectRun(app, async () => button(await openDialog(), 'Remove all').click(), ['agent', 'remove', '--all']);
  await expectRun(app, () => button(agent, 'Lock').click(), ['agent', 'lock']);
  choose(panel, 'SSH agent', 'k1', 'Remove');
  d = await openDialog();
  assert.deepEqual(messages(d), ['Remove k1 from the SSH agent?']);
  await expectRun(app, () => button(d, 'Remove').click(), ['agent', 'remove', 'k1']);

  // Only the keys that are not in the agent can be added.
  button(agent, 'Add key…').click();
  d = await openDialog();
  assert.deepEqual([...input(d, 'name').options].map(o => o.value), ['k2', 'k3']);
  fill(d, 'name', 'k3');
  await expectRun(app, () => button(d, 'Add').click(), ['agent', 'add', 'k3']);

  setState(fullState({ agent: { locked: true, keys: [] } }));
  await expectRun(app, () => button(agent, 'Unlock').click(), ['agent', 'unlock']);
});

test('endpoint commands', async t => {
  const { panel, app } = setup(t, fullState());
  button(section(panel, 'Endpoints'), 'Add…').click();
  let d = await openDialog();
  fill(d, 'name', 'ep3');
  fill(d, 'url', 'wss://ssh.example.com/ep3');
  fill(d, 'hostname', 'real.example.com');
  await expectRun(app, () => button(d, 'Add').click(), ['ep', 'add', '--hostname=real.example.com', 'ep3', 'wss://ssh.example.com/ep3']);

  button(section(panel, 'Endpoints'), 'Add…').click();
  d = await openDialog();
  fill(d, 'name', 'ep4');
  fill(d, 'url', './websocket');
  await expectRun(app, () => button(d, 'Add').click(), ['ep', 'add', 'ep4', './websocket']);

  // Delete asks for a confirmation.
  choose(panel, 'Endpoints', 'ep1', 'Delete');
  d = await openDialog();
  assert.equal(title(d), 'Delete endpoint');
  assert.deepEqual(messages(d), ['Delete endpoint ep1?']);
  cancel(d);
  await sleep(50);
  assert.equal(app.calls.length, 2);
  choose(panel, 'Endpoints', 'ep1', 'Delete');
  d = await openDialog();
  await expectRun(app, () => button(d, 'Delete').click(), ['ep', 'delete', 'ep1']);
});

test('known host commands', async t => {
  const { panel, app } = setup(t, fullState());
  choose(panel, 'Known hosts', 'other', 'Delete');
  let d = await openDialog();
  assert.equal(title(d), 'Delete known host');
  assert.deepEqual(messages(d), ['Delete the host keys of other?']);
  cancel(d);
  await sleep(50);
  assert.equal(app.calls.length, 0);
  choose(panel, 'Known hosts', 'other', 'Delete');
  d = await openDialog();
  await expectRun(app, () => button(d, 'Delete').click(), ['hosts', 'delete', 'other']);
});

test('authority commands', async t => {
  const { panel, app } = setup(t, fullState());
  button(section(panel, 'Certificate authorities'), 'Import…').click();
  let d = await openDialog();
  fill(d, 'name', 'ca3');
  fill(d, 'hostnames', ' a.example.com, *.b.example.com  c ');
  await expectRun(app, () => button(d, 'Choose file…').click(), ['ca', 'import', 'ca3', 'a.example.com', '*.b.example.com', 'c']);

  button(section(panel, 'Certificate authorities'), 'Import…').click();
  d = await openDialog();
  fill(d, 'name', 'ca4');
  await expectRun(app, () => button(d, 'Choose file…').click(), ['ca', 'import', 'ca4']);

  choose(panel, 'Certificate authorities', 'ca2', 'Add hostnames…');
  d = await openDialog();
  assert.equal(title(d), 'Add hostnames to ca2');
  fill(d, 'hostnames', 'x.example.com,y.example.com');
  await expectRun(app, () => button(d, 'Add').click(), ['ca', 'add-hostname', 'ca2', 'x.example.com', 'y.example.com']);

  // No hostnames.
  choose(panel, 'Certificate authorities', 'ca2', 'Add hostnames…');
  d = await openDialog();
  fill(d, 'hostnames', ' , ');
  button(d, 'Add').click();
  await sleep(50);
  noDialog();
  assert.equal(app.calls.length, 3);

  choose(panel, 'Certificate authorities', 'ca1', 'Remove a hostname…');
  d = await openDialog();
  assert.deepEqual([...input(d, 'hostname').options].map(o => o.value), ['a.example.com', '*.b.example.com']);
  fill(d, 'hostname', '*.b.example.com');
  await expectRun(app, () => button(d, 'Remove').click(), ['ca', 'remove-hostname', 'ca1', '*.b.example.com']);

  await expectRun(app, () => choose(panel, 'Certificate authorities', 'ca1', 'Delete'), ['ca', 'delete', 'ca1']);
});

test('database and settings commands', async t => {
  const { panel, app } = setup(t);
  const db = section(panel, 'Database');
  const persist = field(panel, 'Database', 'Save data in this browser');
  persist.checked = true;
  await expectRun(app, () => persist.dispatchEvent(new Event('change')), ['db', 'persist', 'on']);
  for (const [label, want] of [['Backup', ['db', 'backup']], ['Restore', ['db', 'restore']], ['Wipe', ['db', 'wipe']]]) {
    await expectRun(app, () => button(db, label).click(), want);
  }

  const settings = section(panel, 'Settings');
  const theme = field(panel, 'Settings', 'Theme');
  assert.deepEqual([...theme.options].map(o => o.value), ['dark', 'light', 'green']);
  theme.value = 'light';
  await expectRun(app, () => theme.dispatchEvent(new Event('change')), ['set', 'theme', 'light']);

  const shortcuts = field(panel, 'Settings', 'Keyboard shortcuts');
  shortcuts.checked = false;
  await expectRun(app, () => shortcuts.dispatchEvent(new Event('change')), ['set', 'shortcuts', 'off']);
  shortcuts.checked = true;
  await expectRun(app, () => shortcuts.dispatchEvent(new Event('change')), ['set', 'shortcuts', 'on']);

  const jumpHosts = field(panel, 'Settings', 'Default jump hosts');
  const saveJumpHosts = button(jumpHosts.parentElement, 'Save');
  jumpHosts.value = ' ep1,ep2 ';
  await expectRun(app, () => saveJumpHosts.click(), ['set', 'jump-hosts', 'ep1,ep2']);
  jumpHosts.value = ' ';
  await expectRun(app, () => saveJumpHosts.click(), ['set', 'jump-hosts', 'none']);

  const idp = field(panel, 'Settings', 'Default identity provider');
  const saveIdp = button(idp.parentElement, 'Save');
  assert.ok(saveIdp !== saveJumpHosts, 'the same Save button');
  idp.value = ' https://idp.example.com/cert ';
  await expectRun(app, () => saveIdp.click(), ['set', 'idp', 'https://idp.example.com/cert']);
  idp.value = '';
  await expectRun(app, () => saveIdp.click(), ['set', 'idp', 'none']);

  for (const [label, want] of [
    ['Clear terminal', ['clear']],
    ['Help', ['help']],
    ['Version', ['version']],
    ['Reload', ['reload']],
    ['Turn off panel', ['set', 'gui', 'off']],
  ]) {
    await expectRun(app, () => button(settings, label).click(), want);
  }
});

test('settings show the saved value after a failed command', async t => {
  const { panel, app } = setup(t, state({ persist: false, theme: 'dark' }));
  app.result = () => Promise.reject(new Error('failed'));
  const persist = field(panel, 'Database', 'Save data in this browser');
  persist.checked = true;
  persist.dispatchEvent(new Event('change'));
  await waitFor(() => status(panel).textContent === 'failed', 'error');
  await sleep(10);
  assert.equal(persist.checked, false, 'persist');

  const theme = field(panel, 'Settings', 'Theme');
  theme.value = 'light';
  theme.dispatchEvent(new Event('change'));
  await waitFor(() => app.calls.length === 2, 'command');
  await sleep(10);
  assert.equal(theme.value, 'dark', 'theme');

  const shortcuts = field(panel, 'Settings', 'Keyboard shortcuts');
  shortcuts.checked = false;
  shortcuts.dispatchEvent(new Event('change'));
  await waitFor(() => app.calls.length === 3, 'command');
  await sleep(10);
  assert.equal(shortcuts.checked, true, 'shortcuts');
});
