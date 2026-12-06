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

// The tests of the file manager of gui.mjs, with a fake app.

import {
  GuiPanel, commandLabel, displayAs, displayName, displayText, goQuote, nameError, joinPath, pathParts, formatSize, classifyContent, viewText, viewDialog, viewTextLimit,
  PreviewCache,
} from '../gui.mjs';
import { test, assert, waitFor, sleep } from './runner.mjs';
import {
  FakeApp, button, closeDialogs, dialogClosed, fakeTerm, fill, messages, noDialog, openDialog, setupPanel, state, status, submit, title,
} from './helpers.mjs';

function entry(name, overrides = {}) {
  return { name, safe: true, type: 'file', size: 10, mode: '-rw-r--r--', perm: 0o644, mtime: 1700000000, ...overrides };
}

// sftpState returns the state of a tab with an sftp session in /home/u, with
// the overrides of the session, and of the state.
function sftpState(overrides = {}, stateOverrides = {}) {
  return state({
    ...stateOverrides,
    ready: false,
    sftp: {
      target: 'u@host',
      session: 1,
      ready: true,
      cwd: '/home/u',
      home: '/home/u',
      cwdSafe: true,
      dir: '/home/u',
      entries: [
        entry('b.txt', { size: 2048 }),
        entry('docs', { type: 'dir', mode: 'drwxr-xr-x', perm: 0o755 }),
        entry('a.txt'),
        entry('ln', { type: 'link', link: 'docs', linkType: 'dir' }),
      ],
      ...overrides,
    },
  });
}

// setup returns a panel, open as the file manager of a tab with a fake app.
// setup returns the open panel of a tab with an sftp session, and a fake
// app.
function setup(t, st = sftpState()) {
  return setupPanel(t, st, { open: true });
}

function rows(panel) {
  return [...panel.element.querySelectorAll('table.files tbody tr')].filter(r => r.entry);
}

function names(panel) {
  return rows(panel).map(r => r.querySelector('.fname').textContent);
}

function row(panel, name) {
  const r = rows(panel).find(r => r.entry.name === name);
  assert.ok(r, `no row ${name}`);
  return r;
}

function tool(panel, label) {
  return button(panel.element.querySelector('.toolbar'), label);
}

// select selects the entries, and only them, like the user would with
// clicks on their checkboxes.
function select(panel, ...names) {
  for (const r of rows(panel)) {
    if (r.check.checked !== names.includes(r.entry.name)) r.check.click();
  }
}

// nextCall waits for the next command that the app hasn't returned yet, and
// returns it. Unlike app.next, it also returns a command that was run before
// it was called: the toolbar's buttons run their commands synchronously.
async function nextCall(app) {
  app.seen ??= 0;
  await waitFor(() => app.calls.length > app.seen, 'a command');
  return app.calls[app.seen++];
}

function key(k) {
  document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true }));
}

// The vectors of go/internal/termsafe/vectors_test.go: what DisplayName,
// Text, and GoQuote return. displayName, displayText, and goQuote must return
// the same.
test('files: names and messages are shown like the Go app shows them', async () => {
  const res = await fetch(new URL('quote-vectors.json', import.meta.url));
  const vectors = await res.json();
  assert.ok(vectors.length > 100, 'the vectors');
  const fmt = s => JSON.stringify(s);
  for (const v of vectors) {
    assert.equal(displayName(v.in), v.displayName, `displayName(${fmt(v.in)})`);
    assert.equal(displayText(v.in), v.text, `displayText(${fmt(v.in)})`);
    assert.equal(goQuote(v.in), v.goQuote, `goQuote(${fmt(v.in)})`);
  }
});

test('files: the helpers', () => {
  // The arguments of a command can be told apart.
  assert.equal(commandLabel(['rm', '/d/a b', '/d/c']), 'rm "/d/a b" /d/c');
  assert.equal(commandLabel(['rm', '/d/a', 'b']), 'rm /d/a b');
  assert.equal(commandLabel(['mkdir', '', '/d/x\u200b']), 'mkdir "" "/d/x\\u200b"');
  assert.equal(nameError('a\\u200b'), '', 'a backslash is allowed');
  assert.ok(nameError('a\u034fb'), 'invisible, but printable');
  assert.equal(nameError('ok.txt'), '');
  assert.ok(nameError(''));
  assert.ok(nameError('.'));
  assert.ok(nameError('..'));
  assert.ok(nameError('a/b'));
  assert.ok(nameError('a\nb'));
  assert.ok(nameError('a\u2066b'));
  // What displayName escapes: e.g. a no-break space, which looks like a
  // space.
  assert.ok(nameError('a\u00a0b'), 'a no-break space');
  assert.equal(nameError('a b'), '', 'a space');
  assert.equal(displayAs('a\u00a0b', ''), displayName('a\u00a0b'));
  assert.equal(displayAs('bad\ufffd', '"bad\\xff"'), '"bad\\xff"');
  assert.ok(nameError('a\u200bb'), 'invisible');
  assert.equal(nameError('a "b"\\c'), '');
  assert.equal(joinPath('/', 'x'), '/x');
  assert.equal(joinPath('/a/b', '-x'), '/a/b/-x');
  assert.deepEqual(pathParts('/'), [{ label: '/', path: '/' }]);
  assert.deepEqual(pathParts('/a/b'), [{ label: '/', path: '/' }, { label: 'a', path: '/a' }, { label: 'b', path: '/a/b' }]);
  assert.equal(formatSize(10), '10 B');
  assert.equal(formatSize(2048), '2.0 KiB');
  assert.equal(formatSize(50 * 1024 * 1024), '50 MiB');
  assert.equal(formatSize(-1), '');
});

test('files: the panel shows the current directory, directories first', t => {
  const { panel } = setup(t);
  assert.ok(panel.element.querySelector('.content').hidden, 'the sections are hidden');
  assert.ok(!panel.element.querySelector('.files-view').hidden, 'the files are shown');
  assert.equal(panel.element.querySelector('header .title').textContent, 'SFTP u@host');
  assert.deepEqual(names(panel), ['docs/', 'ln/', 'a.txt', 'b.txt']);
  assert.equal(row(panel, 'ln').querySelector('.link').textContent, ' → docs');
  assert.equal(row(panel, 'b.txt').querySelector('.size').textContent, '2.0 KiB');
  const crumbs = [...panel.element.querySelectorAll('.path button, .path .current')].map(e => e.textContent);
  assert.deepEqual(crumbs, ['/', 'home', 'u']);
  assert.ok(panel.element.querySelector('.notice').hidden, 'no notice');
});

test('files: the names from the server are shown safely', t => {
  const { panel } = setup(t, sftpState({
    // The Go app marks them unsafe: they are shown, but not selectable.
    entries: [
      entry('evil\x1b]0;title\x07', { safe: false }),
      entry('invoice\u202efdp.exe', { safe: false }),
      entry('bad\xff', { safe: false }),
      entry('ok.txt'),
      // Safe, but shown quoted: it would look like report.pdf.
      entry('report\u200b.pdf'),
    ],
  }));
  assert.deepEqual(names(panel), ['bad\xff', '"evil\\x1b]0;title\\a"', '"invoice\\u202efdp.exe"', 'ok.txt', '"report\\u200b.pdf"']);
  const bad = row(panel, 'bad\xff');
  assert.ok(bad.querySelector('.badge.unsafe'), 'the unsafe name has a badge');
  assert.ok(bad.check.disabled, "the unsafe name can't be selected");
  select(panel, 'bad\xff');
  assert.equal(panel.selectedFiles().length, 0, 'nothing is selected');
  // Select all leaves out the unsafe names.
  const all = panel.element.querySelector('thead input[type=checkbox]');
  all.click();
  assert.deepEqual(panel.selectedFiles().map(e => e.name), ['ok.txt', 'report\u200b.pdf']);
});

test('files: navigation runs cd with absolute paths at the sftp prompt', async t => {
  const { panel, app } = setup(t);
  row(panel, 'docs').dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
  assert.deepEqual(await nextCall(app), ['cd', '/home/u/docs']);
  assert.equal(app.prompts.at(-1), 'sftp');
  row(panel, 'ln').dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
  assert.deepEqual(await nextCall(app), ['cd', '/home/u/ln']);
  // A file is shown with view.
  row(panel, 'a.txt').dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
  assert.deepEqual(await nextCall(app), ['view', '/home/u/a.txt']);
  button(panel.element.querySelector('.path'), 'home').click();
  assert.deepEqual(await nextCall(app), ['cd', '/home']);
  tool(panel, 'Up').click();
  assert.deepEqual(await nextCall(app), ['cd', '..']);
  tool(panel, 'Home').click();
  assert.deepEqual(await nextCall(app), ['cd']);
  tool(panel, 'Refresh').click();
  assert.deepEqual(await nextCall(app), ['pwd']);
  assert.ok(app.prompts.every(p => p === 'sftp'), 'all at the sftp prompt');
});

test('files: only the checkboxes select the entries', t => {
  const { panel } = setup(t);
  const click = (r, init) => r.dispatchEvent(new MouseEvent('click', { bubbles: true, ...init }));
  click(row(panel, 'a.txt'));
  assert.equal(document.activeElement, row(panel, 'a.txt'), 'a click focuses the row');
  assert.deepEqual(panel.selectedFiles(), [], 'a click on a row selects nothing');
  click(row(panel, 'b.txt'), { ctrlKey: true });
  assert.deepEqual(panel.selectedFiles(), [], 'nor with Ctrl');
  row(panel, 'a.txt').check.click();
  row(panel, 'b.txt').check.click();
  assert.deepEqual(panel.selectedFiles().map(e => e.name), ['a.txt', 'b.txt']);
  click(row(panel, 'a.txt'));
  assert.deepEqual(panel.selectedFiles().map(e => e.name), ['a.txt', 'b.txt'], 'a click on a row keeps the selection');
  row(panel, 'a.txt').check.click();
  assert.deepEqual(panel.selectedFiles().map(e => e.name), ['b.txt']);
});

test('files: the keyboard', async t => {
  const { panel, app } = setup(t);
  panel.focusFiles();
  assert.equal(document.activeElement, row(panel, 'docs'));
  key('ArrowDown');
  key('ArrowDown');
  assert.equal(document.activeElement, row(panel, 'a.txt'));
  key(' ');
  assert.deepEqual(panel.selectedFiles().map(e => e.name), ['a.txt']);
  key('ArrowUp');
  key('ArrowUp');
  // With a modifier, a key is another one: e.g. CTRL-Enter.
  const calls = app.calls.length;
  for (const mod of ['ctrlKey', 'metaKey', 'altKey', 'shiftKey']) {
    const ev = new KeyboardEvent('keydown', { key: 'Enter', [mod]: true, bubbles: true, cancelable: true });
    assert.ok(document.activeElement.dispatchEvent(ev), `${mod}: not canceled`);
  }
  assert.equal(app.calls.length, calls, 'no command');
  key('Enter');
  assert.deepEqual(await nextCall(app), ['cd', '/home/u/docs']);
  key('Backspace');
  assert.deepEqual(await nextCall(app), ['cd', '..']);
});

test('files: the actions depend on the selection', t => {
  const { panel } = setup(t);
  const disabled = () => ['Download', 'Rename…', 'Permissions…', 'Delete…'].filter(l => tool(panel, l).disabled);
  assert.deepEqual(disabled(), ['Download', 'Rename…', 'Permissions…', 'Delete…']);
  select(panel, 'a.txt');
  assert.deepEqual(disabled(), []);
  select(panel, 'a.txt', 'b.txt');
  assert.deepEqual(disabled(), ['Rename…']);
  // Folders aren't downloaded.
  select(panel, 'docs');
  assert.deepEqual(disabled(), ['Download']);
  // The selection is kept when the state changes, without the deleted
  // entries.
  select(panel, 'a.txt', 'b.txt');
  const s = sftpState();
  s.sftp.entries = s.sftp.entries.filter(e => e.name !== 'b.txt');
  panel.screen.state = s;
  panel.setScreen(panel.screen);
  assert.deepEqual(panel.selectedFiles().map(e => e.name), ['a.txt']);
  // A new directory has no selection.
  panel.screen.state = sftpState({ cwd: '/tmp', dir: '/tmp' });
  panel.setScreen(panel.screen);
  assert.deepEqual(panel.selectedFiles(), []);
});

test('files: nothing runs while a command runs', t => {
  const { panel, app, setState } = setup(t);
  select(panel, 'a.txt');
  setState(sftpState({ ready: false }));
  for (const b of panel.element.querySelectorAll('.toolbar button, .path button')) {
    assert.ok(b.disabled, `${b.textContent} is disabled`);
  }
  assert.ok(!panel.element.querySelector('header .busy').hidden, 'busy is shown');
  row(panel, 'docs').dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
  assert.equal(app.calls.length, 0, 'no command');
});

test('files: the focus stays in the files while a command runs', t => {
  const { panel, setState } = setup(t);
  select(panel, 'a.txt');
  tool(panel, 'Delete…').focus();
  assert.equal(document.activeElement, tool(panel, 'Delete…'));
  setState(sftpState({ ready: false }));
  assert.equal(document.activeElement, row(panel, 'a.txt'), 'the selected entry has the focus');
});

test('files: a directory with an unsafe name', t => {
  const { panel } = setup(t, sftpState({ cwd: '/home/u/x\x1by', dir: '/home/u/x\x1by', cwdSafe: false }));
  const enabled = [...panel.element.querySelectorAll('.toolbar button')].filter(b => !b.disabled).map(b => b.textContent);
  assert.deepEqual(enabled, ['Up', 'Home', 'Refresh']);
  assert.equal(panel.element.querySelector('.path').textContent, '"/home/u/x\\x1by"');
  assert.match(panel.element.querySelector('.notice').textContent, /terminal/);
  select(panel, 'a.txt');
  assert.deepEqual(panel.selectedFiles(), []);
});

test('files: loading, errors, and long directories', t => {
  const { panel, setState } = setup(t, sftpState({ loading: true, entries: [] }));
  assert.match(panel.element.querySelector('.notice').textContent, /Loading/);
  // The Go app escapes the error, see errorText: it is shown as is.
  setState(sftpState({ entries: [], error: '"a\\u200bb": permission denied' }));
  assert.equal(panel.element.querySelector('.notice').textContent, "Can't read /home/u: \"a\\u200bb\": permission denied");
  setState(sftpState({ truncated: true }));
  assert.match(panel.element.querySelector('.notice').textContent, /first 4 entries/);
  setState(sftpState({ entries: [] }));
  assert.ok(panel.element.querySelector('.notice').hidden, 'no notice');
  assert.equal(panel.element.querySelector('tr.empty').textContent, 'Empty folder');
});

test('files: new folder', async t => {
  const { panel, app } = setup(t);
  tool(panel, 'New folder…').click();
  let d = await openDialog();
  fill(d, 'name', 'a/b');
  submit(d);
  await waitFor(() => status(panel).textContent.includes('"/"'), 'the error');
  assert.equal(app.calls.length, 0, 'no command');
  tool(panel, 'New folder…').click();
  d = await openDialog();
  fill(d, 'name', '-new');
  submit(d);
  assert.deepEqual(await nextCall(app), ['mkdir', '/home/u/-new']);
  // The spaces are part of the name.
  await waitFor(() => status(panel).textContent.startsWith('Done'), 'the command is done');
  tool(panel, 'New folder…').click();
  d = await openDialog();
  fill(d, 'name', ' sp ');
  submit(d);
  assert.deepEqual(await nextCall(app), ['mkdir', '/home/u/ sp ']);
});

test('files: the names that JSON changes are shown as the Go app sent them', t => {
  // "x\xff" arrives as "x\ufffd": the Go app sends how it is shown.
  const { panel, setState } = setup(t, sftpState({
    cwd: '/home/u/x\ufffd', cwdShown: '"/home/u/x\\xff"', dir: '/home/u/x\ufffd', dirShown: '"/home/u/x\\xff"', cwdSafe: false,
    entries: [entry('bad\ufffd', { safe: false, shown: '"bad\\xfe"' }), entry('ok\u200b')],
  }));
  assert.equal(panel.element.querySelector('.path').textContent, '"/home/u/x\\xff"');
  assert.deepEqual(names(panel), ['"bad\\xfe"', '"ok\\u200b"']);
  setState(sftpState({ dir: '/home/u', dirShown: '"/home/u\\xff"', entries: [], error: 'permission denied' }));
  assert.equal(panel.element.querySelector('.notice').textContent, 'Can\'t read "/home/u\\xff": permission denied');
});

test('files: the selection is of the session', t => {
  const { panel, setState } = setup(t);
  select(panel, 'a.txt');
  assert.ok(row(panel, 'a.txt').check.checked);
  // Another session, in the same folder: the files may be others.
  setState(sftpState({ session: 2 }));
  assert.ok(!row(panel, 'a.txt').check.checked, 'not selected in the other session');
  assert.ok(tool(panel, 'Delete…').disabled, 'nothing to delete');
});

test('files: upload and download', async t => {
  const { panel, app } = setup(t);
  tool(panel, 'Upload…').click();
  assert.deepEqual(await nextCall(app), ['put', '/home/u']);
  select(panel, 'a.txt', 'b.txt');
  tool(panel, 'Download').click();
  assert.deepEqual(await nextCall(app), ['get', '/home/u/a.txt', '/home/u/b.txt']);
});

test('files: rename', async t => {
  const { panel, app } = setup(t);
  select(panel, 'a.txt');
  tool(panel, 'Rename…').click();
  let d = await openDialog();
  assert.equal(title(d), 'Rename a.txt');
  fill(d, 'name', '..');
  submit(d);
  await waitFor(() => status(panel).classList.contains('error'), 'the error');
  assert.equal(app.calls.length, 0, 'no command');
  tool(panel, 'Rename…').click();
  d = await openDialog();
  fill(d, 'name', 'c.txt');
  submit(d);
  assert.deepEqual(await nextCall(app), ['mv', '-T', '-n', '/home/u/a.txt', '/home/u/c.txt']);
});

test('files: rename keeps the spaces of the name', async t => {
  const { panel, app, setState } = setup(t);
  setState(sftpState({ entries: [entry('n.txt ')] }));
  select(panel, 'n.txt ');
  // Not edited: nothing to do, even though the name ends with a space.
  tool(panel, 'Rename…').click();
  let d = await openDialog();
  submit(d);
  await waitFor(() => !document.querySelector('dialog.sshterm-gui-dialog[open]'), 'the dialog to close');
  assert.equal(app.calls.length, 0, 'no command');
  tool(panel, 'Rename…').click();
  d = await openDialog();
  fill(d, 'name', ' m.txt ');
  submit(d);
  assert.deepEqual(await nextCall(app), ['mv', '-T', '-n', '/home/u/n.txt ', '/home/u/ m.txt ']);
});

// Names with commas, or folders: the dialogs show one name per line, so that
// different selections never look the same.
test('files: delete names one per line', async t => {
  const { panel } = setup(t, sftpState({
    entries: [entry('a, b'), entry('c'), entry('a'), entry('b, c'), entry('d1', { type: 'dir' }), entry('d2', { type: 'dir' })],
  }));
  const shown = async (...names) => {
    select(panel, ...names);
    tool(panel, 'Delete…').click();
    const d = await openDialog();
    const m = messages(d);
    button(d, 'Cancel').click();
    await waitFor(() => !d.open, 'the dialog closes');
    return m;
  };
  const m1 = await shown('a, b', 'c');
  const m2 = await shown('a', 'b, c');
  assert.ok(JSON.stringify(m1) !== JSON.stringify(m2), 'different names look different');
  assert.deepEqual(m1, ['Delete these 2 items from /home/u?', 'a, b\nc']);
  select(panel, 'd1', 'd2');
  tool(panel, 'Delete…').click();
  let d = await openDialog();
  fill(d, 'recursive', true);
  submit(d);
  await waitFor(() => !d.open, 'the first dialog closes');
  d = await openDialog('the second confirmation');
  assert.deepEqual(messages(d), ['Delete these 2 folders and everything in them? This can\'t be undone.\nd1/\nd2/']);
  button(d, 'Cancel').click();
});

test('files: delete', async t => {
  const { panel, app } = setup(t);
  select(panel, 'a.txt', 'ln');
  tool(panel, 'Delete…').click();
  let d = await openDialog();
  assert.deepEqual(messages(d), ['Delete these 2 items from /home/u?', 'ln\na.txt']);
  assert.equal(d.querySelector('[name="recursive"]'), null, 'no folders, no recursive option');
  submit(d);
  assert.deepEqual(await nextCall(app), ['rm', '/home/u/ln', '/home/u/a.txt']);

  // A folder, without its contents.
  select(panel, 'docs');
  tool(panel, 'Delete…').click();
  d = await openDialog();
  assert.deepEqual(messages(d), ['Delete docs/ from /home/u?']);
  submit(d);
  assert.deepEqual(await nextCall(app), ['rm', '/home/u/docs']);

  // With its contents: a second confirmation.
  tool(panel, 'Delete…').click();
  d = await openDialog();
  fill(d, 'recursive', true);
  submit(d);
  await waitFor(() => !d.open, 'the first dialog closes');
  d = await openDialog('the second confirmation');
  assert.equal(title(d), 'Delete folders and their contents');
  submit(d);
  assert.deepEqual(await nextCall(app), ['rm', '-R', '/home/u/docs']);

  // Canceling the second confirmation runs nothing.
  tool(panel, 'Delete…').click();
  d = await openDialog();
  fill(d, 'recursive', true);
  submit(d);
  await waitFor(() => !d.open, 'the first dialog closes');
  d = await openDialog('the second confirmation');
  button(d, 'Cancel').click();
  await dialogClosed();
  noDialog();
  assert.equal(app.calls.length, 3, 'no command');

  // A folder and a file: only the folder that the confirmation names is
  // deleted with -R.
  select(panel, 'a.txt', 'docs');
  tool(panel, 'Delete…').click();
  d = await openDialog();
  fill(d, 'recursive', true);
  submit(d);
  await waitFor(() => !d.open, 'the first dialog closes');
  d = await openDialog('the second confirmation');
  assert.deepEqual(messages(d), ['Delete docs/ and everything in it? This can\'t be undone.']);
  submit(d);
  assert.deepEqual(await nextCall(app), ['rm', '-R', '/home/u/docs']);
  assert.deepEqual(await nextCall(app), ['rm', '/home/u/a.txt']);
  // The commands run only in the session, and the folder, where they were
  // prepared.
  assert.deepEqual(app.wheres.at(-1), { session: 1, cwd: '/home/u' });
});

// Enter, e.g. typed by mistake, presses the focused button: Cancel. A test
// can't send a real Enter key.
test('files: the delete dialog focuses Cancel', async t => {
  const { panel } = setup(t);
  select(panel, 'docs');
  tool(panel, 'Delete…').click();
  await openDialog();
  assert.equal(document.activeElement?.textContent, 'Cancel', 'the focus is on Cancel');
});

test('files: a dialog does nothing after the tab, the session, or the folder changed', async t => {
  const { panel, app, setState } = setup(t);
  const changed = 'The tab, the session, or the folder changed: nothing was done.';
  // check deletes a.txt, after change, in its dialog.
  const check = async (what, change) => {
    setState(sftpState());
    select(panel, 'a.txt');
    tool(panel, 'Delete…').click();
    const d = await openDialog();
    change();
    // The status of the previous case is gone.
    status(panel).textContent = '';
    submit(d);
    await waitFor(() => status(panel).textContent === changed, `the error, ${what}`);
    await dialogClosed();
    assert.deepEqual(app.calls, [], what);
  };
  // E.g. another tab shows the file that it viewed.
  const other = { app: new FakeApp(), term: fakeTerm(), state: sftpState() };
  await check('another tab', () => panel.setScreen(other));
  assert.deepEqual(other.app.calls, []);
  // Another session starts in the same folder.
  await check('another session', () => setState(sftpState({ session: 2 })));
  // The same session, in another folder.
  await check('another folder', () => setState(sftpState({ cwd: '/tmp', dir: '/tmp' })));
});

test('files: permissions', async t => {
  const { panel, app } = setup(t, sftpState({
    entries: [
      entry('a', { perm: 0o1640 }),
      entry('b', { perm: 0o2600 }),
      entry('c', { perm: 0o640 }),
      entry('d', { perm: 0o600 }),
      entry('l', { type: 'link', link: 'a', linkType: 'file', perm: 0o777 }),
    ],
  }));
  const box = (d, name) => d.querySelector(`[name="${name}"]`);

  // Only the bits that were changed are changed, on each item, with a
  // symbolic mode, which keeps the others, and the special bits.
  select(panel, 'a', 'b');
  tool(panel, 'Permissions…').click();
  let d = await openDialog();
  assert.ok(box(d, 'ur').checked && !box(d, 'ur').indeterminate, 'all of them');
  assert.ok(box(d, 'gr').indeterminate, 'some of them');
  assert.ok(!box(d, 'ox').checked && !box(d, 'ox').indeterminate, 'none of them');
  fill(d, 'ox', true);
  submit(d);
  assert.deepEqual(await nextCall(app), ['chmod', 'o+x', '/home/u/a', '/home/u/b']);
  await dialogClosed();

  // A mixed box that is clicked applies to all; the items that the listing
  // says don't change are left out.
  select(panel, 'a', 'b', 'c', 'd');
  tool(panel, 'Permissions…').click();
  d = await openDialog();
  box(d, 'gr').click();
  assert.ok(box(d, 'gr').checked && !box(d, 'gr').indeterminate);
  submit(d);
  assert.deepEqual(await nextCall(app), ['chmod', 'g+r', '/home/u/b', '/home/u/d']);
  await dialogClosed();

  // Added and removed bits, of several classes.
  select(panel, 'c');
  tool(panel, 'Permissions…').click();
  d = await openDialog();
  fill(d, 'ux', true);
  fill(d, 'uw', false);
  fill(d, 'gr', false);
  submit(d);
  assert.deepEqual(await nextCall(app), ['chmod', 'u+x-w,g-r', '/home/u/c']);
  await dialogClosed();

  // Nothing changed: no command.
  select(panel, 'c');
  tool(panel, 'Permissions…').click();
  d = await openDialog();
  submit(d);
  await dialogClosed();
  assert.equal(app.calls.length, app.seen);

  // chmod would change the target of a link.
  select(panel, 'l');
  assert.ok(tool(panel, 'Permissions…').disabled, 'a link');
  select(panel, 'a', 'l');
  assert.ok(tool(panel, 'Permissions…').disabled, 'with a link');
});

test('files: many items are changed in several commands', async t => {
  // The app quotes names like strconv.Quote: "\"" for ", "\u200b" for a
  // zero-width space.
  const entries = Array.from({ length: 120 }, (_, i) => entry(`${(['x', '"', '\u200b'][i % 3]).repeat(60)}-${String(i).padStart(3, '0')}`));
  const { panel, app } = setup(t, sftpState({ entries }));
  select(panel, ...entries.map(e => e.name));
  tool(panel, 'Delete…').click();
  submit(await openDialog());
  const quote = goQuote;
  const paths = [];
  let commands = 0;
  while (paths.length < entries.length) {
    const argv = await nextCall(app);
    commands++;
    assert.equal(argv[0], 'rm');
    assert.ok(argv.length > 2, 'a batch');
    const line = argv.map(quote).join(' ');
    assert.ok([...line].length <= 4096, `line of ${line.length}`);
    paths.push(...argv.slice(1));
  }
  assert.ok(commands > 2, `${commands} commands`);
  assert.deepEqual(paths.toSorted(), entries.map(e => '/home/u/' + e.name).toSorted());
});

// Between the commands of a batch, the sftp> prompt is ready, but the
// panel stays busy: a click would run before the next command, which would
// then stop.
test('files: the panel stays busy during a batch', async t => {
  const entries = Array.from({ length: 120 }, (_, i) => entry(`${'x'.repeat(60)}-${String(i).padStart(3, '0')}`));
  const { panel, app } = setup(t, sftpState({ entries }));
  const pending = [];
  app.result = () => new Promise(resolve => pending.push(resolve));
  select(panel, ...entries.map(e => e.name));
  tool(panel, 'Delete…').click();
  submit(await openDialog());
  let commands = 0;
  for (;;) {
    await nextCall(app);
    commands++;
    // The fake app's state is always ready.
    assert.ok(tool(panel, 'Refresh').disabled, `busy during command ${commands}`);
    const n = app.calls.length;
    pending.shift()();
    // The next command, or the end of the batch.
    await waitFor(() => app.calls.length > n || !tool(panel, 'Refresh').disabled, 'the next command');
    if (app.calls.length === n) break;
    assert.ok(tool(panel, 'Refresh').disabled, `busy after command ${commands}`);
  }
  assert.ok(commands > 1, `${commands} commands`);
  assert.equal(status(panel).textContent, 'Done: ' + commandLabel(app.calls.at(-1)));
});

// The tab can be closed, or another one selected, while a dialog is open:
// its command isn't run, and nothing fails.
test('files: a dialog that outlives its tab runs nothing', async t => {
  for (const [what, run] of [
    ['chmod', p => p.chmod()],
    ['delete', p => p.deleteFiles()],
    ['delete -R', p => p.deleteFiles()],
  ]) {
    const { panel, app } = setup(t);
    select(panel, what === 'delete -R' ? 'docs' : 'a.txt');
    const done = run(panel);
    let d = await openDialog();
    if (what === 'chmod') fill(d, 'ox', true);
    if (what === 'delete -R') fill(d, 'recursive', true);
    panel.setScreen(null);
    submit(d);
    if (what === 'delete -R') {
      await waitFor(() => !d.open, 'the first dialog closes');
      submit(await openDialog('the second confirmation'));
    }
    await done;
    assert.equal(app.calls.length, 0, `${what}: no command`);
    assert.equal(status(panel).textContent, 'The tab, the session, or the folder changed: nothing was done.', what);
    closeDialogs();
  }
});

// A path button is replaced when the state changes, e.g. when its cd runs:
// the focus goes to the files, not to the page.
test('files: the focus stays in the panel after a path button', async t => {
  const { panel, app, setState } = setup(t);
  const home = [...panel.element.querySelectorAll('.path button')].find(b => b.textContent === 'home');
  home.focus();
  home.click();
  assert.deepEqual(await nextCall(app), ['cd', '/home']);
  setState(sftpState({ ready: false }));
  assert.ok(panel.element.contains(document.activeElement), 'in the panel');
  assert.ok(panel.element.querySelector('table.files tbody').contains(document.activeElement), 'on the files');
});

test('files: the width of another tab, older, is not applied', async t => {
  const { panel, setState } = setup(t, sftpState({}, { filesWidth: 300 }));
  const root = document.documentElement;
  t.cleanup(() => root.style.removeProperty('--sshterm-files-width'));
  const width = () => root.style.getPropertyValue('--sshterm-files-width');
  assert.equal(width(), '300px');
  // Another tab, during its sftp session: its state has the width saved
  // before.
  const other = { app: new FakeApp(), term: fakeTerm(), state: sftpState({}, { filesWidth: 300 }) };
  panel.setScreen(other);
  // The first tab saves another width.
  setState(sftpState({}, { filesWidth: 500 }));
  assert.equal(width(), '500px');
  panel.setScreen(other);
  assert.equal(width(), '500px', 'not the older one');
  // The other tab's state has it, after its session.
  other.state = sftpState({}, { filesWidth: 500 });
  panel.setScreen(other);
  assert.equal(width(), '500px');
  // Another window saves another width.
  other.state = sftpState({}, { filesWidth: 400 });
  panel.setScreen(other);
  assert.equal(width(), '400px');
});

test('files: a new tab keeps a width that is not saved yet', async t => {
  const { panel, app, setState } = setup(t, sftpState({}, { filesWidth: 300 }));
  const root = document.documentElement;
  t.cleanup(() => root.style.removeProperty('--sshterm-files-width'));
  const width = () => root.style.getPropertyValue('--sshterm-files-width');
  assert.equal(width(), '300px');
  if (window.matchMedia('(max-width: 700px)').matches) t.skip('the window is too narrow to save a width');
  const splitter = panel.element.querySelector('.splitter');
  splitter.focus();
  splitter.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
  await waitFor(() => app.widths, 'the width is saved');
  const w = parseInt(width(), 10);
  assert.ok(w > 300, `width ${w}`);
  // During the sftp session, the app hasn't saved it: the state of a new
  // tab has the width saved before.
  const first = panel.screen;
  const other = { app: new FakeApp(), term: fakeTerm(), state: sftpState({}, { filesWidth: 300 }) };
  panel.setScreen(other);
  assert.equal(width(), w + 'px', 'not the one saved before');
  panel.setScreen(first);
  assert.equal(width(), w + 'px');
  // After the session, the states have it.
  setState(sftpState({}, { filesWidth: w }));
  other.state = sftpState({}, { filesWidth: w });
  panel.setScreen(other);
  assert.equal(width(), w + 'px');
  // Another window saves another width.
  other.state = sftpState({}, { filesWidth: 400 });
  panel.setScreen(other);
  assert.equal(width(), '400px');
});

test('files: a failed command shows its error', async t => {
  const { panel, app } = setup(t);
  // The Go app escapes its errors, see errorText: they are shown as is.
  app.result = () => Promise.reject(new Error('"a\\u200bb": no such file'));
  tool(panel, 'Refresh').click();
  await waitFor(() => status(panel).classList.contains('error'), 'the error');
  assert.equal(status(panel).textContent, '"a\\u200bb": no such file');
});

test('files: the panel docks when the session starts, and closes when it ends', async t => {
  const { panel, app, docks, setState } = setup(t, state());
  panel.setOpen(false);
  assert.deepEqual(docks, []);
  let end;
  app.result = () => new Promise(resolve => {
    end = resolve;
  });
  const done = panel.run(['sftp', 'u@host']);
  assert.deepEqual(await nextCall(app), ['sftp', 'u@host']);
  assert.equal(app.prompts.at(-1), undefined, 'at the main prompt');
  assert.ok(panel.element.hidden, 'closed while connecting');
  setState(sftpState());
  assert.ok(!panel.element.hidden, 'open as the file manager');
  assert.ok(panel.element.classList.contains('files'));
  assert.deepEqual(docks, [true]);
  // The user closes it, and opens it again.
  panel.setOpen(false);
  assert.deepEqual(docks, [true, false]);
  panel.openConnect();
  assert.deepEqual(docks, [true, false, true]);
  assert.equal(document.activeElement, row(panel, 'docs'), 'the focus is on the files');
  // The session ends.
  setState(state({ ready: false }));
  end();
  await done;
  setState(state());
  assert.ok(panel.element.hidden, 'closed');
  assert.ok(!panel.element.classList.contains('files'));
  assert.deepEqual(docks, [true, false, true, false]);
  // A session that the user starts in the terminal doesn't open the panel.
  setState(sftpState());
  assert.ok(panel.element.hidden, 'still closed');
  assert.deepEqual(docks, [true, false, true, false]);
});

test('files: a failed connection doesn\'t open the file manager later', async t => {
  const { panel, app, setState } = setup(t, state());
  panel.setOpen(false);
  app.result = () => Promise.reject(new Error('connection refused'));
  await panel.run(['sftp', 'u@host']);
  setState(sftpState());
  assert.ok(panel.element.hidden, 'closed');
});

test('files: the app reads the files only while they are shown', t => {
  const { panel, app, setState } = setup(t);
  assert.deepEqual(app.shown, [true]);
  panel.setOpen(false);
  assert.deepEqual(app.shown, [true, false]);
  panel.setOpen(true);
  assert.deepEqual(app.shown, [true, false, true]);
  // Another tab, with its own session.
  const other = { app: new FakeApp(), term: fakeTerm(), state: sftpState() };
  panel.setScreen(other);
  assert.deepEqual(app.shown, [true, false, true, false]);
  assert.deepEqual(other.app.shown, [true]);
  // A tab without a session.
  const third = { app: new FakeApp(), term: fakeTerm(), state: state() };
  panel.setScreen(third);
  assert.deepEqual(other.app.shown, [true, false]);
  assert.deepEqual(third.app.shown, []);
  // The file manager closed: it would cover the terminal.
  assert.ok(panel.element.hidden);
  // A tab whose app is done has no app.
  panel.setScreen(other);
  panel.setOpen(true);
  delete other.app;
  setState(sftpState());
  assert.deepEqual(app.shown, [true, false, true, false, true]);
});

test('files: the entries of the previous directory can\'t be used', async t => {
  const { panel, app, setState } = setup(t);
  select(panel, 'a.txt');
  // After cd, the state has the new directory before its entries.
  setState(sftpState({ cwd: '/home/u/docs', loading: true }));
  assert.ok(panel.element.querySelector('table.files tbody').classList.contains('stale'), 'stale');
  assert.deepEqual(panel.selectedFiles(), []);
  select(panel, 'a.txt');
  assert.deepEqual(panel.selectedFiles(), [], "the old entries can't be selected");
  row(panel, 'docs').dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
  assert.equal(app.calls.length, 0, 'no command');
  for (const l of ['Download', 'Rename…', 'Permissions…', 'Delete…']) {
    assert.ok(tool(panel, l).disabled, `${l} is disabled`);
  }
  // New folder and Upload are in the current directory.
  tool(panel, 'Upload…').click();
  assert.deepEqual(await nextCall(app), ['put', '/home/u/docs']);
  // The entries of the new directory.
  setState(sftpState({ cwd: '/home/u/docs', dir: '/home/u/docs', entries: [entry('x')] }));
  select(panel, 'x');
  tool(panel, 'Download').click();
  assert.deepEqual(await nextCall(app), ['get', '/home/u/docs/x']);
});

test('files: the splitter resizes the file manager', async t => {
  const { panel, docks } = setup(t);
  const root = document.documentElement;
  t.cleanup(() => {
    root.style.removeProperty('--sshterm-files-width');
    root.style.removeProperty('--sshterm-files-height');
  });
  const splitter = panel.element.querySelector('.splitter');
  assert.ok(splitter, 'no splitter');
  assert.equal(splitter.getAttribute('role'), 'separator');
  const narrow = window.matchMedia('(max-width: 700px)').matches;
  const prop = narrow ? '--sshterm-files-height' : '--sshterm-files-width';
  const before = narrow ? panel.element.getBoundingClientRect().height : panel.element.getBoundingClientRect().width;
  splitter.focus();
  splitter.dispatchEvent(new KeyboardEvent('keydown', { key: narrow ? 'ArrowUp' : 'ArrowLeft', bubbles: true }));
  const size = parseInt(root.style.getPropertyValue(prop), 10);
  assert.ok(size > before, `the size grows: ${before} -> ${size}`);
  // The terminal is fitted again.
  await waitFor(() => docks.length === 2, 'onDock');
  assert.deepEqual(docks, [true, true]);
  // It can't take all the room.
  for (let i = 0; i < 100; i++) {
    splitter.dispatchEvent(new KeyboardEvent('keydown', { key: narrow ? 'ArrowUp' : 'ArrowLeft', bubbles: true }));
  }
  const max = parseInt(root.style.getPropertyValue(prop), 10);
  assert.ok(max <= (narrow ? window.innerHeight - 100 : window.innerWidth - 160), `max ${max}`);
});

test('files: the width is saved, and the saved width is applied', async t => {
  const { panel, app, docks, setState } = setup(t);
  const root = document.documentElement;
  t.cleanup(() => {
    root.style.removeProperty('--sshterm-files-width');
    root.style.removeProperty('--sshterm-files-height');
  });
  const width = () => root.style.getPropertyValue('--sshterm-files-width');
  // The saved width, e.g. when the page loads.
  setState(sftpState({}, { filesWidth: 300 }));
  assert.equal(width(), '300px');
  await waitFor(() => docks.length >= 2, 'onDock');
  if (window.matchMedia('(max-width: 700px)').matches) t.skip('the window is too narrow to save a width');

  // The user resizes it: the width is saved when they stop.
  const splitter = panel.element.querySelector('.splitter');
  splitter.focus();
  splitter.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
  splitter.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
  assert.equal(app.widths, undefined, 'not saved yet');
  await waitFor(() => app.widths, 'the width is saved');
  const w = parseInt(width(), 10);
  assert.deepEqual(app.widths, [w]);
  assert.ok(w > 300, `width ${w}`);
  // Back to the width that the state has: during a session, the state has
  // the width saved before, and the app would save the other one after it.
  splitter.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
  splitter.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
  assert.equal(width(), '300px');
  await waitFor(() => app.widths.length === 2, 'the width is saved again');
  assert.deepEqual(app.widths, [w, 300]);
  splitter.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
  splitter.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
  await waitFor(() => app.widths.length === 3, 'the width is saved again');
  // The state has it once it is saved: nothing changes.
  setState(sftpState({}, { filesWidth: w }));
  assert.equal(width(), w + 'px');
  // Another window saved another width.
  setState(sftpState({}, { filesWidth: 400 }));
  assert.equal(width(), '400px');
  // None, e.g. after db wipe: the default width.
  setState(sftpState());
  assert.equal(width(), '');
  assert.deepEqual(app.widths, [w, 300, w], 'nothing else is saved');
});

const enc = new TextEncoder();

function viewFile(overrides = {}) {
  return { name: 'a.txt', path: '/home/u/a.txt', pathSafe: true, size: 5, session: 1, ...overrides };
}

test('files: the keyboard on a checkbox, and the focus after an update', async t => {
  const { panel, app, setState } = setup(t);
  // Clicking a checkbox gives it the focus: the keys work there too.
  row(panel, 'a.txt').check.focus();
  key('ArrowDown');
  assert.equal(document.activeElement, row(panel, 'b.txt'));
  row(panel, 'a.txt').check.focus();
  key('Enter');
  assert.deepEqual(await nextCall(app), ['view', '/home/u/a.txt']);
  // Space toggles the checkbox itself.
  const space = new KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
  assert.ok(row(panel, 'a.txt').check.dispatchEvent(space), 'Space is not canceled');
  // An update keeps the focus on the checkbox of the same entry.
  const s = sftpState();
  s.sftp.entries = [...s.sftp.entries, entry('c.txt')];
  setState(s);
  assert.equal(document.activeElement, row(panel, 'a.txt').check);
  // And on the row.
  row(panel, 'b.txt').focus();
  setState(sftpState());
  assert.equal(document.activeElement, row(panel, 'b.txt'));
  // The folder is empty now: the focus stays in the panel.
  setState(sftpState({ entries: [] }));
  assert.equal(document.activeElement, panel.closeButton);
});

test('files: another tab in the same folder has its own selection', async t => {
  const { panel } = setup(t);
  select(panel, 'a.txt');
  assert.ok(row(panel, 'a.txt').check.checked);
  assert.ok(!tool(panel, 'Delete…').disabled);
  // The same state, in another tab.
  const other = { app: new FakeApp(), term: fakeTerm(), state: sftpState() };
  panel.setScreen(other);
  assert.ok(!row(panel, 'a.txt').check.checked, 'not selected in the other tab');
  assert.ok(tool(panel, 'Delete…').disabled, 'nothing to delete');
});

test('view: what the content is', () => {
  assert.equal(classifyContent(enc.encode('héllo\n')).kind, 'text');
  assert.equal(classifyContent(enc.encode('héllo\n')).text, 'héllo\n');
  assert.equal(classifyContent(new Uint8Array([])).kind, 'text');
  assert.deepEqual(classifyContent(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1])), { kind: 'image', format: 'png' });
  assert.deepEqual(classifyContent(new Uint8Array([0xff, 0xd8, 0xff, 0xe0])), { kind: 'image', format: 'jpeg' });
  assert.deepEqual(classifyContent(enc.encode('GIF89a...')), { kind: 'image', format: 'gif' });
  assert.deepEqual(classifyContent(enc.encode('GIF87a...')), { kind: 'image', format: 'gif' });
  // A RIFF file that isn't WebP, e.g. a sound, isn't an image.
  assert.equal(classifyContent(enc.encode('RIFF\0\0\0\0WAVEfmt ')).kind, 'binary');
  // Signatures cut short aren't images.
  assert.equal(classifyContent(enc.encode('GIF8')).kind, 'text');
  assert.equal(classifyContent(enc.encode('RIFF\0\0\0\0WEB')).kind, 'binary');
  assert.equal(classifyContent(new Uint8Array([0xff, 0xd8])).kind, 'binary');
  assert.deepEqual(classifyContent(enc.encode('RIFF\0\0\0\0WEBPVP8 ')), { kind: 'image', format: 'webp' });
  // The type isn't taken from the name: an SVG is text.
  assert.equal(classifyContent(enc.encode('<svg onload="alert(1)"/>')).kind, 'text');
  assert.equal(classifyContent(enc.encode('a\0b')).kind, 'binary');
  assert.equal(classifyContent(new Uint8Array([0x61, 0xff, 0x62])).kind, 'binary');
});

test('view: control and bidi characters are visible', () => {
  assert.equal(viewText('a\r\nb\tc\n'), 'a\nb\tc\n');
  assert.equal(viewText('\x1b[2J\x07\x00\x7f\rx'), '␛[2J␇␀␡␍x');
  assert.equal(viewText('if (admin\u202e \u2066// x\u2069\u2066) {'), 'if (admin⟦U+202E⟧ ⟦U+2066⟧// x⟦U+2069⟧⟦U+2066⟧) {');
  assert.equal(viewText('\u0085\u200e\u200f\u061c'), '⟦U+0085⟧⟦U+200E⟧⟦U+200F⟧⟦U+061C⟧');
  assert.equal(viewText('héllo wörld ✓'), 'héllo wörld ✓');
});

test('view: the dialog shows text as text', async t => {
  t.cleanup(closeDialogs);
  const text = '<img src=x onerror="window.pwned=1">\n\x1b]0;title\x07\u202eabc\n';
  const done = viewDialog({ file: viewFile({ name: 'evil\x1b.txt', path: '/home/u/evil\x1b.txt' }), content: enc.encode(text) });
  const d = await openDialog();
  assert.equal(title(d), '"evil\\x1b.txt"');
  const pre = d.querySelector('pre.view-text');
  assert.ok(pre, 'no text');
  assert.equal(pre.children.length, 0, 'only text');
  assert.equal(pre.textContent, '<img src=x onerror="window.pwned=1">\n␛]0;title␇⟦U+202E⟧abc\n');
  assert.equal(d.querySelector('img'), null);
  assert.match(d.querySelector('.help').textContent, /^"\/home\/u\/evil\\x1b\.txt" · /);
  // No download without onDownload.
  assert.deepEqual([...d.querySelectorAll('button')].map(b => b.textContent), ['Close']);
  button(d, 'Close').click();
  await done;
  noDialog();
});

test('view: long text, images, and other files', async t => {
  t.cleanup(closeDialogs);
  let done = viewDialog({ file: viewFile(), content: enc.encode('x'.repeat(viewTextLimit + 10)) });
  let d = await openDialog();
  assert.equal(d.querySelector('pre.view-text').textContent.length, viewTextLimit);
  assert.match(d.textContent, /Only the first/);
  d.close();
  await done;
  // A character outside the BMP, a surrogate pair, at the limit isn't cut.
  done = viewDialog({ file: viewFile(), content: enc.encode('x'.repeat(viewTextLimit - 1) + '\u{1f600}' + 'x'.repeat(10)) });
  d = await openDialog();
  const shown = d.querySelector('pre.view-text').textContent;
  assert.equal(shown.length, viewTextLimit - 1);
  assert.ok(!/[\ud800-\udfff]/.test(shown), 'no lone surrogate');
  d.close();
  await done;

  // An image is decoded from its bytes, whatever its name: these are
  // invalid.
  done = viewDialog({ file: viewFile({ name: 'p.txt' }), content: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) });
  d = await openDialog();
  assert.equal(d.querySelector('pre'), null);
  await waitFor(() => messages(d).length, 'the error');
  assert.match(messages(d)[0], /^No preview available: invalid png image/);
  d.close();
  await done;

  let downloads = 0;
  done = viewDialog({ file: viewFile(), content: new Uint8Array([1, 0, 2]), onDownload: () => downloads++ });
  d = await openDialog();
  assert.match(messages(d)[0], /No preview/);
  button(d, 'Download').click();
  await done;
  assert.equal(downloads, 1);
});

test('view: the panel shows the files of the view command', async t => {
  const { panel, app } = setup(t);
  // The Download button gets the file at the sftp prompt.
  panel.view(viewFile(), enc.encode('hello'));
  let d = await openDialog();
  assert.equal(d.querySelector('pre.view-text').textContent, 'hello');
  button(d, 'Download').click();
  assert.deepEqual(await nextCall(app), ['get', '/home/u/a.txt']);
  assert.equal(app.prompts.at(-1), 'sftp');
  assert.deepEqual(app.wheres.at(-1), { session: 1, cwd: '/home/u' });
  d.close();
  // Not in another session: the path may be another file.
  panel.view(viewFile({ session: 2 }), enc.encode('hello'));
  d = await openDialog();
  const n = app.calls.length;
  button(d, 'Download').click();
  await sleep(50);
  assert.equal(app.calls.length, n);
  assert.match(status(panel).textContent, /session/);
  d.close();
  // Not in another tab, after the dialog opened.
  panel.view(viewFile(), enc.encode('hello'));
  d = await openDialog();
  const other = { app: new FakeApp(), term: fakeTerm(), state: sftpState() };
  panel.setScreen(other);
  button(d, 'Download').click();
  await sleep(50);
  assert.equal(app.calls.length, n, 'not in the first tab');
  assert.equal(other.app.calls.length, 0, 'not in the other tab');
  assert.match(status(panel).textContent, /tab/);
  d.close();
  // Not when the path can't be typed.
  panel.view(viewFile({ path: '/home/u/a\x1b', pathSafe: false }), enc.encode('hello'));
  d = await openDialog();
  assert.deepEqual([...d.querySelectorAll('button')].map(b => b.textContent), ['Close']);
  d.close();
});

test('view: the View button', async t => {
  const { panel, app } = setup(t);
  assert.ok(tool(panel, 'View').disabled);
  select(panel, 'docs');
  assert.ok(tool(panel, 'View').disabled, "folders aren't viewed");
  select(panel, 'a.txt', 'b.txt');
  assert.ok(tool(panel, 'View').disabled, 'one file at a time');
  select(panel, 'b.txt');
  tool(panel, 'View').click();
  assert.deepEqual(await nextCall(app), ['view', '/home/u/b.txt']);
  // Enter on a file.
  row(panel, 'a.txt').focus();
  key('Enter');
  assert.deepEqual(await nextCall(app), ['view', '/home/u/a.txt']);
});

// encodeImage returns a w×h image, with a different color in each quadrant,
// encoded by the browser as type.
async function encodeImage(w, h, type) {
  const c = new OffscreenCanvas(w, h);
  const ctx = c.getContext('2d');
  const colors = ['#000000', '#ff0000', '#00ff00', '#0000ff'];
  colors.forEach((color, i) => {
    ctx.fillStyle = color;
    ctx.fillRect((i % 2) * w / 2, Math.floor(i / 2) * h / 2, w / 2, h / 2);
  });
  const blob = await c.convertToBlob({ type, quality: 0.95 });
  return new Uint8Array(await blob.arrayBuffer());
}

// pixel returns the color of the canvas at (x, y), as a fraction of its
// size.
function pixel(canvas, x, y) {
  const d = canvas.getContext('2d').getImageData(Math.floor(x * canvas.width), Math.floor(y * canvas.height), 1, 1).data;
  return [...d];
}

function near(got, want) {
  return got.every((v, i) => Math.abs(v - want[i]) < 40);
}

test('view: images are decoded in the worker', async t => {
  t.cleanup(closeDialogs);
  for (const [type, format] of [['image/png', 'PNG'], ['image/jpeg', 'JPEG'], ['image/webp', 'WEBP']]) {
    const content = await encodeImage(200, 100, type);
    const done = viewDialog({ file: viewFile({ name: 'a.txt' }), content });
    const d = await openDialog();
    const info = d.querySelector('.view-controls .help');
    await waitFor(() => info.textContent, `the ${format} image`);
    assert.equal(info.textContent, `200 × 100 · ${format}`);
    const canvas = d.querySelector('canvas');
    // Not larger than the image.
    assert.ok(canvas.width <= 200 && canvas.height <= 100 && canvas.width > 0, `${canvas.width}×${canvas.height}`);
    assert.ok(near(pixel(canvas, 0.25, 0.25), [0, 0, 0, 255]), `${format} top left ${pixel(canvas, 0.25, 0.25)}`);
    assert.ok(near(pixel(canvas, 0.75, 0.25), [255, 0, 0, 255]), `${format} top right ${pixel(canvas, 0.75, 0.25)}`);
    assert.ok(near(pixel(canvas, 0.25, 0.75), [0, 255, 0, 255]), `${format} bottom left ${pixel(canvas, 0.25, 0.75)}`);
    assert.ok(near(pixel(canvas, 0.75, 0.75), [0, 0, 255, 255]), `${format} bottom right ${pixel(canvas, 0.75, 0.75)}`);
    // It fits: there is no other size.
    assert.ok(button(d, 'Actual size').hidden);
    d.close();
    await done;
  }
});

// fakeWorker replaces the Worker of the previews with one whose replies are
// those of reply, a function of the request that returns a result, or
// 'error' to fire an error event, or 'none' to not reply.
function fakeWorker(t, reply) {
  const real = globalThis.Worker;
  const workers = [];
  globalThis.Worker = class {
    constructor() {
      workers.push(this);
    }
    postMessage(msg) {
      setTimeout(() => {
        const r = reply(msg, this);
        if (r === 'error') this.onerror?.(new Event('error'));
        else if (r !== 'none') this.onmessage?.({ data: r });
      }, 0);
    }
    terminate() {
      this.terminated = true;
    }
  };
  t.cleanup(() => {
    globalThis.Worker = real;
  });
  return workers;
}

test('view: the preview fails, instead of loading forever', async t => {
  t.cleanup(closeDialogs);
  const content = await encodeImage(20, 10, 'image/png');
  const preview = async () => {
    const done = viewDialog({ file: viewFile({ name: 'a.png' }), content });
    const d = await openDialog();
    return { d, done };
  };
  const decoded = { width: 2, height: 1, rgba: new Uint8ClampedArray(8), imageWidth: 4000, imageHeight: 2000, format: 'PNG' };
  // A reply that isn't an image.
  let workers = fakeWorker(t, () => ({ width: 2, height: 1, rgba: new Uint8ClampedArray(3) }));
  let { d, done } = await preview();
  await waitFor(() => d.querySelector('.message'), 'the error');
  assert.match(d.querySelector('.message').textContent, /^No preview available: /);
  assert.equal(d.querySelector('.view-image'), null, 'no more Loading…');
  assert.ok(workers[0].terminated);
  d.close();
  await done;
  // The worker fails while no request waits: the next one fails at once.
  workers = fakeWorker(t, (msg, w) => {
    if (msg.op === 'decode') {
      setTimeout(() => w.onerror(new Event('error')), 10);
      return decoded;
    }
    return 'none';
  });
  ({ d, done } = await preview());
  await waitFor(() => !button(d, 'Actual size').hidden, 'the image');
  await new Promise(r => setTimeout(r, 50));
  button(d, 'Actual size').click();
  await waitFor(() => d.querySelector('.message'), 'the error');
  assert.equal(d.querySelector('.message').textContent, 'No preview available: the preview failed to load.');
  d.close();
  await done;
});

test('view: large images are fitted, and shown at their actual size', async t => {
  t.cleanup(closeDialogs);
  // Larger than the box: the size of the rendering is checked by the Go
  // tests, see TestRenderSize.
  const content = await encodeImage(2400, 1800, 'image/png');
  const done = viewDialog({ file: viewFile({ name: 'big.png' }), content });
  const d = await openDialog();
  const info = d.querySelector('.view-controls .help');
  await waitFor(() => info.textContent, 'the image');
  assert.equal(info.textContent, '2400 × 1800 · PNG');
  const box = d.querySelector('.view-image').getBoundingClientRect();
  const canvas = d.querySelector('canvas');
  const dpr = window.devicePixelRatio || 1;
  // It fits in the box, and keeps its proportions.
  assert.ok(canvas.width <= Math.round(box.width * dpr) && canvas.height <= Math.round(box.height * dpr), `${canvas.width}×${canvas.height} in ${box.width}×${box.height}`);
  assert.ok(Math.abs(canvas.width / canvas.height - 4 / 3) < 0.02, `${canvas.width}×${canvas.height}`);
  const fitted = canvas.width;
  // The actual size, at the center: the 4 quadrants meet there.
  const zoom = button(d, 'Actual size');
  assert.ok(!zoom.hidden);
  zoom.click();
  await waitFor(() => canvas.width !== fitted, 'the actual size');
  assert.equal(button(d, 'Fit').textContent, 'Fit');
  assert.equal(canvas.width, Math.min(2400, Math.round(box.width * dpr)));
  assert.ok(near(pixel(canvas, 0.25, 0.25), [0, 0, 0, 255]), `top left ${pixel(canvas, 0.25, 0.25)}`);
  assert.ok(near(pixel(canvas, 0.75, 0.75), [0, 0, 255, 255]), `bottom right ${pixel(canvas, 0.75, 0.75)}`);
  // Moved to the right with the keys: the right half is red and blue.
  const region = d.querySelector('.view-image');
  for (let i = 0; i < 40; i++) {
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
  }
  await waitFor(() => near(pixel(canvas, 0.1, 0.25), [255, 0, 0, 255]), 'the right of the image');
  button(d, 'Fit').click();
  assert.equal(canvas.width, fitted);
  d.close();
  await done;
});

test('view: the preview cache', () => {
  const c = new PreviewCache(100);
  const f = (path, size = 40, mtime = 1, session = 1) => ({ path, size, mtime, session });
  const bytes = n => new Uint8Array(n);
  assert.equal(c.get(f('/a')), undefined);
  const a = c.put(f('/a'), bytes(40));
  c.put(f('/b'), bytes(40));
  assert.equal(c.get(f('/a')), a);
  // Another size or time is another file.
  assert.equal(c.get(f('/a', 41)), undefined);
  assert.equal(c.get(f('/a', 40, 2)), undefined);
  // Full: /b was used the longest ago.
  c.put(f('/c'), bytes(40));
  assert.equal(c.get(f('/b')), undefined);
  assert.ok(c.get(f('/a')) && c.get(f('/c')));
  assert.equal(c.bytes, 80);
  // Too large.
  assert.equal(c.put(f('/d', 101), bytes(101)), null);
  assert.equal(c.bytes, 80);
  // The fitted rendering counts, and may evict.
  c.setFitted(a, { imageData: new ImageData(4, 2), info: {} });
  assert.equal(c.bytes, 40 + 32);
  assert.equal(c.get(f('/c')), undefined, '/c was evicted');
  assert.ok(c.get(f('/a')).fitted);
  // An entry larger than the cache, with its rendering, goes.
  const d = c.put(f('/d'), bytes(40));
  c.setFitted(d, { imageData: new ImageData(4, 4), info: {} });
  assert.equal(c.get(f('/d')), undefined);
  // Another session empties it.
  assert.equal(c.get(f('/a', 40, 1, 2)), undefined);
  assert.equal(c.bytes, 0);
});

test('view: the panel shows a file again from the cache', async t => {
  const { panel, screen } = setup(t);
  const file = viewFile({ size: 5, mtime: 100, session: 1 });
  // Not in the cache yet.
  assert.equal(panel.view(file, null), false);
  noDialog();
  assert.equal(panel.view(file, enc.encode('hello')), true);
  let d = await openDialog();
  d.close();
  await dialogClosed();
  assert.equal(panel.view(file, null), true);
  d = await openDialog();
  assert.equal(d.querySelector('pre.view-text').textContent, 'hello');
  d.close();
  await dialogClosed();
  // The file changed.
  assert.equal(panel.view({ ...file, mtime: 101 }, null), false);
  // It changed while it was read: it isn't kept.
  const growing = { ...file, path: '/home/u/log' };
  panel.view(growing, enc.encode('hello world'));
  (await openDialog()).close();
  assert.equal(panel.view(growing, null), false);
  // A path that isn't safe may not be the path on the server.
  const unsafe = { ...file, path: '/home/u/\ufffd', pathSafe: false };
  panel.view(unsafe, enc.encode('hello'));
  (await openDialog()).close();
  assert.equal(panel.view(unsafe, null), false);
  // The cache is the tab's.
  assert.ok(screen.previewCache.bytes > 0);
});

test('view: a cached image is shown at once', async t => {
  const { panel } = setup(t);
  const content = await encodeImage(200, 100, 'image/png');
  const file = viewFile({ name: 'p.png', path: '/home/u/p.png', size: content.byteLength, mtime: 1, session: 1 });
  panel.view(file, content);
  let d = await openDialog();
  await waitFor(() => d.querySelector('.view-controls .help').textContent, 'the image');
  d.close();
  await dialogClosed();
  // The content wasn't given to the worker: it is still in the cache.
  assert.equal(panel.screen.previewCache.get(file).content.byteLength, content.byteLength);
  assert.equal(panel.view(file, null), true);
  d = await openDialog();
  // Drawn before the worker answers.
  const canvas = d.querySelector('canvas');
  assert.equal(canvas.width, 200);
  assert.equal(d.querySelector('.view-controls .help').textContent, '200 × 100 · PNG');
  assert.ok(near(pixel(canvas, 0.75, 0.75), [0, 0, 255, 255]), `${pixel(canvas, 0.75, 0.75)}`);
  d.close();
});
