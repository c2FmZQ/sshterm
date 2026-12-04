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

// The tests of ssh.mjs. Importing it loads ssh.wasm, the real app. Most tests
// replace it with fake apps. The xterm workarounds, the toasts, and pasting
// are tested by the wasm tests, in go/internal/tests.

import { TabManager, sanitizeTitle, tabShortcut } from '../ssh.mjs';
import { test, assert, waitFor, sleep } from './runner.mjs';
import {
  FakeApp, button, closeDialogs, dialogClosed, fill, input, openDialog, state, submit, title,
} from './helpers.mjs';

test('sanitizeTitle', async () => {
  for (const [title, want] of [
    ['my title', 'my title'],
    ['  padded  ', 'padded'],
    ['a\x1b]0;x\x07b', 'a ]0;x b'],
    ['line1\nline2\r\t', 'line1 line2'],
    ['c1\x9bcontrol\x7f', 'c1 control'],
    ['A'.repeat(128), 'A'.repeat(128)],
    ['A'.repeat(129), 'A'.repeat(128) + '…'],
    ['', ''],
    [42, '42'],
  ]) {
    assert.equal(sanitizeTitle(title), want, `sanitizeTitle(${JSON.stringify(title)})`);
  }
});

// fakeApps replaces the real app with fake ones, until the end of the test.
// With startError, start fails. With fail, the app fails after it started.
function fakeApps(t, { bridge = true, fail = false, startError = null } = {}) {
  const apps = [];
  const realStart = window.sshApp.start;
  window.sshApp.start = cfg => {
    const app = new FakeApp();
    app.cfg = cfg;
    if (startError) {
      apps.push(app);
      return Promise.reject(startError);
    }
    app.closed = 0;
    app.close = () => app.closed++;
    app.done = new Promise((resolve, reject) => {
      app.finish = resolve;
      app.fail = reject;
    });
    if (bridge) {
      app.unsubscribed = 0;
      app.onChange = cb => {
        app.change = cb;
        return () => app.unsubscribed++;
      };
      app.onPrompt = cb => {
        app.prompt = cb;
        return () => app.unsubscribed++;
      };
      app.onOpen = cb => {
        app.open = cb;
        return () => app.unsubscribed++;
      };
      app.onView = cb => {
        app.view = cb;
        return () => app.unsubscribed++;
      };
    }
    apps.push(app);
    if (fail) app.fail(new Error('wasm crashed'));
    return Promise.resolve(app);
  };
  t.cleanup(() => {
    window.sshApp.start = realStart;
  });
  return apps;
}

// tabs returns a new TabManager in a container, width pixels wide, that is
// removed after the test.
function tabs(t, apps, { width = 640 } = {}) {
  const container = document.createElement('div');
  container.style = `position: relative; width: ${width}px; height: 320px;`;
  const parent = document.createElement('div');
  container.appendChild(parent);
  document.body.appendChild(container);
  const titleElem = document.querySelector('head title');
  const pageTitle = titleElem.textContent;
  const tm = new TabManager(parent);
  t.cleanup(async () => {
    closeDialogs();
    // The terminals render the size that they fit to in the next frame.
    // xterm (5.5) throws if a terminal is disposed before that.
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    for (const app of apps ?? []) app.finish?.('closed');
    await sleep(10);
    tm.buttons?.remove();
    container.remove();
    titleElem.textContent = pageTitle;
  });
  return { tm, parent, container };
}

function tabLabels(tm) {
  return [...tm.buttons.children].map(b => (b === tm.gui.toggleButton ? 'gui' : b === tm.addButton ? 'add' : b.textContent));
}

function selected(tm) {
  return Object.keys(tm.screens).filter(id => tm.screens[id].selected);
}

// termText returns the text in the terminal.
function termText(term) {
  const b = term.buffer.active;
  const lines = [];
  for (let i = 0; i < b.length; i++) lines.push(b.getLine(i).translateToString(true));
  return lines.join('\n');
}

test('TabManager opens a tab', async t => {
  const apps = fakeApps(t);
  const { tm, parent } = tabs(t, apps);
  await waitFor(() => apps.length === 1, 'the app');
  assert.equal(typeof apps[0].cfg.term?.writeln, 'function', 'the config has no terminal');
  assert.deepEqual(tabLabels(tm), ['1', 'add', 'gui']);
  assert.deepEqual(selected(tm), ['button-1']);
  assert.equal(parent.nextSibling, tm.gui.element, 'the panel is not after the terminals');
  assert.ok(parent.querySelector('#screen-1 .xterm'), 'no terminal');
  // The panel is hidden until the app reports its state.
  assert.ok(tm.gui.toggleButton.hidden, 'toggle');

  tm.addButton.click();
  await waitFor(() => apps.length === 2, 'the second app');
  assert.deepEqual(tabLabels(tm), ['1', '2', 'add', 'gui']);
  assert.deepEqual(selected(tm), ['button-2']);
  button(tm.buttons, '1').click();
  assert.deepEqual(selected(tm), ['button-1']);
});

test('TabManager fits the terminals in a narrow window', async t => {
  // E.g. a phone, narrower than the 80 columns that a terminal starts with.
  const apps = fakeApps(t);
  const { tm, container } = tabs(t, apps, { width: 320 });
  await waitFor(() => apps.length === 1, 'the app');
  const term = apps[0].cfg.term;
  assert.ok(term.cols < 40, `the terminal has ${term.cols} columns`);
  assert.ok(tm.parent.scrollWidth <= container.clientWidth, `the terminals are ${tm.parent.scrollWidth}px wide`);
  const screen = tm.screens['button-1'].e.getBoundingClientRect();
  assert.ok(screen.right <= container.getBoundingClientRect().right, 'the terminal is wider than the window');
});

test('TabManager shows the state of the selected tab in the panel', async t => {
  const apps = fakeApps(t);
  const { tm } = tabs(t, apps);
  await waitFor(() => apps[0]?.change, 'the listener');
  const gui = tm.gui;
  const version = () => gui.element.querySelector('.version').textContent;

  apps[0].change(state({ gui: false, version: 'one' }));
  assert.ok(gui.toggleButton.hidden, 'toggle');
  apps[0].change(state({ version: 'one' }));
  assert.ok(!gui.toggleButton.hidden, 'toggle');
  // The user turned on the panel.
  assert.ok(!gui.element.hidden, 'panel');
  assert.equal(version(), 'one');

  tm.addButton.click();
  await waitFor(() => apps[1]?.change, 'the second listener');
  assert.ok(gui.toggleButton.hidden, 'toggle before the state of tab 2');
  apps[1].change(state({ version: 'two' }));
  assert.equal(version(), 'two');
  assert.ok(gui.element.hidden, 'the panel is open on a new tab');

  // The state of the other tab doesn't change the panel.
  apps[0].change(state({ version: 'one again' }));
  assert.equal(version(), 'two');
  button(tm.buttons, '1').click();
  assert.equal(version(), 'one again');

  // The panel runs the commands in the selected tab.
  await gui.run(['help']);
  assert.deepEqual(apps[0].calls, [['help']]);
  assert.deepEqual(apps[1].calls, []);
});

test('TabManager keeps the preview cache during the sftp session', async t => {
  const apps = fakeApps(t);
  const { tm } = tabs(t, apps);
  await waitFor(() => apps[0]?.view, 'the view handler');
  const file = { name: 'a.txt', path: '/a.txt', pathSafe: true, size: 5, mtime: 1, session: 1 };
  const show = async content => {
    const shown = apps[0].view(file, content);
    if (shown) {
      (await openDialog()).close();
      await dialogClosed();
    }
    return shown;
  };
  // The GUI is off: the state never has the session.
  apps[0].change({ shortcuts: true });
  assert.equal(await show(new TextEncoder().encode('hello')), true);
  apps[0].change({ shortcuts: true });
  assert.equal(await show(null), true, 'from the cache');
  // The GUI is on, and the session ended.
  apps[0].change(state());
  assert.ok(!tm.screens[selected(tm)[0]].previewCache, 'emptied');
  assert.equal(await show(null), false);
});

test('TabManager shows the prompts over the tab of the command', async t => {
  const apps = fakeApps(t);
  const { tm } = tabs(t, apps);
  await waitFor(() => apps[0]?.prompt, 'the prompt handler');
  tm.addButton.click();
  await waitFor(() => apps[1]?.prompt, 'the second prompt handler');
  assert.deepEqual(selected(tm), ['button-2']);

  const p = apps[0].prompt({ kind: 'text', question: 'Name' }, new AbortController().signal);
  assert.deepEqual(selected(tm), ['button-1']);
  const d = await openDialog();
  assert.equal(title(d), 'Name');
  fill(d, 'answer', 'bob');
  submit(d);
  assert.equal(await p, 'bob');
});

test('TabManager opens the panel with the shortcut of the selected tab', async t => {
  const apps = fakeApps(t);
  const { tm } = tabs(t, apps);
  await waitFor(() => apps[0]?.open, 'the open handler');
  tm.addButton.click();
  await waitFor(() => apps[1]?.open, 'the second open handler');
  for (const app of apps) app.change(state());
  assert.ok(tm.gui.element.hidden, 'panel');

  // A tab that is not selected can't open the panel.
  apps[0].open();
  assert.ok(tm.gui.element.hidden, 'opened by tab 1');

  apps[1].open();
  assert.ok(!tm.gui.element.hidden, 'not opened by tab 2');
  assert.equal(document.activeElement, tm.gui.connectUser, 'focus');
});

test('tabShortcut', async () => {
  const key = (key, opts = {}) => tabShortcut(new KeyboardEvent('keydown', { key, ctrlKey: true, shiftKey: true, ...opts }));
  assert.equal(key('Enter'), 'new');
  assert.equal(key('Enter', { code: 'NumpadEnter' }), 'new');
  assert.equal(key('}', { code: 'BracketRight' }), 'next');
  assert.equal(key('{', { code: 'BracketLeft' }), 'previous');
  // The brackets are matched by their position, e.g. Ü and + on a German
  // keyboard.
  assert.equal(key('+', { code: 'BracketRight' }), 'next');
  assert.equal(key('Ü', { code: 'BracketLeft' }), 'previous');

  assert.equal(key('Enter', { ctrlKey: false }), null);
  assert.equal(key('Enter', { shiftKey: false }), null);
  assert.equal(key('Enter', { altKey: true }), null);
  assert.equal(key('Enter', { metaKey: true }), null);
  // ALTGR is CTRL-ALT on Windows.
  assert.equal(key('}', { code: 'BracketRight', altKey: true }), null);
  assert.equal(key('{', { code: 'BracketLeft', shiftKey: false }), null);
  // The old shortcuts.
  assert.equal(key('=', { ctrlKey: false, shiftKey: false, altKey: true, code: 'Equal' }), null);
  assert.equal(key('ArrowRight', { ctrlKey: false, altKey: true }), null);
  assert.equal(key('A', { code: 'KeyA' }), null);
});

test('TabManager has keyboard shortcuts for the tabs', async t => {
  const apps = fakeApps(t);
  const { tm, parent } = tabs(t, apps);
  await waitFor(() => apps[0]?.change, 'the app');
  apps[0].change(state());
  // press sends a key to the terminal of the selected tab, and returns
  // whether the tabs took it.
  const press = (key, opts = {}) => {
    const id = selected(tm)[0].replace('button-', 'screen-');
    const e = new KeyboardEvent('keydown', { key, ctrlKey: true, shiftKey: true, bubbles: true, cancelable: true, ...opts });
    parent.querySelector(`#${id} .xterm-helper-textarea`).dispatchEvent(e);
    return e.defaultPrevented;
  };
  const next = () => press('}', { code: 'BracketRight' });
  const previous = () => press('{', { code: 'BracketLeft' });
  assert.equal(tm.addButton.title, 'New tab (Ctrl+Shift+Enter)');

  // With one tab, the keys that select a tab do nothing.
  assert.ok(next(), 'next with one tab');
  assert.deepEqual(selected(tm), ['button-1']);

  assert.ok(press('Enter'), 'new tab');
  await waitFor(() => apps[1]?.change, 'the second app');
  apps[1].change(state());
  assert.deepEqual(selected(tm), ['button-2']);
  // Holding the keys doesn't open more tabs.
  assert.ok(press('Enter', { repeat: true }), 'repeat');
  await sleep(50);
  assert.equal(apps.length, 2, 'tabs');

  assert.ok(next(), 'next');
  assert.deepEqual(selected(tm), ['button-1']);
  assert.ok(previous(), 'previous');
  assert.deepEqual(selected(tm), ['button-2']);
  assert.ok(previous(), 'previous');
  assert.deepEqual(selected(tm), ['button-1']);
  assert.ok(!press('A', { code: 'KeyA' }), 'a');

  // The user turned off the shortcuts.
  apps[0].change(state({ gui: false, shortcuts: false }));
  assert.equal(tm.addButton.title, 'New tab');
  assert.ok(!press('Enter'), 'new tab while off');
  assert.ok(!next(), 'next while off');
  await sleep(50);
  assert.equal(apps.length, 2, 'tabs');
  assert.deepEqual(selected(tm), ['button-1']);
});

test('TabManager closes the tab when the app exits', async t => {
  const apps = fakeApps(t);
  const { tm, parent } = tabs(t, apps);
  await waitFor(() => apps.length === 1, 'the app');
  for (let i = 2; i <= 3; i++) {
    tm.addButton.click();
    await waitFor(() => apps.length === i, 'the app');
  }
  for (const app of apps) app.change(state());
  button(tm.buttons, '2').click();

  // A tab that is not selected.
  apps[2].finish('exited');
  await waitFor(() => !tm.screens['button-3'], 'tab 3 closed');
  assert.equal(apps[2].unsubscribed, 4, 'the listeners were not removed');
  assert.deepEqual(tabLabels(tm), ['1', '2', 'add', 'gui']);
  assert.equal(parent.querySelector('#screen-3'), null, 'the terminal was not removed');
  assert.deepEqual(selected(tm), ['button-2']);

  // The selected tab.
  apps[1].finish('closed');
  await waitFor(() => !tm.screens['button-2'], 'tab 2 closed');
  assert.deepEqual(selected(tm), ['button-1']);
  assert.equal(tm.gui.screen, tm.screens['button-1']);

  // The last tab.
  apps[0].finish('exited');
  await waitFor(() => !tm.screens['button-1'], 'tab 1 closed');
  assert.deepEqual(tabLabels(tm), ['add', 'gui']);
  assert.equal(tm.gui.screen, null);
  assert.ok(tm.gui.toggleButton.hidden, 'toggle');
  assert.ok(tm.gui.element.hidden, 'panel');
});

test('TabManager works without the GUI bridge', async t => {
  const apps = fakeApps(t, { bridge: false });
  const { tm } = tabs(t, apps);
  await waitFor(() => apps.length === 1, 'the app');
  await sleep(10);
  const screen = tm.screens['button-1'];
  assert.equal(screen.app, undefined);
  assert.ok(tm.gui.toggleButton.hidden, 'toggle');
  assert.equal(await tm.gui.run(['help']), false);
  apps[0].finish('exited');
  await waitFor(() => !tm.screens['button-1'], 'tab closed');
});

for (const [name, opts] of [
  ['when it starts', { startError: new Error('Start: bad\x1b[2Jconfig') }],
  ['after it started', { fail: true }],
]) {
  test(`TabManager shows the errors of the app ${name}`, async t => {
    const apps = fakeApps(t, opts);
    const { tm, parent } = tabs(t, apps);
    await waitFor(() => apps.length === 1, 'the app');
    const term = apps[0].cfg.term;
    const want = opts.fail ? 'wasm crashed' : 'Start: bad [2Jconfig';
    await waitFor(() => termText(term).includes(want), 'the error');
    // The tab stays, with the error in its terminal, which takes no input.
    await sleep(50);
    assert.ok(tm.screens['button-1'], 'the tab was closed');
    assert.ok(parent.querySelector('#screen-1 .xterm'), 'the terminal was removed');
    assert.ok(termText(term).includes(want), 'the error was cleared');
    assert.equal(term.options.disableStdin, true, 'disableStdin');
    // The panel doesn't use the app.
    assert.equal(tm.screens['button-1'].app, undefined, 'app');
    assert.ok(tm.gui.toggleButton.hidden, 'toggle');
    if (opts.fail) assert.equal(apps[0].unsubscribed, 4, 'the listeners were not removed');

    // The other tabs still work.
    tm.addButton.click();
    await waitFor(() => apps.length === 2, 'the second app');
    assert.deepEqual(selected(tm), ['button-2']);
  });
}

test('TabManager shows the title and the bell', async t => {
  const apps = fakeApps(t);
  const { tm, parent } = tabs(t, apps);
  await waitFor(() => apps.length === 1, 'the app');
  const term = apps[0].cfg.term;
  const toast = () => parent.querySelector('#screen-1 .sshterm-toast')?.textContent;

  term.write('\x1b]0;my title\x07');
  await waitFor(() => tm.screens['button-1'].title === 'my title', 'the title');
  assert.equal(document.title, 'my title');
  assert.equal(button(tm.buttons, '1').title, 'my title');
  assert.equal(toast(), 'my title');

  const long = 'x'.repeat(300);
  term.write(`\x1b]2;${long}\x07`);
  await waitFor(() => tm.screens['button-1'].title !== 'my title', 'the title');
  assert.equal(tm.screens['button-1'].title, 'x'.repeat(128) + '…');

  // The title of another tab doesn't change the page's title.
  tm.addButton.click();
  await waitFor(() => apps.length === 2, 'the second app');
  assert.equal(document.title, 'sshterm');
  term.write('\x1b]0;background\x07');
  await waitFor(() => tm.screens['button-1'].title === 'background', 'the title');
  assert.equal(document.title, 'sshterm');
  button(tm.buttons, '1').click();
  assert.equal(document.title, 'background');

  // An empty title is the default title, without a toast.
  term.write('\x1b]0;\x07');
  await waitFor(() => tm.screens['button-1'].title === 'sshterm', 'the default title');

  term.write('\x07');
  await waitFor(() => toast() === '** BEEP **', 'the bell');
});

// realApp starts the real app in a database of its own, until the end of the
// test.
function realApp(t) {
  const realStart = window.sshApp.start;
  const apps = [];
  window.sshApp.start = async cfg => {
    // The panel is on by default. The test turns it on.
    const app = await realStart({ ...cfg, dbName: `jstest-${Date.now()}`, persist: false, gui: false });
    apps.push(app);
    return app;
  };
  t.cleanup(() => {
    window.sshApp.start = realStart;
  });
  return apps;
}

test('the panel runs commands in the real app', async t => {
  await window.sshApp.ready;
  const apps = realApp(t);
  const { tm } = tabs(t);
  t.cleanup(() => {
    // close must not be called after the app exited.
    if (tm.screens['button-1']) apps.forEach(app => app.close());
  });
  const gui = tm.gui;
  // While the panel is off, the state has no data.
  const screen = await waitFor(() => tm.screens['button-1']?.state && tm.screens['button-1'], 'the app');
  assert.equal(screen.state.gui, false);
  assert.equal(screen.state.ready, false);
  assert.equal(screen.state.keys, null);
  const term = screen.term;
  const section = name => [...gui.element.querySelectorAll('details')].find(d => d.querySelector('summary').textContent === name);
  const names = name => [...section(name).querySelectorAll('.name')].map(e => e.textContent);
  const choose = (sectionName, name, action) => {
    const li = [...section(sectionName).querySelectorAll('li')].find(li => li.querySelector('.name')?.textContent === name);
    li.querySelector('button.menu').click();
    [...li.querySelectorAll('.menu-list [role=menuitem]')].find(o => o.textContent === action).click();
  };
  // next submits the dialog d, and returns the next one.
  const next = async d => {
    submit(d);
    await waitFor(() => !d.isConnected, 'the dialog to close');
    return openDialog('the next dialog');
  };

  // The panel is off.
  assert.ok(gui.toggleButton.hidden, 'toggle');
  // The app may not be at the prompt yet.
  for (;;) {
    try {
      await screen.app.exec(['set', 'gui', 'on']);
      break;
    } catch (err) {
      if (!err.notRun) throw err;
      await sleep(50);
    }
  }
  await waitFor(() => !gui.element.hidden, 'the panel');
  await waitFor(() => screen.state.ready, 'ready');
  assert.ok(termText(term).includes('set gui on'), 'the command is not in the terminal');

  // A command without prompts.
  button(section('Endpoints'), 'Add…').click();
  let d = await openDialog('the endpoint dialog');
  fill(d, 'name', 'my endpoint');
  fill(d, 'url', './websocket');
  submit(d);
  await waitFor(() => names('Endpoints').includes('my endpoint'), 'the endpoint');
  assert.ok(termText(term).includes('ep add "my endpoint" ./websocket'), 'the command is not in the terminal');

  // A command with prompts.
  button(section('Keys'), 'Generate…').click();
  d = await openDialog('the key dialog');
  fill(d, 'name', 'k1');
  d = await next(d);
  assert.equal(title(d), 'Enter a passphrase for the private key');
  assert.equal(input(d, 'answer').type, 'password');
  // The panel is busy while the command runs.
  await waitFor(() => !screen.state.ready, 'busy');
  assert.ok([...gui.element.querySelectorAll('.cmd')].every(e => e.disabled), 'a command is enabled');
  fill(d, 'answer', 's3cr3t');
  d = await next(d);
  assert.equal(title(d), 'Re-enter the same passphrase');
  fill(d, 'answer', 's3cr3t');
  submit(d);
  await waitFor(() => names('Keys').includes('k1'), 'the key');
  assert.ok(!termText(term).includes('s3cr3t'), 'the passphrase is in the terminal');
  await waitFor(() => screen.state.ready, 'ready');

  // A confirmation from the panel, and one from the command.
  choose('Endpoints', 'my endpoint', 'Delete');
  d = await openDialog('the confirmation');
  button(d, 'Delete').click();
  await waitFor(() => !names('Endpoints').includes('my endpoint'), 'the deleted endpoint');
  await waitFor(() => screen.state.ready, 'ready');
  choose('Keys', 'k1', 'Delete');
  d = await openDialog('the confirmation of keys delete');
  assert.equal(title(d), 'Confirm');
  button(d, 'Yes').click();
  await waitFor(() => !names('Keys').includes('k1'), 'the deleted key');
  await waitFor(() => screen.state.ready, 'ready');

  // The errors of the commands.
  assert.equal(await gui.run(['keys', 'show', 'nosuchkey']), false);
  assert.equal(gui.element.querySelector('.status').className, 'status error');
  assert.ok(termText(term).includes('keys show nosuchkey'), 'the command is not in the terminal');
  await waitFor(() => screen.state.ready, 'ready');

  // The prompt of exec. Without an sftp session, a command for the sftp>
  // prompt doesn't run: at the main prompt, pwd would be an unknown command.
  // An unknown prompt is refused.
  const execErr = (argv, prompt) => screen.app.exec(argv, prompt).then(() => null, err => err);
  let err = await execErr(['pwd'], 'sftp');
  assert.ok(err?.notRun, `exec(pwd, 'sftp') without a session: ${err}`);
  for (const prompt of ['bogus', 42, null]) {
    err = await execErr(['pwd'], prompt);
    assert.ok(err?.notRun && /unknown prompt/.test(err.message), `exec(pwd, ${prompt}): ${err}`);
  }
  assert.ok(!termText(term).includes('pwd'), 'a command that did not run is in the terminal');
  // 'sshterm' is the main prompt, like no prompt.
  err = await execErr(['pwd'], 'sshterm');
  assert.ok(err && !err.notRun && /unknown command/.test(err.message), `exec(pwd, 'sshterm'): ${err}`);
  await waitFor(() => screen.state.ready, 'ready');

  // The keyboard shortcut opens the panel, with the focus on the user.
  gui.setOpen(false);
  term.input('\x1bc', true);
  await waitFor(() => !gui.element.hidden, 'the panel opened by ALT-C');
  assert.equal(document.activeElement, gui.connectUser, 'focus');

  button(section('Settings'), 'Turn off panel').click();
  await waitFor(() => gui.toggleButton.hidden, 'the panel is off');
  assert.ok(gui.element.hidden, 'panel');
  // While the panel is off, the state doesn't say when the app is ready.
  await waitFor(() => gui.status.textContent === 'Done: set gui off', 'the command to finish');
  await sleep(100);
  term.input('\x1bc', true);
  await sleep(100);
  assert.ok(gui.element.hidden, 'the panel opened by ALT-C while off');

  apps[0].close();
  await waitFor(() => !tm.screens['button-1'], 'the tab is closed');
});
