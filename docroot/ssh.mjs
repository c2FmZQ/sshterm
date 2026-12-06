/*
 * MIT License
 *
 * Copyright (c) 2024 TTBT Enterprises LLC
 * Copyright (c) 2024 Robin Thellend <rthellend@rthellend.com>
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

import './wasm_exec.js';
import { Terminal, FitAddon } from './xterm.mjs';
import { GuiPanel, iconButton } from './gui.mjs';

function isTest() {
  return window.location.pathname.indexOf('tests.html') !== -1;
}

export function isSSOPopup() {
  return new URLSearchParams(window.location.search).get('sso') === '1';
}

export const workarounds = {
  // Protects @xterm/xterm (5.5.0) InputHandler.repeatPrecedingCharacter
  // (CSI Ps b) from throwing an uncaught RangeError on large Ps values and
  // permanently wedging WriteBuffer.
  csiRepGuard: true,

  // Protects @xterm/xterm (5.5.0) InputHandler from 2^31-1 synchronous
  // while(param--) loops in CSI I, Z, L, M, S, and T.
  csiLoopGuard: true,
};

// sanitizeLine returns s on one line, with the control characters, and the
// bidi overrides and isolates, replaced with spaces: it can't change the
// terminal, or the order of the text.
export function sanitizeLine(s) {
  return String(s).replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, ' ');
}

export function sanitizeTitle(title) {
  const clean = sanitizeLine(title).trim();
  return clean.length > 128 ? clean.slice(0, 128) + '…' : clean;
}

export function applyXtermWorkarounds(term, flags = workarounds) {
  const disposables = [];
  const registerClampCsi = (final, getMax) => {
    disposables.push(
      term._core.registerCsiHandler({ final }, params => {
        const active = final === 'b' ? flags.csiRepGuard : flags.csiLoopGuard;
        if (!active) return false;
        const maxVal = Math.max(1, getMax());
        if (params.length > 0 && params.params[0] > maxVal) {
          params.params[0] = maxVal;
        }
        return false;
      })
    );
  };

  registerClampCsi('b', () => term.cols * term.rows);
  registerClampCsi('I', () => term.cols);
  registerClampCsi('Z', () => term.cols);
  registerClampCsi('L', () => term.rows);
  registerClampCsi('M', () => term.rows);
  registerClampCsi('S', () => term.rows);
  registerClampCsi('T', () => term.rows);

  return disposables;
}

class TerminalManager {
  constructor(elem, setTitle, onBell) {
    this.term = new Terminal({
      cursorBlink: true,
      cursorInactiveStyle: 'outline',
      cursorStyle: 'block',
    });
    this.fitAddon = new FitAddon();
    this.term.loadAddon(this.fitAddon);
    this.term.open(elem);
    this.fitAddon.fit();

    const workaroundDisposables = applyXtermWorkarounds(this.term, workarounds);

    this.disposables = [
      ...workaroundDisposables,
      this.term.onTitleChange(setTitle),
      this.term.onBell(onBell),
      this.term.onSelectionChange(() => {
        const v = this.term.getSelection();
        if (v !== '' && navigator.clipboard) {
          navigator.clipboard.writeText(v);
        }
      }),
      this.term,
    ];

    // Remove escape characters from pasted text so that it can't end
    // bracketed paste mode early, e.g. with "\x1b[201~some command\r".
    const paste = t => this.term.paste(t.replace(/[\x1b\x9b]/g, ''));
    this.contextmenuHandler = event => {
      event.preventDefault();
      event.stopPropagation();
      navigator.clipboard.readText().then(paste);
    };
    this.mousedownHandler = event => {
      if (event.button === 1) {
        navigator.clipboard.readText().then(paste);
      }
    };
    this.pasteHandler = event => {
      event.preventDefault();
      event.stopImmediatePropagation();
      paste(event.clipboardData?.getData('text/plain') ?? '');
    };
    this.resizeHandler = () => this.fitAddon.fit();

    this.term.element.addEventListener('contextmenu', this.contextmenuHandler);
    this.term.element.addEventListener('mousedown', this.mousedownHandler);
    // Capture phase, to run before xterm's own paste handler.
    this.term.element.addEventListener('paste', this.pasteHandler, true);
    window.addEventListener('resize', this.resizeHandler);

    if (isTest()) {
      window.sshApp.term = this.term;
    }
  }

  // cleanup releases the terminal when the app is done. With keepTerminal,
  // the terminal stays on the page, without input, e.g. to show an error.
  cleanup(result, { keepTerminal = false } = {}) {
    this.term.element.removeEventListener('contextmenu', this.contextmenuHandler);
    this.term.element.removeEventListener('mousedown', this.mousedownHandler);
    this.term.element.removeEventListener('paste', this.pasteHandler, true);
    window.removeEventListener('resize', this.resizeHandler);
    for (const d of this.disposables) {
      if (keepTerminal && d === this.term) continue;
      d.dispose();
    }
    if (keepTerminal) {
      this.term.options.disableStdin = true;
    }
    if (isTest()) {
      window.sshApp.exited = result;
      const b = document.createElement('button');
      b.id = 'done';
      b.addEventListener('click', () => window.location.reload());
      b.textContent = 'reload';
      b.style = 'position: fixed; top: 0; right: 0;';
      document.body.appendChild(b);
    }
    console.log('SSH', result);
  }

  getTerm() {
    return this.term;
  }
}

// tabShortcut returns the action of the keyboard shortcut of the tabs that
// the key event e is, 'new', 'next', or 'previous', or null if it isn't one:
// CTRL-SHIFT-ENTER opens a new tab, CTRL-SHIFT-] and CTRL-SHIFT-[ select the
// next and previous tabs. The app lists them in "help shortcuts".
//
// The terminal sends nothing for CTRL-SHIFT-[ and CTRL-SHIFT-], and the same
// as ENTER for CTRL-SHIFT-ENTER, so the shortcuts don't take anything away
// from the applications in the terminal. The brackets are matched by their
// position, which is the same on all the keyboard layouts. ALTGR, which is
// CTRL-ALT on Windows, isn't a shortcut.
export function tabShortcut(e) {
  if (!e.ctrlKey || !e.shiftKey || e.altKey || e.metaKey) return null;
  if (e.key === 'Enter') return 'new';
  if (e.code === 'BracketRight') return 'next';
  if (e.code === 'BracketLeft') return 'previous';
  return null;
}

export class TabManager {
  constructor(parent) {
    this.parent = parent;
    // The terminals are on top of each other, in one cell. The cell can be
    // narrower than the terminals: they fit themselves in it. Otherwise, the
    // cell would be as wide as a terminal of 80 columns, the size before it
    // fits, and wider than a phone's screen.
    this.parent.style.display = 'grid';
    this.parent.style.gridTemplateColumns = 'minmax(0, 1fr)';
    this.parent.style.gridTemplateRows = 'minmax(0, 1fr)';
    this.buttons = null;
    this.count = 1;
    this.screens = {};

    // The optional command panel, shown over the terminals. It is only
    // available when the selected tab's state says so.
    this.gui = new GuiPanel();
    this.parent.after(this.gui.element);
    // The file manager is docked next to the terminals, which make room for
    // it, see gui.css.
    this.gui.onDock = docked => {
      this.parent.toggleAttribute('data-sshterm-docked', docked);
      for (const screen of Object.values(this.screens)) {
        screen.terminalManager?.fitAddon.fit();
      }
    };

    // The shortcuts of the tabs work in the terminals, also during SSH
    // sessions: the keys are taken before the terminal gets them.
    this.parent.addEventListener('keydown', e => this.onKeyDown(e), true);

    this.init();
  }

  // shortcutsEnabled returns whether the user turned off the keyboard
  // shortcuts, with "set shortcuts off". They are on until the selected tab
  // reports its state.
  shortcutsEnabled() {
    const screen = Object.values(this.screens).find(s => s.selected);
    return screen?.state?.shortcuts !== false;
  }

  onKeyDown(e) {
    const action = tabShortcut(e);
    if (!action || !this.shortcutsEnabled()) return;
    const ids = Object.keys(this.screens);
    if (action === 'new') {
      // Holding the keys doesn't open more tabs.
      if (!e.repeat) this.addScreen();
    } else {
      if (!ids.length) return;
      const i = ids.findIndex(id => this.screens[id].selected);
      const step = action === 'next' ? 1 : -1;
      this.selectScreen(ids[(i + step + ids.length) % ids.length]);
    }
    e.preventDefault();
    e.stopPropagation();
  }

  // updateHints shows the shortcuts in the tooltips, when they are on.
  updateHints() {
    if (!this.addButton) return;
    this.addButton.title = this.shortcutsEnabled() ? 'New tab (Ctrl+Shift+Enter)' : 'New tab';
  }

  async init() {
    await window.sshApp.ready;
    this.addScreen();
  }

  selectScreen(id) {
    for (const screenId of Object.keys(this.screens)) {
      const screen = this.screens[screenId];
      const isSelected = screenId === id;
      screen.selected = isSelected;
      screen.e.style.zIndex = isSelected ? 1 : 0;
      screen.b.style.backgroundColor = isSelected ? 'black' : 'white';
      screen.b.style.color = isSelected ? 'white' : 'black';
      screen.b.style.fontWeight = isSelected ? 'bold' : 'normal';
    }
    this.screens[id].terminalManager.getTerm().focus();
    document.querySelector('head title').textContent = this.screens[id].title;
    this.gui.setScreen(this.screens[id]);
    this.updateHints();
  }

  async addScreen() {
    if (!this.buttons) {
      this.buttons = document.createElement('div');
      this.buttons.className = 'buttons';
      this.buttons.style = 'position: fixed; top: 0; right: 0; z-index: 1000; opacity: 0.2;';
      this.parent.appendChild(this.buttons);
      this.addButton = iconButton('plus', 'New tab', { onclick: () => this.addScreen() });
      this.buttons.appendChild(this.addButton);
      this.buttons.appendChild(this.gui.toggleButton);
      this.buttons.addEventListener('mouseenter', () => {
        this.buttons.style.opacity = 1;
      });
      this.buttons.addEventListener('mouseleave', () => {
        this.buttons.style.opacity = 0.2;
      });
    }

    const id = this.count++;
    const e = document.createElement('div');
    e.id = 'screen-' + id;
    e.style = 'grid-row: 1; grid-column: 1; z-index: 1';
    this.parent.appendChild(e);

    const b = document.createElement('button');
    b.id = 'button-' + id;
    b.title = 'sshterm';
    b.style.fontFamily = 'monospace';
    b.addEventListener('click', () => {
      this.selectScreen(b.id);
    });
    b.textContent = '' + id;
    this.buttons.insertBefore(b, this.addButton);

    this.screens[b.id] = { e, b };
    this.screens[b.id].title = 'sshterm';

    const setTitle = rawTitle => {
      const title = sanitizeTitle(rawTitle) || 'sshterm';
      this.screens[b.id].title = title;
      this.screens[b.id].b.title = title;
      // The page's title is the selected tab's. selectScreen sets it when
      // the tab is selected.
      if (this.screens[b.id].selected) {
        document.querySelector('head title').textContent = title;
      }
      if (title !== 'sshterm') {
        this._showMessage(e, title);
      }
    };
    const onBell = () => {
      this._showMessage(e, '** BEEP **');
    };

    const terminalManager = new TerminalManager(e, setTitle, onBell);
    this.screens[b.id].terminalManager = terminalManager;
    this.selectScreen(b.id);

    const term = terminalManager.getTerm();
    term.showMessage = text => this._showMessage(e, text);
    const cfg = await fetch('config.json')
      .then(r => {
        if (r.ok) return r.json();
        return {};
      })
      .catch(e => {
        term.writeln('\x1b[31mError reading config.json:\x1b[0m');
        term.writeln('\x1b[31m' + e.message + '\x1b[0m');
        term.writeln('');
        return {};
      });
    cfg.term = term;

    // release releases the app of the tab, when it is done or failed: the
    // panel can't use it anymore, and its functions are released. Calling
    // them would stop the Go program: the panel doesn't call them without
    // screen.app.
    const release = screen => {
      screen.unsubscribe?.();
      screen.unsubscribePrompt?.();
      screen.unsubscribeOpen?.();
      screen.unsubscribeView?.();
      delete screen.close;
      delete screen.app;
      delete screen.state;
      // The previews of the session's files, up to 100 MB: there is no
      // session anymore.
      delete screen.previewCache;
    };

    // fail shows the error of an app that failed. The tab stays, with the
    // error in its terminal.
    const fail = err => {
      console.log('SSH ERROR', err);
      const screen = this.screens[b.id];
      // The tab is already closed.
      if (!screen) return;
      release(screen);
      if (screen.selected) this.gui.setScreen(screen);
      const msg = String(err?.message ?? err);
      term.writeln('\x1b[31m' + sanitizeLine(msg) + '\x1b[0m');
      terminalManager.cleanup(msg, { keepTerminal: true });
    };

    let app;
    try {
      app = await window.sshApp.start(cfg);
    } catch (err) {
      fail(err);
      return;
    }
    this.screens[b.id].close = app.close;
    // The app of the wasm tests has no GUI bridge.
    if (app.onChange) {
      const screen = this.screens[b.id];
      screen.app = app;
      screen.term = term;
      screen.unsubscribe = app.onChange(state => {
        // A notification can arrive after the tab was closed.
        if (screen.closed) return;
        screen.state = state;
        // The preview cache is for the sftp session: it is emptied when the
        // session ends. While the GUI is off, the state doesn't say: the
        // cache is emptied by the next session, see PreviewCache, or when
        // the tab is closed.
        if (state.gui && !state.sftp) delete screen.previewCache;
        if (screen.selected) {
          this.gui.setScreen(screen);
          this.updateHints();
        }
      });
      // The prompts of the commands that the panel starts are shown in
      // dialogs, over the tab where the command runs.
      screen.unsubscribePrompt = app.onPrompt((req, signal) => {
        if (screen.closed) return Promise.resolve(null);
        if (!screen.selected) this.selectScreen(b.id);
        return this.gui.prompt(req, signal);
      });
      // The keyboard shortcut of the panel. Only the selected tab gets the
      // keys.
      screen.unsubscribeOpen = app.onOpen(() => {
        if (screen.selected && !screen.closed) this.gui.openConnect();
      });
      // The files of the sftp view command are shown in a dialog, over the
      // tab where the command runs.
      // view returns whether it showed the file from the tab's cache,
      // when content is null.
      screen.unsubscribeView = app.onView((file, content) => {
        if (screen.closed) return false;
        if (!screen.selected) this.selectScreen(b.id);
        return this.gui.view(file, content);
      });
    }

    // onDone closes the tab when its app is done.
    const onDone = done => {
      const screen = this.screens[b.id];
      release(screen);
      terminalManager.cleanup(done);
      if (isTest()) return;
      const wasSelected = screen.selected;
      // The callbacks that are already running see that the tab is gone.
      screen.closed = true;
      screen.selected = false;
      delete this.screens[b.id];
      this.parent.removeChild(e);
      this.buttons.removeChild(b);
      const first = Object.keys(this.screens)[0];
      if (wasSelected && first) {
        this.selectScreen(first);
      } else if (!first) {
        this.gui.setScreen(null);
      }
    };
    // fail only handles the app's error: after onDone, the tab is gone.
    app.done.then(onDone, fail).catch(err => console.log('SSH ERROR', err));
  }

  _showMessage(element, text) {
    const safeText = sanitizeTitle(text);
    let msg = element._toastMsg;
    if (!msg || msg.parentNode !== element) {
      msg = document.createElement('div');
      msg.className = 'sshterm-toast';
      msg.style = 'position: absolute; bottom: 0; right: 0; max-width: 80%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; pointer-events: none; padding: 0.5rem; background-color: white; color: black; font-family: monospace; border: solid 1px black; z-index: 10;';
      element.appendChild(msg);
      element._toastMsg = msg;
    }
    msg.textContent = safeText;
    if (element._toastTimer) {
      clearTimeout(element._toastTimer);
    }
    element._toastTimer = setTimeout(() => {
      if (msg.parentNode === element) {
        element.removeChild(msg);
      }
      element._toastMsg = null;
      element._toastTimer = null;
    }, 3000);
  }
}

window.sshApp = {};
if (isTest()) {
  window.sshApp.workarounds = workarounds;
  window.sshApp.applyXtermWorkarounds = applyXtermWorkarounds;
  window.sshApp.Terminal = Terminal;
}
window.sshApp.exited = null;
window.sshApp.ready = new Promise(resolve => {
  window.sshApp.sshIsReady = () => {
    console.log('SSH WASM is ready');
    if (navigator.webdriver) {
      console.log('User-Agent:', navigator.userAgent);
    }
    resolve();
  };
});

if (window.top === window.self && !isSSOPopup()) {
  const go = new Go();
  const wasmFile = isTest() ? 'tests.wasm' : 'ssh.wasm';
  WebAssembly.instantiateStreaming(fetch(wasmFile), go.importObject)
    .then(r => go.run(r.instance));
}
