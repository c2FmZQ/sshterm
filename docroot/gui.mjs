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

// formDialog shows a modal dialog with the given fields. It returns a Promise
// for an object with the values of the fields, or null if the dialog was
// canceled.
//
// Each field has a name, a label, and a type: text, password, select,
// checkbox, or message. A field may also have a value, options (for select,
// as [value, label] pairs), placeholder, required, help, and visible, a
// function of the current values that returns whether the field is shown. A
// field without a label should have an ariaLabel. A message has a text.
//
// The labels of the buttons are submit and cancel. focus is the button that
// has the focus, 'submit' or 'cancel', if not the first field. signal is an
// optional AbortSignal that cancels the dialog.
export function formDialog({ title, fields, submit = 'OK', cancel = 'Cancel', focus, theme = 'dark', danger = false, signal }) {
  return new Promise(resolve => {
    if (signal?.aborted) {
      resolve(null);
      return;
    }
    const inputs = {};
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
          v[name] = input.checked;
        } else if (input.type === 'password') {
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
    // A required text field must have more than spaces: values() trims
    // them. An empty field gets the browser's own message.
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

export class GuiPanel {
  // The panel is shown over the terminal when the toggle button is clicked,
  // and it is hidden when the user closes it or runs a command.
  constructor() {
    this.screen = null;
    this.open = false;
    // lastGui is the last value of state.gui in the current tab, to open the
    // panel when the user turns it on.
    this.lastGui = undefined;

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

  // setScreen sets the tab that the panel controls. screen has app, term, and
  // state, the last state that the app reported.
  setScreen(screen) {
    if (screen !== this.screen) {
      // Switching to a tab where the panel is on doesn't open it.
      this.lastGui = screen?.state ? !!screen.state.gui : undefined;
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
      this.closeButton.focus();
    } else {
      this.screen?.term?.focus();
    }
  }

  // openConnect opens the panel with the focus on the first field of the
  // connect form. It is called by the keyboard shortcut of the panel. It does
  // nothing while the panel is off.
  openConnect() {
    if (!this.state?.gui) return;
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
    if (!gui) {
      this.open = false;
    } else if (this.lastGui === false && !this.open) {
      // The user just turned on the panel.
      this.open = opened = true;
    }
    if (state) this.lastGui = gui;
    this.toggleButton.hidden = !gui;
    this.toggleButton.setAttribute('aria-expanded', this.open ? 'true' : 'false');
    this.root.hidden = !this.open;
    // The panel covers the terminal, so it takes the keys, e.g. Escape to
    // close it. If another window turned it on, this window doesn't have the
    // focus, and the panel only has it when the user comes back.
    if (opened) this.closeButton.focus();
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
          fields: [...message, { name: 'answer', type: req.kind, ariaLabel: req.question }],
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

  // run runs a command in the current tab. The panel is closed to show the
  // command's output in the terminal. The command's prompts, if any, are
  // shown in dialogs.
  async run(argv) {
    const screen = this.screen;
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
    this.setStatus('Running: ' + argv.join(' '));
    // The panel is shared by the tabs: the user may have switched to another
    // tab while the command ran, and its result isn't about that tab.
    try {
      await screen.app.exec(argv);
      if (this.screen === screen) this.setStatus('Done: ' + argv.join(' '), 'ok');
      return true;
    } catch (err) {
      if (this.screen === screen) {
        this.setStatus(err.message, 'error');
        if (err.notRun) {
          // The terminal doesn't show this error.
          this.setOpen(true);
        }
      }
      return false;
    }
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
      h('span', { class: 'title' }, 'SSH Term'),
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
      this.removeAllButton = this.cmdButton('Remove all', () => this.run(['agent', 'remove', '--all'])),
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
    this.updateVisibility();
    const state = this.state;
    // While the GUI is off, the state only has gui: false.
    if (!state?.gui) return;
    // Rebuilding the lists would close their menus, so it is only done when
    // the state changed, e.g. not when another tab ran a command that
    // changed nothing here.
    const json = JSON.stringify(state);
    if (json === this.shownState) return;
    this.shownState = json;

    this.root.dataset.theme = this.theme;
    this.version.textContent = state.version || '';
    this.busy.hidden = state.ready;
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
    if (actions.length) {
      const menu = h('select', { class: 'cmd menu', 'aria-label': 'Actions for ' + name, disabled: !this.state.ready },
        h('option', { value: '' }, '⋯'),
        actions.map(([label], i) => h('option', { value: '' + i }, label)),
      );
      menu.addEventListener('change', () => {
        const i = menu.value;
        menu.value = '';
        if (i !== '') actions[+i][1]();
      });
      li.appendChild(menu);
    }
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
    const bits = {
      ecdsa: [['256', '256'], ['384', '384'], ['521', '521']],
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
          ],
        },
        { name: 'ecdsaBits', label: 'Bits', type: 'select', value: '256', options: bits.ecdsa, visible: v => v.type === 'ecdsa' },
        { name: 'rsaBits', label: 'Bits', type: 'select', value: '3072', options: bits.rsa, visible: v => v.type === 'rsa' },
        { name: 'resident', label: 'Discoverable (resident) key', type: 'checkbox', visible: v => v.type === 'ecdsa-sk' },
        { name: 'idp', label: 'Identity provider URL (optional)', placeholder: 'https://…', value: this.state?.idp },
        { type: 'message', text: 'You will be asked for a passphrase next.' },
      ],
    });
    if (!v) return;
    const argv = ['keys', 'generate', '--type=' + v.type];
    if (v.type === 'ecdsa') argv.push('--bits=' + v.ecdsaBits);
    if (v.type === 'rsa') argv.push('--bits=' + v.rsaBits);
    if (v.type === 'ecdsa-sk' && v.resident) argv.push('--resident');
    argv.push(...this.idpFlag(v.idp));
    args(argv, v.name);
    this.run(argv);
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
    const v = await formDialog({
      title: 'Import a key',
      theme: this.theme,
      submit: 'Choose file…',
      fields: [
        { name: 'name', label: 'Name', required: true },
        { type: 'message', text: 'The private key file is selected next.' },
      ],
    });
    if (v) this.run(args(['keys', 'import'], v.name));
  }

  async discoverKey() {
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
    this.run(argv);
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
        ['Remove', () => this.run(args(['agent', 'remove'], k.name))],
      ]));
    }
    this.lockButton.hidden = agent.locked;
    this.unlockButton.hidden = !agent.locked;
    this.removeAllButton.hidden = agent.locked || !agent.keys.length;
    this.addToAgentButton.hidden = agent.locked || !state.keys.some(k => !k.inAgent);
  }

  async addToAgent() {
    const keys = (this.state?.keys || []).filter(k => !k.inAgent);
    const v = await formDialog({
      title: 'Add a key to the agent',
      theme: this.theme,
      submit: 'Add',
      fields: [{ name: 'name', label: 'Key', type: 'select', options: keys.map(k => [k.name, k.name]) }],
    });
    if (v) this.run(args(['agent', 'add'], v.name));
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
          if (await confirmDialog('Delete endpoint', `Delete endpoint ${ep.name}?`, 'Delete', this.theme)) {
            this.run(args(['ep', 'delete'], ep.name));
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
    this.run(argv);
  }

  updateHosts(state) {
    clear(this.hostsList);
    if (!state.hosts.length) {
      this.hostsList.appendChild(this.emptyItem('No known hosts'));
    }
    for (const host of state.hosts) {
      this.hostsList.appendChild(this.item(host.name, [host.fingerprint && `${host.type} ${host.fingerprint}`], [], [
        ['Connect…', () => this.prefillConnect(host.name)],
        host.publicKey && ['Copy public key', () => this.copy(host.publicKey, `the host key of ${host.name}`)],
        ['Delete', async () => {
          if (await confirmDialog('Delete known host', `Delete the host key of ${host.name}?`, 'Delete', this.theme)) {
            this.run(args(['hosts', 'delete'], host.name));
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
    if (v) this.run(args(['ca', 'import'], v.name, ...splitWords(v.hostnames)));
  }

  async addAuthorityHostnames(ca) {
    const v = await formDialog({
      title: `Add hostnames to ${ca.name}`,
      theme: this.theme,
      submit: 'Add',
      fields: [
        { name: 'hostnames', label: 'Hostnames', required: true, placeholder: '*.example.com', help: 'Separated by spaces. Wildcards are allowed.' },
      ],
    });
    const hostnames = v ? splitWords(v.hostnames) : [];
    if (hostnames.length) this.run(args(['ca', 'add-hostname'], ca.name, ...hostnames));
  }

  async removeAuthorityHostname(ca) {
    const v = await formDialog({
      title: `Remove a hostname from ${ca.name}`,
      theme: this.theme,
      submit: 'Remove',
      danger: true,
      fields: [{ name: 'hostname', label: 'Hostname', type: 'select', options: ca.hostnames.map(n => [n, n]) }],
    });
    if (v) this.run(args(['ca', 'remove-hostname'], ca.name, v.hostname));
  }
}
