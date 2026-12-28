# SSH Term Design

This document provides a detailed explanation of the SSH Term project, including its architecture, security considerations, language choices, and how it addresses key technical challenges.

## Project Overview

SSH Term is a full-featured SSH and SFTP client that runs entirely in a web browser. It provides a terminal interface and supports a wide range of SSH features, including public key authentication, agent forwarding, and certificate-based authentication.

The core of the client is written in Go and compiled to WebAssembly (WASM). This allows the SSH client logic to run directly in the browser, providing a secure and sandboxed environment. The frontend is built with HTML, JavaScript, and the [xterm.js](https://xtermjs.org/) library for terminal emulation.

A key component of the architecture is a WebSocket-to-TCP proxy, such as `TLSPROXY`. Since browsers cannot make direct TCP connections, SSH Term connects to a WebSocket endpoint, which the proxy then forwards to the target SSH server.

### Key Features

*   **In-Browser SSH Client:** The entire SSH client runs client-side as a WebAssembly module.
*   **Terminal Emulation:** Uses xterm.js for a full-featured terminal experience.
*   **SFTP Support:** Includes an interactive SFTP client for file transfers, and a graphical file manager with previews of text and images.
*   **Key Management:** Supports generation, import, and export of various SSH key types (RSA, ECDSA, Ed25519, `mldsa44-ed25519`, and `ecdsa-sk` via WebAuthn).
*   **SSH Agent:** An in-memory SSH agent implementation allows for agent forwarding.
*   **Certificate Authentication:** Supports both host and user certificates.
*   **WebAuthn Support:** `ecdsa-sk` keys can be created and used, leveraging hardware security keys and passkeys. Discoverable (resident) keys can be created on, and later recovered from, a security key.
*   **Local Storage:** Configuration, keys, and known hosts are persisted in the browser's IndexedDB.

## Architecture

The application is composed of three main parts:

1.  **Go WebAssembly Module (`ssh.wasm`):** This is the heart of the application. It contains the entire SSH and SFTP client logic, key management, agent, and command-line interface for the terminal. It is written in Go and compiled to WebAssembly.
2.  **JavaScript Frontend (`ssh.js`, `xterm.js`):** The frontend code is responsible for loading the WASM module, creating the xterm.js terminal, and handling user interaction. It acts as the glue between the Go application and the browser environment.
3.  **WebSocket Proxy (`TLSPROXY`):** A separate server component that bridges the WebSocket connection from the browser to the TCP connection required by the SSH server. This is a critical piece of infrastructure that makes the whole system work.

A second, small Go WebAssembly module, `preview.wasm`, decodes the images of previews in a Web Worker, away from the keys: see [Preview worker](#preview-worker).

The following diagram illustrates the overall architecture and data flow:

```mermaid
graph TD
    subgraph Browser
        A[User] -- Input --> B(xterm.js Terminal)
        B -- Keystrokes --> C{Go WASM App}
        C -- Output --> B
    end

    subgraph " "
      D(WebSocket Proxy)
      E(SSH Server)
    end

    C -- WebSocket (WSS) --> D
    D -- TCP --> E

    style C fill:#d4f0d4
    style D fill:#f0e6d4
```

The optional graphical command panel (`docroot/gui.mjs`) is another way to type commands. It reads a snapshot of the app's state (keys, endpoints, agent, etc., never private key material) that the Go app pushes when it changes, and it runs CLI commands by injecting them at the command prompt, where they are echoed and added to the history like typed commands. Injected input is only read by the main command prompt and the `sftp>` prompt of an `sftp` session, never by a command's own prompts or by a remote session. Each injected command is for one of these two prompts, and it never runs at the other one: when an `sftp` session ends, the command that is queued for it, if any, is dropped. During an `sftp` session, the snapshot also has the session's current directory and its entries, and the panel is a file manager: see [SFTP File Manager and Previews](#sftp-file-manager-and-previews). The actions of an item, e.g. a key, are in a ⋯ menu button, whose arrow keys only move between the actions, unlike a `<select>`, which would run one; removing keys from the agent is confirmed. The prompts of the commands that the panel runs (passphrases, confirmations, host key choices) are answered in dialogs, through a prompt handler of the terminal, until a session starts; the questions and the non-secret answers are still shown in the terminal. The CLI remains the only implementation of every operation.

The data flow is as follows:
1.  The user interacts with the xterm.js terminal in the browser.
2.  Input is passed from the terminal to the Go WASM application.
3.  The Go application processes the commands and establishes a secure WebSocket (WSS) connection to the proxy.
4.  The WebSocket proxy terminates the WSS connection and establishes a standard TCP connection to the target SSH server.
5.  Output from the SSH session flows back through the proxy to the Go application and is displayed in the xterm.js terminal.

## SFTP File Manager and Previews

During an `sftp` session, the graphical command panel is a file manager: the user can browse the remote filesystem, transfer files, change them, and preview files, without giving up any of the security properties of the app.

### Principles

1.  **The CLI remains the only implementation of every change.** Every action that changes something on the server is a command typed at the `sftp>` prompt: it is echoed in the terminal, added to the history, and its errors are shown there. The panel only *reads* state directly (the directory listing), like the rest of the `GUIState` snapshot.
2.  **Everything that comes from the server is untrusted**: names, sizes, times, link targets, file contents, and errors. A malicious or compromised server, or another user of a shared server, controls all of them.
3.  **Content from the server never runs, and never gets a same-origin URL.** The page holds the key database (IndexedDB) and the agent's decrypted keys (WASM memory). Server content is never rendered as a document in the app's origin, and never parsed by the browser's native image decoders.
4.  **Nothing from the server is written to disk** by the app, except the files that the user explicitly downloads.

Not supported, for now: editing files in place (it needs a temporary file, a rename, and a check that the file didn't change meanwhile), rich previews (HTML, SVG, PDF, office documents, video), recursive downloads (they need zip streaming), remote-to-remote copies, and automatic thumbnails.

### Directory state

While an `sftp` session runs in a tab, the snapshot that Go pushes to the panel has an `SFTP` section, `GUISFTP` in `go/internal/app/sftp_state.go`:

*   `Target`, `Cwd`, `Home`, and `CwdSafe`, which is false when `Cwd` or `Home` can't be shown or typed as is: then the panel can't build commands.
*   `Ready`: the session is at its `sftp>` prompt. The top-level `Ready` is false during the session.
*   `Dir`, `Entries`, `Truncated`, and `Error`: the result of the last read of a directory, and `Loading` while `Cwd` is read. While loading, the other fields are still those of the last read.
*   Each entry has `Name`, `Safe`, `Type` (`file`, `dir`, `link`, or `other`), `Size`, `Mode` (as the `sftp` `ls -l` shows it), `Perm` (as `chmod` takes it), `ModTime` (Unix seconds), and for links `Link` and `LinkType`.

How it's kept up to date:

*   The listing is always of the session's `cwd`. Navigation in the panel is `cd`, so the panel and the terminal always agree, and the relative names that the user types match what the panel shows.
*   The listing is read in the background after each command at the `sftp>` prompt, typed or injected, e.g. the `put` of a drop, only while the file manager is shown: the panel calls `setFilesShown(true|false)` on the tab's app (`SetFilesShown`), and the directory is read again when it opens. There is no polling; Refresh runs `pwd`, which triggers a read. The state already has a command's changes (new `Cwd`, `Loading`) when `exec()` resolves.
*   At most 5000 entries are sent, the first ones by name, with `Truncated` set. Links are resolved with a few concurrent requests, within that limit. The directory itself is read whole, into memory, before it is sorted and truncated: `github.com/pkg/sftp` has no way to read part of a directory (`ReadDir` reads it all, and its open-directory request isn't exported). A directory of millions of entries takes that much memory, and time, to list, in the terminal too. It is a known limit.
*   `Dir` is the directory that the entries were read from. After a `cd`, the state has the new `Cwd` before the new entries: the panel builds the paths of the entries from `Dir`, and only acts on them while `Dir` is `Cwd`.
*   Sizes and times are shown as reported; they're never used for anything that matters for safety.

### Running commands at the `sftp>` prompt

*   `ExecSFTP`, and `exec(argv, 'sftp')` in the JS bridge, inject a command at the `sftp>` prompt, like `Exec` and `exec(argv)` at the main prompt. Each request is for one prompt: `ExecSFTP` returns `ErrBusy` unless the session is at its prompt, and a line meant for `sftp>` never runs at `sshterm>`, or vice versa.
*   When the `sftp` loop exits, it drops any queued injected line and fails the pending request, so that the line can't be read later by the main prompt. A request whose read fails, e.g. with Ctrl-D, is reported as not run.
*   `sftp` commands don't prompt. The confirmations of destructive actions are dialogs of the panel, shown *before* the command is injected. Their Cancel button has the focus: Enter, e.g. in a checkbox, doesn't confirm them. A command runs only in the tab, the `sftp` session, and the current directory where it was prepared, e.g. before a dialog such as Delete's: another tab may have been selected meanwhile, e.g. to show its prompt, or the file that it viewed, or another session started. The page checks them, and the app again when it queues the command (`ExecSFTPIn`, with the session's number, `Session`, from the state): at the `sftp>` prompt, the state has the current directory, and a line that the user types first cancels the request. The viewer's Download runs only in the session that read the file.
*   A command line has at most 4096 characters (`terminal.MaxLineLength`, which the state gives the page, `maxLineLength`): the commands on many items, e.g. `rm`, `get`, or `chmod` after "Select all", are split into several commands, run one after the other, each when the prompt is ready again. Meanwhile, the panel stays busy, though the prompt is ready between them: a click would run its command first, and the next one would then stop.

| Action | Command | Notes |
| --- | --- | --- |
| Open directory | `cd <abs>` | |
| Download | `get <abs>...` | Streams as `attachment` + `application/octet-stream`. |
| Upload | `put <abs-dir>`, or a drop | `put` opens the file picker. Dropping on the list uploads into `Cwd`, like dropping on the terminal: the drop is a `put <Cwd>` injected at the `sftp>` prompt, with the dropped files instead of the picker's, so it is shown in the terminal, and runs only when no other command does; while one does, the drop is refused. Uploads use `O_EXCL`: they never overwrite. |
| New directory | `mkdir <abs>` | |
| Rename | `mv -T -n <abs-old> <abs-new>` | `-T`: never moves *into* `new` if it's an existing directory. `-n`: never replaces an existing `new` (best effort: a separate check before the rename). |
| Delete | `rm <abs>...`, `rm -R <abs>...` | A confirmation dialog lists the names. `-R` only after a second, explicit confirmation, which names the folders, and only for them: the other items are deleted with `rm`, e.g. a file that became a folder since isn't deleted with its contents. `rm -R` deletes the links, never what they point to (pkg/sftp's `RemoveAll` uses `Lstat`; tested). |
| Change mode | `chmod <who>+<bits>-<bits>,... <abs>...` | Checkboxes: checked when all the selected items have the bit, mixed when some do. Only the boxes that the user changed are changed, on each item: the mode is symbolic, e.g. `g+w,o-r`, which `chmod` applies to each file's current mode, so it keeps the other bits, setuid, setgid, and sticky included. Refused for links: `chmod` changes their target, whose mode the listing doesn't have. |
| Preview | `view <abs>` | See [Previews](#previews). |
| Refresh | `pwd` | Any command reads the listing again. |

### Names

Names are attacker-controlled, both for display and for the commands that the panel builds from them.

*   **Display**: `textContent` only, like the rest of the panel. Names and paths are shown with `displayName` in the page, like `termsafe.DisplayName`: as is if all their characters are printable and visible, they have no quotes or backslashes, and their spaces can't be confused (none at the start or the end, and never two in a row), else quoted like Go's `strconv.Quote`, with the other characters escaped, e.g. `"report\u200b.pdf"` (`termsafe.GoQuote`). Two different names never look the same: a zero-width space, a direction mark, a no-break space, a trailing space, or a printable character that isn't shown (the default-ignorable code points, e.g. U+034F and the variation selectors, the braille blank, U+2800, which `unicode.IsPrint` accepts, and the replacement character, U+FFFD, which looks like a byte that isn't valid UTF-8) can't make a name look like another one. The page keeps the spaces of the lines that show names (`white-space: pre-wrap`), and doesn't reorder their characters (`unicode-bidi: bidi-override`), like the terminal: e.g. `"א 1 2.txt"` and `"2 1 א.txt"` don't look the same. Look-alike letters (homoglyphs), and the composed and decomposed forms of a letter, are out of scope. Messages, e.g. errors, are escaped once, like `termsafe.Text`: the invisible characters, e.g. `\u200b`, or `\U0001d173` past U+FFFF, and the bytes that aren't valid UTF-8, e.g. `\xff`, are escaped, and the backslashes doubled, so that a message can't fake an escape. The Go app escapes its errors, and the state's `Error` and `Link`, and the page shows them as they are (`errorText`, `shownError`): an error made of a name, quoted like `ls` shows it, e.g. `"a\u200bb": permission denied`, isn't escaped again, which would double its backslashes, and name another file. The status line shows the command with its arguments like `displayName`, in quotes if they have a space (`commandLabel`). The Delete dialogs show one name per line: `displayName` doesn't quote commas, e.g. `a, b` and `c` would look like `a` and `b, c`.
*   **Pasting**: the `sftp` commands show names and paths with `shellwords.QuoteName`, which also quotes the names with a space, a single quote, or a wildcard, and puts `./` before a name that starts with `-`, or is `~`: a name that `ls` shows, pasted as an argument, is that file, and no other. A directory named `-` is `./-`: `cd -`, as typed, is the previous directory, and `cd ./-`, or the panel's `cd /path/-`, is that directory (`relName` keeps the `./`). `Parse` decodes the escapes of `strconv.Quote` in double quotes, `\xHH` as a byte, so that names that aren't valid UTF-8 can be pasted too (`TestPasteNames`, `FuzzPasteNames`, `TestExpandArgs`, with `pkg/sftp`, and `TestSFTPGUI`, which checks the names that `ls` shows, then pastes one, with a zero-width space, in `rm`). Tab completion quotes names the same way.
*   **Safety**: names that `termsafe.Name` would change (control characters, bidi overrides such as `invoice` U+202E `fdp.exe`, which looks like `invoiceexe.pdf`) are `Safe: false`, as are the names that aren't valid UTF-8, contain `/`, or are `.` or `..`. Their actions are disabled, with a hint to use the CLI; if `CwdSafe` is false, all the actions are, except Up, Home, and Refresh. The other invisible characters are only quoted: the names that have them can be used.
*   **Which function**: each job has one function, in Go and, for the page, in JS:
    *   Show a name, e.g. in a message or the panel: `termsafe.DisplayName` / `displayName`. Never for a command line: `*`, `~`, and `-R` are shown as is.
    *   Show a name that can be pasted, e.g. in the output of the `sftp` commands and their errors: `shellwords.QuoteName`, which is `Quote` of `LiteralName` (`./-R`, `./~`).
    *   Build a command line: `shellwords.Quote`, `Join`; read one: `Parse`, with `QuoteWild` for the `sftp` commands.
    *   Show a message, e.g. from a server: `termsafe.Text` / `displayText`, once (`errorText`).
    *   Check that a name can be used as is: `termsafe.IsName`, `safeFileName`, `safePath`; in the page, `nameError` for new names.
    *   Patterns: `shellwords.EscapeWild`, `HasWild`, `UnquoteWild`; paths: `sftpPaths.resolve`, `relName`, `globPattern`, `tildeName`.
    *   The page's functions return what the Go ones do: `TestJSVectors` writes `docroot/jstest/quote-vectors.json`, with `-update`, and fails when it is stale, and the JS tests check `displayName`, `displayText`, and `goQuote` against it.
*   **Paths**: the panel always sends absolute paths, quoted with `shellwords.Join`. Absolute paths never look like flags (a file named `-R`), and never start with `~`. `ExecSFTP` rejects control characters. Before a command of the panel runs, the `sftp` loop parses its line again, like the commands do, and checks that it is the arguments that the panel gave, and that each one, after the flags, names the path that the panel gave (`checkLiteral`): the pattern that `expandArgs` gives `Glob` is that path with all its special characters escaped, which matches that path only, and the argument used when nothing matches is that path. If quoting ever stopped making the wildcards literal, the command would be refused, with an error, instead of e.g. `rm -R` on what a wildcard matches. The check is local, and cheap: it doesn't ask the server (`TestCheckLiteral` fails if it does, and checks the expansions with pkg/sftp). Typed commands aren't checked.
*   **Wildcards**: `sftp` expands globs in every argument (`expandArgs`), so a file named `*` or `a[1]` must not match other files. `Join` quotes them, and `Parse(…, QuoteWild())` turns quoted wildcards and backslashes into escaped ones that `sftp.Match` matches literally. The current and home directories are escaped in the patterns of relative names (`globPattern`): in a directory named `x[1]`, `rm junk.log` isn't `x1/junk.log`. The patterns are matched by `glob`, not pkg/sftp's `Glob`, which reads the directory of every component with a backslash, i.e. every escaped one: e.g. selecting the 5000 files of `[2024] Photos` and deleting them read the directory 5000 times, and a wildcard in a directory under one that can't be read matched nothing. `glob` reads only the directories of the components with wildcards that the user typed (`HasWild`), looks up the others, and a path without any is an `Lstat`. A pattern that ends with `/` matches directories only: `rm file/` is an error, like `ENOTDIR`; it was `rm file`.
*   **`~`**: only an argument that is `~`, or starts with `~/`, as typed and unquoted, is in the home directory (`resolve` in `sftp_paths.go`): like in a shell, `"~"` and `\~` are a file named `~` (`Parse(…, QuoteWild())` makes them `./~`), and `Quote` keeps a leading `~/` out of the quotes, e.g. `~/"my file"`; a quote or an escape before the first unquoted `/`, e.g. `~""`, also makes the `~` literal. `expandArgs` never returns names that expand again (`relName`). The panel's commands depend on this staying true.
*   **Other arguments**: an empty argument is an error, not the current directory (`rm -R ""`). The target of `ln -s` is a path, as typed: it isn't expanded, nor made relative to the current directory, except `~`. The names that aren't valid UTF-8, e.g. those of a Latin-1 directory, are escaped byte by byte in the patterns (`shellwords.EscapeWild`), so they match only themselves.
*   **Round trips**: a quoted name matches only itself as a glob pattern, with `Join` or `QuoteName` (`TestPasteNames`); hostile names, `~` included, are the files that they name, and no other, in hostile current and home directories, with `pkg/sftp` (`TestExpandArgs`, `TestCheckLiteral`); and the app removes a wildcard name, and one with a no-break space, by their absolute paths, without touching any other entry (`TestSFTPGUI`).
*   **U+FFFD**: `golang.org/x/term`'s line editor takes U+FFFD (`utf8.RuneError`) for an incomplete character, and waits for the rest of it: a U+FFFD typed or pasted at a prompt stopped it for good, Ctrl-C included. The input of the line editors is rewritten, U+FFFD to U+FFFF, a noncharacter, and their lines back (`terminal.lineInput`, `TestLineInput`). The input of remote sessions isn't.
*   **Glob tests**: the expansion (`sftpPaths` in `sftp_paths.go`, without the js build tag) is tested with pkg/sftp's real client and server, in memory, by `go test` (`TestExpandArgs`): in hostile current and home directories (`x[1]`, `*`, a backslash, `-dash`, `~`, and `caf\xe9`, which isn't valid UTF-8, each next to its look-alike), each name that the commands show, each path of the panel, and the typed names and patterns name the files that they should, and no other. `TestSFTPMatch` pins the semantics of `sftp.Match` that this depends on: a backslash escapes, names are compared as bytes, and `?` is one character or one invalid byte and never `/`; an upgrade of pkg/sftp that changes them fails it. `TestGlob` checks `glob`: a pattern without wildcards is an `Lstat`, and reads no directory, a link isn't followed, only the directories of the wildcards are read, and a directory that can't be read has no matches.

Links are shown as links, with their target and what it points to. Opening a link to a directory is `cd` to the link's path, which resolves it with `RealPath`; opening a link to a file views it.

### Previews

`view <file>` is an `sftp` command, so that it's in the history and usable from the CLI too. It:

1.  `Stat`s the file, and refuses anything that isn't a regular file: devices, FIFOs, and sockets can block or never end. Links to regular files are followed.
2.  Opens it, `Stat`s the open file again, and refuses if it's no longer a regular file. (A file swapped for a FIFO between the two steps can still block the open; Ctrl-C ends the session, which closes the connection.)
3.  Asks the page whether it has the file in its cache, see below. If not, it reads at most 32 MiB (`viewMaxSize`), since the type is only known from the bytes, and never more even if the file grows, into one buffer of the file's size: the memory of `ssh.wasm` never shrinks. Larger files are refused with a hint to use `get`.
4.  Hands the bytes to the page's viewer through the bridge's `onView` (`SetGUIViewHandler`), with the name, the absolute path, whether the path is safe, the size, and the modification time. Without a viewer, `view` fails. It works with the GUI setting off too: the viewer is a dialog of the page, not the panel, and the user asked for it.

The page decides how to show the bytes, from their content, never from the name or the server:

*   **Images**: the signature of PNG, JPEG, GIF, or WebP. The bytes go to the preview worker.
*   **Text**: valid UTF-8 without NUL bytes, shown in a `<pre>` with `textContent`, at most its first million characters. Control characters are shown as their Unicode pictures (e.g. ␛), except tabs and newlines, and C1 controls, bidi overrides and isolates, and direction marks as ⟦U+202E⟧, to prevent "Trojan Source" style tricks.
*   **Anything else**: "No preview available", with a Download button. So do the images that the worker can't decode, with its error.

There are no `blob:` URLs, no `<img>`, no `<iframe>`, and the stream helper isn't used for previews.

#### Preview worker

Images are decoded and resized in Go, in a separate WASM module, `preview.wasm` (from `go/preview`, with `go/internal/preview`, which is tested natively), that runs in a dedicated Web Worker (`docroot/preview-worker.js`):

*   **Why Go**: memory-safe decoders instead of the browser's native C/C++ ones (e.g. the libwebp heap overflow, CVE-2023-4863, was exploited in the wild), in the process that holds the agent's keys. The format allowlist is the set of decoders that are registered.
*   **Why a worker**: Go's WASM runtime is single-threaded; decoding a 12 MP JPEG takes about 0.8 s, which would freeze the terminal and the sessions. The worker is terminated when the preview closes, which returns all of its memory (the Go WASM heap never shrinks), and a crash stays in the worker.
*   **Why a separate module**: it keeps `ssh.wasm` smaller, and keeps the keys out of the worker's memory. The worker's code uses no network and no storage. It is same-origin, though, so the browser would let it: that rests on the decoders being memory-safe Go, which can't run code that isn't in the module, not on a browser boundary.

Protocol (`postMessage`; the pixel buffers are transferred, not copied):

```
→ {op: 'decode', bytes, maxW, maxH}
← {width, height, rgba, imageWidth, imageHeight, format} | {error}
→ {op: 'view', x, y, w, h, maxW, maxH}     // a region of the full image
← {width, height, rgba, imageWidth, imageHeight, format} | {error}
```

The page shows the image fitted to the dialog, and at its actual size (one pixel of the image per pixel of the screen) when the user clicks it, where it is dragged or moved with the arrow keys: each move renders the region that is shown, and only the last one when they come faster than the worker. A request that takes more than 60 s, or a worker that fails to load, stops the preview with an error, and terminates the worker.

Decoding:

1.  `image.DecodeConfig` checks the format and the dimensions before anything is decoded. The images of more than 40 megapixels (`MaxPixels`) are refused, and so are those whose decoding would take more than 320 MiB (`MaxDecodeBytes`), as `decodeCost` estimates it from the header: the worker runs in the page's process, e.g. on a phone, and the decoders allocate more than the pixels. The estimate is an early refusal, with a clear error. The limit is the memory of `preview.wasm`, which has a maximum of 768 MiB (`MaxMemory`): `build.sh` writes it in the module (`go/internal/wasmlimit`), since Go's own modules have none. An allocation past it stops the Go program, "out of memory", and the page shows "the decoder stopped", whatever the estimate missed. The garbage collector has a soft limit of 640 MiB, so that it collects before then.
    *   A progressive JPEG keeps the coefficients of all its blocks, 4 bytes per pixel of each component: a 40 MP photo takes 300 MB with 4:2:0 chroma (allowed), 600 MB without (refused). A JPEG whose chroma sampling isn't one of the six standard ratios has full-size chroma planes.
    *   Where the header doesn't say, the estimate is the worst case: a gray PNG may have a tRNS chunk, after the header, that makes it RGBA; an Adobe segment, after the frame header, even between scans, may ask for the conversion of a JPEG to RGBA, even after a JFIF segment, which `image/jpeg` forgets at the next APP0 segment; a lossless WebP, or the lossless alpha of a lossy one, may use a different group of Huffman trees for each tile of 4×4 pixels, up to 2600 groups of about 80 KB each, whatever the size of the file. The groups, at most 203 MiB, are allowed on top of the limit, which is for the pixels: an ordinary WebP of 12 to 40 megapixels may have that many, and the worst case, about 555 MiB with the file (320 MiB of pixels, 203 MiB of groups, and a file of 32 MiB), is still under the soft limit. The trees of the groups that no tile uses are read too, about 41 MiB at most, and are garbage at once: they aren't counted. The WebP chunks are read like `x/image/webp` reads them, to know which image is decoded, and a RIFF length past the end of the file is refused: the VP8 decoder allocates its partitions from the length, before reading them. It allocates the first partition, at most 512 KiB, with the length of the frame tag, before reading it too: the larger of that length and the chunk's is counted. An interlaced GIF is copied to put its rows in order, and a first frame smaller than the GIF's screen is drawn on a transparent image of the screen, like browsers show it: the estimate is the worst case, 6 bytes per pixel of the screen, at most 229 MiB, without reading the frame's descriptor.
    *   The JPEG frame header is read like `image/jpeg` reads it, e.g. skipping the same extraneous bytes, so that a file can't show the estimate another frame header than the one that is decoded. A JPEG whose frame header can't be read is refused.
    *   The estimate is tested against what the decoders allocate, on hostile files too, and fuzzed (`FuzzDecodeCost`).
    *   The CPU: each scan of a JPEG visits all the blocks of its components, even when it is empty, so a JPEG with more than 100 scans (`MaxJPEGScans`, like libjpeg-turbo's `-maxscans`) is refused. The scans are counted like `image/jpeg` reads them (`readJPEG`, which also reads the frame header, the Adobe segments, and the EXIF orientation, in one pass, `jpegSegments`): until the end of the image, e.g. not in the video that a "motion photo" has after it: thousands of small scans would keep the decoder busy for minutes. A progressive JPEG usually has about 10. Otherwise, the CPU isn't limited, until the page's timeout.
2.  Decode. Only the first frame of animated GIFs. The decoded image is checked again, and the worker keeps it for `view` requests until it's terminated.
3.  Apply the JPEG EXIF orientation, so that phone photos are upright, with a minimal parser of the orientation tag only.
4.  Resize to fit `maxW`×`maxH` (the viewer's size times `devicePixelRatio`, at most 4096, `MaxOutputSide`, which the worker sends to the page, so that a region of the actual size is rendered at its size)., never up: average blocks down to within 2× of the target, then `draw.ApproxBiLinear`, or, when the image is less than twice the target, `draw.ApproxBiLinear` from the image directly. For JPEG, the Y/Cb/Cr planes are averaged before the conversion to RGBA, to avoid converting the full image. The averages are premultiplied, and the orientation is applied to the resized image, which is smaller, in place when the pixels don't move. The blocks have their own width and height, so that the intermediate image is never much larger than the result, even for very wide or very high images. Rendering takes up to about 3.3 times the memory of the result, the blocks being up to 1.5 times the result in each direction, and 4.3 times when it is rotated (`TestRenderMemory`): 4096×4096 takes up to 275 MiB, which fits in `MaxMemory` with the decoded image.
5.  Return RGBA pixels, which the page draws with `putImageData` on a `<canvas>`.

ICC color profiles are ignored. Animated WebP, AVIF, and HEIC aren't supported.

Measurements (12 MP image, 4000×3000, Go WASM in Node/V8): `DecodeConfig` 2 ms; decoding a 6 MB JPEG 0.81 s, a 15 MB PNG 1.22 s; the YCbCr to RGBA conversion 0.33–0.37 s; resizing to 1920×1440 0.42 s, to 800×600 0.10 s (`CatmullRom` to 1920×1440 takes 1.6 s, and `ApproxBiLinear` alone 0.3 s, with aliasing).

#### Caching

*   **In memory, per session**: an LRU of 100 MB per tab (`previewCacheSize`), in the page, emptied when the `sftp` session ends (with the GUI setting off, the page isn't told: when the next session starts, or the tab closes). It keeps the files' content, and the fitted rendering of the images: going back and forth between previews doesn't read the files again, and a cached image is shown at once, while the worker decodes it again for the actual size. `view` asks the page whether it has the file, by session, path, size, and modification time, from the open file, and only reads it when the page doesn't. A file that changes without a new size or modification time (1 s resolution) could be shown as it was. A path that isn't safe isn't cached: e.g. one that isn't UTF-8 isn't the same in JSON. The cache is in the page's memory, which the browser reclaims, not in `ssh.wasm`, whose heap never shrinks.
*   **No persistent cache.** It would leave unencrypted copies of server files in the browser profile after the session, including with `persist: false`, and share the origin's best-effort storage with the key database, which browsers may evict as a whole. If it's ever added: opt-in, only with `persist` on, deleted by `db wipe` and when persist is turned off, resized output only, keyed by a hash of (host key fingerprint, user, path, size, mtime, dimensions), capped, in its own IndexedDB database (not the Cache API, so that it never gets URLs).
*   **No automatic thumbnails.** They would download and decode every image that the server lists, without the user asking: an easy way to feed hostile files to the decoder, and to use bandwidth. Previews are explicit.

### User interface

*   During an `sftp` session, the panel shows only the file manager; the keys, endpoints, etc. come back when the session ends. It opens when the panel started the session, and with the ☰ button or `ALT-C` at the `sftp>` prompt; it closes when the session ends.
*   It is docked next to the terminal (below it on a narrow screen), and the terminal is fitted to the rest, so that the commands that it runs and their errors stay on screen. A divider resizes it, with the mouse or the arrow keys. The size is for all the tabs of the page. The width is saved in the database's params when it is persisted, with the bridge's `setFilesWidth` (`SetFilesWidth`), not with a command: it changes during the session, while the main prompt is busy. It is written when no command holds the data, i.e. after the session, and the state has it (`filesWidth`) for the other tabs and windows. `db wipe` removes it.
*   Toolbar: Up, Home, Refresh, New folder, Upload, View, Download, Rename, Permissions, Delete. Breadcrumbs for `cwd`. Multi-select. Enter or double-click opens a directory, or views a file. Downloading is always explicit.
*   While a command runs (`SFTP.Ready: false`), the actions are disabled. While `Loading`, the list is marked as stale. `Truncated` and `Error` are shown above the list.
*   Keyboard: arrows, Space (select), Enter, Backspace (up), Delete, F2 (rename), and `ALT-C` to open the file manager.

## Security Considerations

Security is paramount for an SSH client. Running in a browser introduces a unique set of challenges and considerations.

*   **Sandboxing:** The entire Go application runs within the browser's WebAssembly sandbox. This provides a strong layer of isolation from the user's operating system. The application has no direct access to the local filesystem or other system resources, except through explicit user actions (e.g., file uploads/downloads) or browser APIs (e.g., IndexedDB).

*   **Private Keys:** SSH private keys are stored in the browser's IndexedDB. This data is protected by the browser's same-origin policy, which prevents other websites from accessing it. However, the data is not encrypted at rest by default within IndexedDB. To mitigate this, SSH Term employs strong encryption:
    *   **Key Encryption:** Individual private keys are encrypted with a user-provided passphrase using the standard OpenSSH keystore format. The keys that this format can't hold, e.g. ML-DSA keys, are stored in PKCS#8, encrypted like the WebAuthn keys: AES-256-GCM with a key derived from the passphrase with PBKDF2-HMAC-SHA256 (600,000 iterations), and the public key as additional authenticated data, in a `SSHTERM ENCRYPTED PRIVATE KEY` PEM block.
    *   **Database Backup:** The full database backup feature encrypts the entire dataset using a key derived from a passphrase with **PBKDF2** and then symmetrically encrypted with **XSalsa20-Poly1305** (via `nacl/secretbox`). This ensures that sensitive data, including keys and configuration, is protected when exported.

*   **Cross-Site Scripting (XSS):** The application is a single-page app and does not render any user-provided HTML. The terminal output is handled by xterm.js, which is designed to safely render terminal escape sequences and text. The Content Security Policy (CSP) is set to `default-src 'self'; style-src 'unsafe-inline' 'self'; script-src 'wasm-unsafe-eval' 'self'; base-uri 'none'; form-action 'none';`, which helps to mitigate XSS risks. The `'wasm-unsafe-eval'` is required to compile the Go WASM module.

*   **Content from SFTP servers:** Names, file contents, and errors from a server are untrusted. They are shown with `textContent`, with the characters that could change the page's text replaced, and names quoted when they have invisible characters, never as HTML or through a URL, and images are decoded by memory-safe Go code in a separate worker, whose memory has a maximum, never by the browser's decoders. See [SFTP File Manager and Previews](#sftp-file-manager-and-previews).

*   **Host keys:** A server is trusted because the user accepted its host key, because the key is in `config.json`, or because of a certificate from a trusted authority. Like OpenSSH, the client offers the algorithms of the known keys first, so that a server that has other types of keys doesn't use one that isn't known, and then all the others, so that a key that really changed is reported. That includes a known key that was replaced without being announced first, even if the server still has another known key. When the user accepts a changed key, it replaces all the known ones. The other keys that a server announces (`hostkeys-00@openssh.com`) are only learned when the connection itself uses a known key, never when the user accepted it only once or with a certificate, and only after the server signed the session ID with each new key (`hostkeys-prove-00@openssh.com`), so that it can't make the client trust the key of someone else. The known keys that a trusted server doesn't announce are forgotten. The code that is shared with `sshterm-server`, which announces its own keys the same way, is in `go/internal/hostkeys`.

*   **Clickjacking:** The app refuses to run inside a frame. Deployments that can set HTTP headers should also send `Content-Security-Policy: frame-ancestors 'none'`, since `frame-ancestors` is ignored in a `<meta>` CSP.

*   **Cross-Site Request Forgery (CSRF):** `TLSPROXY` requires a CSRF token (`__tlsproxySid` cookie and `x-csrf-token` header) for certificate requests, which is implemented in this application.

*   **WebSocket Proxy (`TLSPROXY`):** The security of the WebSocket proxy is critical. It is always configured to use TLS (WSS) to encrypt the traffic between the browser and the proxy. The proxy is also responsible for access control, determining which users can connect to which SSH servers.

*   **WebAuthn:** The use of `ecdsa-sk` keys with WebAuthn provides a very high level of security for user authentication. The private key material never leaves the hardware security key or secure enclave.

*   **Dependencies:** The project relies on `xterm.js` for terminal emulation. It's important to keep this and other dependencies up-to-date to patch any security vulnerabilities.

## Choice of Language

*   **Go:** Go is a good choice for the core client logic.
    *   **Strong Networking and Cryptography Libraries:** Go's standard library has robust support for networking, cryptography, and SSH, which are all essential for this project.
    *   **WebAssembly Support:** Go has first-class support for compiling to WebAssembly, making it possible to run the client in the browser.
    *   **Performance:** Go is a compiled language that offers good performance, which is important for a responsive terminal application.
    *   **Static Typing:** Go's static type system helps to catch errors at compile time and makes the code more maintainable.

*   **JavaScript:** JavaScript is the natural choice for the frontend.
    *   **Browser Integration:** It's the language of the web and is necessary for interacting with the DOM, browser APIs, and libraries like xterm.js.
    *   **UI and Event Handling:** JavaScript is used to create the terminal, handle user input, and manage the overall application lifecycle in the browser.

## Significant Challenges and Solutions

*   **SSH in the Browser:** The biggest challenge is that browsers cannot create raw TCP sockets.
    *   **Solution:** This is solved by using WebSockets and a WebSocket-to-TCP proxy. The Go application implements the `net.Conn` interface over a WebSocket connection, allowing the standard Go SSH library to be used with minimal modification.

*   **Terminal I/O and Emulation:** A web application needs to provide a fully functional terminal.
    *   **Solution:** The project uses `xterm.js`, a popular and well-maintained library that provides an accurate and performant terminal emulator in the browser. The Go application interacts with `xterm.js` through a JavaScript bridge to handle input and output.

*   **Secure Key Storage and Management:** Storing and using SSH keys in a browser is a significant security challenge.
    *   **Solution:** Private keys are encrypted with a user-provided passphrase before being stored in IndexedDB. The application also leverages the WebAuthn API to support hardware-backed keys, where the private key never leaves the security token.

*   **File Transfers (SFTP):** Getting files in and out of the browser sandbox is not straightforward.
    *   **Solution:** For downloads, the application uses a Service Worker to stream files from the SFTP server directly to the user's machine, avoiding the need to buffer large files in memory. For uploads, it uses the standard file input element and streams the file content to the SFTP server. Drag-and-drop is also supported. For a more detailed explanation of the streaming implementation, see [STREAMS.md](STREAMS.md).

*   **Agent Forwarding:** Implementing SSH agent functionality in the browser.
    *   **Solution:** The project includes an in-memory SSH agent implementation in Go. This agent can be populated with keys (after decrypting them with a passphrase) and forwarded to remote servers, just like a native SSH agent. The agent's contents are cleared on page reload.

