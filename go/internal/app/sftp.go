// MIT License
//
// Copyright (c) 2024 TTBT Enterprises LLC
// Copyright (c) 2024 Robin Thellend <rthellend@rthellend.com>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//go:build js && wasm

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall/js"
	"time"

	"github.com/pkg/sftp"
	"github.com/urfave/cli/v2"
	"golang.org/x/term"

	"github.com/c2FmZQ/sshterm/internal/jsutil"
	"github.com/c2FmZQ/sshterm/internal/shellwords"
	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

func (a *App) sftpCommand() *cli.App {
	return &cli.App{
		Name:            "sftp",
		Usage:           "Start an SFTP connection",
		UsageText:       "sftp [-i <keyname>] <username>@<hostname>",
		Description:     "The sftp command is used to copy files to or from a remote server.",
		HideHelpCommand: true,
		Action:          a.cmdSFTP,
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "identity",
				Aliases: []string{"i"},
				Usage:   "The key to use for authentication.",
			},
			&cli.StringFlag{
				Name:    "jump-hosts",
				Aliases: []string{"J"},
				Usage:   "Connect by going through jump hosts.",
			},
		},
	}
}

func (a *App) cmdSFTP(ctx *cli.Context) error {
	if ctx.Args().Len() != 1 {
		cli.ShowSubcommandHelp(ctx)
		return nil
	}
	return a.runSFTP(ctx.Context, ctx.Args().Get(0), ctx.String("identity"), ctx.String("jump-hosts"))
}

func (a *App) runSFTP(ctx context.Context, target, keyName, jumpHosts string) (err error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer func() {
		if e := context.Cause(ctx); e != nil {
			err = e
		}
		cancel(nil)
	}()

	c, err := a.sshClient(ctx, target, keyName, jumpHosts)
	if err != nil {
		return err
	}
	// Once connected, the terminal is used for the session. Prompts are no
	// longer shown in dialogs.
	a.term.SetPromptHandler(nil)
	go sshKeepAlive(ctx, c, cancel)

	client, err := sftp.NewClient(c)
	if err != nil {
		return err
	}
	defer client.Close()

	a.term.Printf("\x1b]0;sftp %s\x07", target)
	defer func() {
		a.term.ResetSessionState()
		a.term.Printf("\x1b]0;sshterm\x07")
	}()

	raw := a.term.Raw()

	t := term.NewTerminal(raw, "sftp> ")
	cwd, err := client.Getwd()
	if err != nil {
		return fmt.Errorf("getwd: %w", err)
	}
	homeDir := cwd
	lastDir := cwd

	// The session's state for the graphical panel, see GUISFTP.
	a.sftpMu.Lock()
	a.sftpState = &GUISFTP{Target: target, Home: homeDir, Entries: []GUIFileEntry{}}
	a.sftpMu.Unlock()
	defer func() {
		// No new command can be queued for the sftp> prompt, and the
		// one that is queued, if any, must not be read by another
		// prompt.
		a.sftpAtPrompt.Store(false)
		a.cancelExecRequest(promptSFTP)
		a.sftpMu.Lock()
		a.sftpState = nil
		a.sftpGen++
		a.sftpMu.Unlock()
		a.notifyChange()
	}()
	// relist reads the entries of the session's current directory, as the
	// state has it, in the background, when the GUI is on. It may be called
	// by any goroutine.
	relist := func() {
		if !a.guiEnabled() {
			return
		}
		a.sftpMu.Lock()
		if a.sftpState == nil {
			a.sftpMu.Unlock()
			return
		}
		a.sftpGen++
		gen := a.sftpGen
		s := *a.sftpState
		s.Loading = true
		a.sftpState = &s
		dir := s.Cwd
		a.sftpMu.Unlock()
		a.notifyChange()
		go func() {
			entries, truncated, err := sftpListing(ctx, client, dir)
			a.sftpMu.Lock()
			// The state changed since, e.g. because of another
			// command, or the session ended.
			if a.sftpGen != gen || a.sftpState == nil {
				a.sftpMu.Unlock()
				return
			}
			s := *a.sftpState
			s.Loading = false
			s.Dir = dir
			s.Entries, s.Truncated, s.Error = entries, truncated, ""
			if err != nil {
				s.Entries, s.Truncated, s.Error = []GUIFileEntry{}, false, termsafe.Text(err.Error())
			}
			a.sftpState = &s
			a.sftpMu.Unlock()
			a.notifyChange()
		}()
	}
	// refreshState updates the session's state after a command, and reads
	// the entries of cwd. Only the command loop calls it: cwd is its own.
	refreshState := func() {
		a.sftpMu.Lock()
		s := *a.sftpState
		s.Cwd = cwd
		s.CwdSafe = safePath(cwd) && safePath(homeDir)
		a.sftpState = &s
		a.sftpMu.Unlock()
		a.notifyChange()
		relist()
	}
	var prompt string
	setPrompt := func() {
		dir := cwd
		if dir == homeDir {
			dir = "~"
		} else if homeDir != "/" && strings.HasPrefix(dir, homeDir+"/") {
			dir = "~" + dir[len(homeDir):]
		}
		prompt = fmt.Sprintf("\x1b[1;34m%s\x1b[1;32m sftp> \x1b[0m", termsafe.Name(dir))
		t.SetPrompt(prompt)
	}
	setPrompt()

	// resolve returns the absolute path of name, a path that the user typed
	// or that expandArgs returned. Only a name that is "~", or that starts
	// with "~/", as given, is in the home directory: "./~" is the file
	// named "~" in the current directory.
	resolve := func(name string) string {
		switch {
		case name == "~":
			return homeDir
		case strings.HasPrefix(name, "~/"):
			return path.Join(homeDir, name[2:])
		case path.IsAbs(name):
			return path.Clean(name)
		default:
			return path.Join(cwd, name)
		}
	}

	// relName returns name, an absolute path, relative to the current
	// directory if it is in it, in a form that resolve maps back to name.
	relName := func(name string) string {
		rel, ok := strings.CutPrefix(name, cwd+"/")
		if !ok {
			return name
		}
		if rel == "~" || strings.HasPrefix(rel, "~/") {
			return "./" + rel
		}
		return rel
	}

	expandArgs := func(in []string) []string {
		var out []string
		for _, pa := range in {
			dirOnly := strings.HasSuffix(pa, "/")
			matches, err := client.Glob(resolve(pa))
			if err != nil {
				out = append(out, shellwords.UnquoteWild(pa))
				continue
			}
			count := 0
			for _, m := range matches {
				if dirOnly {
					if st, err := client.Stat(m); err == nil && st.IsDir() {
						count++
						out = append(out, relName(m+"/"))
					}
					continue
				}
				count++
				out = append(out, relName(m))
			}
			if count == 0 {
				out = append(out, shellwords.UnquoteWild(pa))
			}
		}
		return out
	}

	commands := []*cli.App{
		{
			Name:            "cd",
			Usage:           "Change directory",
			UsageText:       "cd [dir]\ncd -\ncd",
			HideHelpCommand: true,
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) > 1 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				if len(args) == 0 {
					lastDir = cwd
					cwd = homeDir
					setPrompt()
					return nil
				}
				dir := args[0]
				if dir == "-" {
					lastDir, cwd = cwd, lastDir
					setPrompt()
					return nil
				}
				st, err := client.Stat(resolve(dir))
				if err != nil {
					return err
				}
				if !st.IsDir() {
					return fmt.Errorf("%s is not a directory", dir)
				}
				realDir, err := client.RealPath(resolve(dir))
				if err != nil {
					return err
				}
				lastDir = cwd
				cwd = realDir
				setPrompt()
				return nil
			},
		},
		{
			Name:            "pwd",
			Usage:           "Show the current working directory",
			UsageText:       "pwd",
			HideHelpCommand: true,
			Action: func(ctx *cli.Context) error {
				if ctx.Args().Len() != 0 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				fmt.Fprintf(t, "%s\n", termsafe.Name(cwd))
				return nil
			},
		},
		{
			Name:            "mkdir",
			Usage:           "Create a directory",
			UsageText:       "mkdir <name> [<name> ...]",
			HideHelpCommand: true,
			Flags: []cli.Flag{
				&cli.BoolFlag{
					Name:  "p",
					Usage: "Also create parent directories.",
				},
			},
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) == 0 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				var e []error
				for _, dir := range args {
					var err error
					if ctx.Bool("p") {
						err = client.MkdirAll(resolve(dir))
					} else {
						err = client.Mkdir(resolve(dir))
					}
					if err != nil {
						e = append(e, fmt.Errorf("%q: %w", dir, err))
					}
				}
				return errors.Join(e...)
			},
		},
		{
			Name:            "rmdir",
			Usage:           "Remove a directory",
			UsageText:       "rmdir <name> [<name> ...]",
			HideHelpCommand: true,
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) == 0 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				var e []error
				for _, dir := range args {
					if err := client.RemoveDirectory(resolve(dir)); err != nil {
						e = append(e, fmt.Errorf("%q: %w", dir, err))
					}
				}
				return errors.Join(e...)
			},
		},
		{
			Name:            "rm",
			Usage:           "Remove a file",
			UsageText:       "rm <name> [<name> ...]",
			HideHelpCommand: true,
			Flags: []cli.Flag{
				&cli.BoolFlag{
					Name:  "R",
					Usage: "Remove files and directories recursively.",
				},
			},
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) == 0 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				var e []error
				for _, dir := range args {
					var err error
					if ctx.Bool("R") {
						err = client.RemoveAll(resolve(dir))
					} else {
						err = client.Remove(resolve(dir))
					}
					if err != nil {
						e = append(e, fmt.Errorf("%q: %w", dir, err))
					}
				}
				return errors.Join(e...)
			},
		},
		{
			Name:            "mv",
			Usage:           "Rename a file",
			UsageText:       "mv [-n] <oldname> <newname>\nmv [-n] <name> [<name>...] <directory>\nmv -T [-n] <oldname> <newname>",
			HideHelpCommand: true,
			Flags: []cli.Flag{
				&cli.BoolFlag{
					Name:  "T",
					Usage: "Treat the destination as a name, never as a directory to move into.",
				},
				&cli.BoolFlag{
					Name:  "n",
					Usage: "Don't replace an existing destination.",
				},
			},
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) < 2 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				dest := args[len(args)-1]
				files := args[:len(args)-1]
				rename := func(src, dst string) error {
					// The check and the rename are separate requests:
					// this is only best effort. Some servers, e.g.
					// OpenSSH's, never replace a file anyway.
					if ctx.Bool("n") {
						if _, err := client.Lstat(dst); err == nil {
							return fmt.Errorf("%q -> %q: %w", src, dst, fs.ErrExist)
						}
					}
					if err := client.Rename(src, dst); err != nil {
						return fmt.Errorf("%q -> %q: %w", src, dst, err)
					}
					return nil
				}
				if !ctx.Bool("T") {
					if st, err := client.Stat(resolve(dest)); err == nil && st.IsDir() {
						var e []error
						for _, f := range files {
							if f == "" {
								continue
							}
							src := resolve(f)
							if err := rename(src, path.Join(resolve(dest), path.Base(src))); err != nil {
								e = append(e, err)
							}
						}
						return errors.Join(e...)
					}
				}
				if len(files) > 1 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				return rename(resolve(files[0]), resolve(dest))
			},
		},
		{
			Name:            "chmod",
			Usage:           "Change permissions",
			UsageText:       "chmod <mode> <name> [<name>...]",
			HideHelpCommand: true,
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) < 2 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				mode, err := strconv.ParseInt(args[0], 8, 32)
				if err != nil {
					return fmt.Errorf("mode: %w", err)
				}
				var e []error
				for _, f := range args[1:] {
					if err := client.Chmod(resolve(f), os.FileMode(mode&0o1777)); err != nil {
						e = append(e, err)
					}
				}
				return errors.Join(e...)
			},
		},
		{
			Name:            "ln",
			Usage:           "Create a link",
			UsageText:       "ln [-s] <oldname> <newname>",
			HideHelpCommand: true,
			Flags: []cli.Flag{
				&cli.BoolFlag{
					Name:  "s",
					Usage: "Create a symbolic link.",
				},
			},
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) != 2 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				oldName := args[0]
				newName := args[1]
				if ctx.Bool("s") {
					return client.Symlink(oldName, resolve(newName))
				}
				return client.Link(resolve(oldName), resolve(newName))
			},
		},
		{
			Name:            "put",
			Usage:           "Upload a file",
			UsageText:       "put\nput <dir>\nput <name>",
			Description:     "The put command initiates the upload of one of more files. Without\narguments, it uploads to the current directory. With the name of an\nexisting directory as argument, it uploads to that directory. With\na non-existent file name, it upload one file to that file name.",
			HideHelpCommand: true,
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) > 1 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				dest := cwd
				if len(args) == 1 {
					dest = resolve(args[0])
				}
				isDir := false
				if st, err := client.Stat(dest); err == nil && st.IsDir() {
					isDir = true
				}

				for _, f := range a.importFiles("", isDir) {
					fmt.Fprintf(t, "%s ", f.Name)
					var fn string
					if isDir {
						fn = path.Join(dest, path.Base(f.Name))
					} else {
						fn = dest
					}
					if err := a.sftpUploadFile(client, f, fn); err != nil {
						return err
					}
				}
				return nil
			},
		},
		{
			Name:            "get",
			Usage:           "Download a file",
			UsageText:       "get <name> [<name>...]",
			Description:     "The get command initiates the download of one of more files.",
			HideHelpCommand: true,
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) == 0 {
					cli.ShowSubcommandHelp(ctx)
					return nil
				}
				if a.streamHelper == nil {
					a.streamHelper = jsutil.NewStreamHelper()
					if a.streamHelper == nil {
						return errors.New("streaming download unavailable")
					}
				}
				get := func(p string) error {
					r, err := client.Open(p)
					if err != nil {
						return fmt.Errorf("%s: %v", p, err)
					}
					defer r.Close()
					st, err := r.Stat()
					if err != nil {
						return fmt.Errorf("%s: %v", p, err)
					}
					size := st.Size()
					_, name := path.Split(r.Name())
					calls := new(atomic.Int32)
					progress := func(total int64) {
						if calls.Load()%100 == 0 {
							fmt.Fprintf(t, "%3d%%\b\b\b\b", percent(total, size))
						}
						calls.Add(1)
					}
					name = termsafe.Name(name)
					fmt.Fprintf(t, "%s ", name)
					if err := a.streamHelper.Download(r, name, size, progress, a.cfg.StreamHook); err != nil {
						return err
					}
					calls.Store(0)
					progress(size)
					fmt.Fprintln(t)
					return nil
				}
				for _, f := range args {
					if err := get(resolve(f)); err != nil {
						return err
					}
				}
				return nil
			},
		},
		{
			Name:            "ls",
			Usage:           "List files",
			UsageText:       "ls [<name>...]",
			HideHelpCommand: true,
			Flags: []cli.Flag{
				&cli.BoolFlag{
					Name:  "l",
					Usage: "Long format.",
				},
			},
			Action: func(ctx *cli.Context) error {
				args := expandArgs(ctx.Args().Slice())
				if len(args) == 0 {
					args = []string{cwd}
				}
				type file struct {
					name string
					os.FileInfo
				}
				var files, dirs []file
				for _, arg := range args {
					info, err := client.Lstat(resolve(arg))
					if err != nil {
						fmt.Fprintf(t, "%q: %s\n", arg, termsafe.Text(err.Error()))
						continue
					}
					if info.IsDir() || (info.Mode()&os.ModeSymlink != 0 && strings.HasSuffix(arg, "/")) {
						dirs = append(dirs, file{name: arg, FileInfo: info})
					} else {
						files = append(files, file{name: strings.TrimPrefix(arg, cwd+"/"), FileInfo: info})
					}
				}
				now := time.Now().UTC()
				longFormat := func(files []file) {
					var szUID, szGID, szSize int
					for _, f := range files {
						szSize = max(szSize, len(fmt.Sprintf("%d", f.Size())))
						if st, ok := f.Sys().(*sftp.FileStat); ok {
							szUID = max(szUID, len(fmt.Sprintf("%d", st.UID)))
							szGID = max(szGID, len(fmt.Sprintf("%d", st.GID)))
						}
					}
					for _, f := range files {
						var extra string
						if f.Mode()&os.ModeSymlink != 0 {
							if link, err := client.ReadLink(resolve(f.name)); err == nil {
								extra = " -> " + termsafe.Name(link)
							}
						}
						var ts string
						if now.Sub(f.ModTime()) > 180*24*time.Hour {
							ts = f.ModTime().Format("Jan 02  2006")
						} else {
							ts = f.ModTime().Format("Jan 02 15:04")
						}
						var uid, gid uint32
						if st, ok := f.Sys().(*sftp.FileStat); ok {
							uid = st.UID
							gid = st.GID
						}
						fmt.Fprintf(t, "%s %*d %*d %*d %s %s%s\n", f.Mode(), szUID, uid, szGID, gid, szSize, f.Size(), ts, termsafe.Name(f.name), extra)
					}
				}
				shortFormat := func(files []file) {
					if len(files) == 0 {
						return
					}
					var w int
					for _, f := range files {
						w = max(len(f.name)+1, w)
					}
					step := max(a.term.Cols()/w, 1)
					for i, f := range files {
						if (i+1)%step == 0 || i == len(files)-1 {
							fmt.Fprintf(t, "%s\n", termsafe.Name(f.name))
						} else {
							fmt.Fprintf(t, "%*s", -w, termsafe.Name(f.name))
						}
					}
				}
				displayFiles := func(files []file) {
					if ctx.Bool("l") {
						longFormat(files)
					} else {
						shortFormat(files)
					}
				}
				var haveOutput bool
				if len(files) > 0 {
					haveOutput = true
					displayFiles(files)
				}
				for _, d := range dirs {
					if haveOutput {
						fmt.Fprintln(t)
					}
					haveOutput = true
					if len(files)+len(dirs) > 1 {
						fmt.Fprintf(t, "%s:\n", termsafe.Name(d.name))
					}
					var files []file
					ll, err := client.ReadDirContext(ctx.Context, resolve(d.name))
					if err != nil {
						fmt.Fprintf(t, "%q: %s\n", d.name, termsafe.Text(err.Error()))
						continue
					}
					for _, info := range ll {
						files = append(files, file{name: info.Name(), FileInfo: info})
					}
					sort.Slice(files, func(i, j int) bool {
						return strings.ToLower(files[i].name) < strings.ToLower(files[j].name)
					})
					displayFiles(files)
				}
				return nil
			},
		},
	}
	sort.Slice(commands, func(i, j int) bool {
		return commands[i].Name < commands[j].Name
	})
	commandMap := make(map[string]*cli.App)
	for _, c := range commands {
		c.Writer = t
		c.CommandNotFound = func(ctx *cli.Context, name string) {
			fmt.Fprintf(t, "Unknown command %q. Try \"help\"\n", name)
		}
		commandMap[c.Name] = c
	}

	ac := &autoCompleter{
		cmds: commands,
		moreWords: func(args []string) []string {
			if len(args) < 2 {
				return nil
			}
			last := args[len(args)-1]
			var dir string
			if strings.HasPrefix(last, "/") {
				dir = last
			} else if strings.HasPrefix(last, "~/") {
				dir = homeDir + last[1:]
			} else {
				dir = cwd + "/" + last
			}
			if last != "" && !strings.HasSuffix(last, "/") {
				dir, _ = path.Split(dir)
			}
			ll, err := client.ReadDirContext(ctx, dir)
			if err != nil {
				return nil
			}
			dirOnly := args[0] == "cd" || args[0] == "rmdir" || args[0] == "put"
			var words []string
			for _, f := range ll {
				name := strings.TrimSuffix(dir, "/") + "/" + f.Name()
				if f.Mode()&os.ModeSymlink != 0 {
					st, err := client.Stat(name)
					if err == nil {
						f = st
					}
				}
				if strings.HasPrefix(last, "~/") && strings.HasPrefix(name, homeDir+"/") {
					name = "~" + name[len(homeDir):]
				} else if !strings.HasPrefix(last, "/") {
					name = relName(name)
				}
				if f.IsDir() {
					name += "/"
				} else if dirOnly {
					continue
				}
				// Skip names that can't be displayed safely.
				if strings.HasPrefix(name, last) && termsafe.Name(name) == name {
					words = append(words, name)
				}
			}
			return words
		},
	}
	t.AutoCompleteCallback = func(line string, pos int, key rune) (newLine string, newPos int, ok bool) {
		var options []string
		newLine, newPos, options, ok = ac.autoComplete(line, pos, key)
		if len(options) > 0 {
			var w int
			for _, o := range options {
				w = max(len(o)+1, w)
			}
			step := max(a.term.Cols()/w, 1)
			fmt.Fprintf(raw, "\r\n")
			for i, o := range options {
				if (i+1)%step == 0 || i == len(options)-1 {
					fmt.Fprintf(raw, "%s\r\n", o)
				} else {
					fmt.Fprintf(raw, "%*s", -w, o)
				}
			}
			fmt.Fprintf(raw, "%s%s", prompt, line)
			if d := len(line) - pos; d > 0 {
				fmt.Fprintf(raw, "\x1b[%dD", d) // Move left d cols (CSI CUB)
			}
		}
		return
	}

	dragoverHandler := js.FuncOf(func(this js.Value, args []js.Value) any {
		event := args[0]
		event.Get("dataTransfer").Set("dropEffect", "copy")
		event.Call("preventDefault")
		return nil
	})
	defer dragoverHandler.Release()
	dropHandler := js.FuncOf(func(this js.Value, args []js.Value) any {
		event := args[0]
		event.Call("preventDefault")
		event.Call("stopPropagation")
		files := jsutil.AcceptFileDrop(event)
		// The files go to the current directory as the state has it,
		// i.e. the one that the panel shows. cwd belongs to the command
		// loop.
		a.sftpMu.Lock()
		var dir string
		if a.sftpState != nil {
			dir = a.sftpState.Cwd
		}
		a.sftpMu.Unlock()
		if dir == "" {
			return nil
		}
		go func() {
			// The panel shows the new files, even after an error.
			defer relist()
			a.term.Printf("\n")
			for _, f := range files {
				a.term.Printf("%s ", f.Name)
				if err := a.sftpUploadFile(client, f, path.Join(dir, path.Base(f.Name))); err != nil {
					a.term.Errorf("drop: %s", termsafe.Text(err.Error()))
					return
				}
			}
		}()
		return nil
	})
	defer dropHandler.Release()
	a.cfg.Term.Get("element").Call("addEventListener", "dragover", dragoverHandler)
	a.cfg.Term.Get("element").Call("addEventListener", "drop", dropHandler)
	defer a.cfg.Term.Get("element").Call("removeEventListener", "dragover", dragoverHandler)
	defer a.cfg.Term.Get("element").Call("removeEventListener", "drop", dropHandler)

	// runLine runs a command line. It returns the command's error, which is
	// also shown in the terminal, and whether the session ends.
	runLine := func(line string) (cmdErr error, exit bool) {
		pArgs, _ := shellwords.Parse(line, shellwords.QuoteWild())
		if len(pArgs) == 0 {
			return nil, false
		}
		pArgs[0] = shellwords.UnquoteWild(pArgs[0])
		switch name := pArgs[0]; name {
		case "help", "?":
			fmt.Fprintf(t, "Available commands:\n")
			maxLen := 0
			for _, c := range commands {
				maxLen = max(maxLen, len(c.Name))
			}
			for _, c := range commands {
				fmt.Fprintf(t, "  %*s - %s\n", -maxLen, c.Name, c.Usage)
			}
			fmt.Fprintf(t, "Run any command with --help for more details.\n")
			return nil, false

		case "debug":
			args := append([]string{pArgs[0]}, expandArgs(pArgs[1:])...)
			fmt.Fprintf(t, "cmdline parsing: %q -> %q\n", pArgs, args)
			return nil, false

		case "exit", "quit", "bye":
			return nil, true

		default:
			cmd, ok := commandMap[name]
			if !ok {
				fmt.Fprintf(t, "Unknown command %q. Try \"help\"\n", name)
				return fmt.Errorf("unknown command %q", name), false
			}
			jsutil.TryCatch(
				func() { // try
					if err := cmd.RunContext(ctx, pArgs); err != nil {
						fmt.Fprintf(t, "%s\n", termsafe.Text(err.Error()))
						cmdErr = err
					}
				},
				func(err any) { // catch
					fmt.Fprintf(t, "%T %v\n", err, err)
					cmdErr = fmt.Errorf("%v", err)
				},
			)
			return cmdErr, false
		}
	}

	refreshState()
	for {
		// Lines that the graphical panel queues with ExecSFTP are read
		// like typed lines, but only here, see ReadCommandLineWith.
		a.sftpAtPrompt.Store(true)
		a.notifyChange()
		line, err := a.term.ReadCommandLineWith(t.ReadLine)
		a.sftpAtPrompt.Store(false)
		a.notifyChange()
		req, skip := a.takeExecRequest(promptSFTP, line, err)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if skip {
			continue
		}
		cmdErr, exit := runLine(line)
		// The state has the command's changes before ExecSFTP returns,
		// e.g. the new Cwd, or Loading.
		if !exit {
			refreshState()
		}
		if req != nil {
			req.done <- cmdErr
		}
		if exit {
			return nil
		}
	}
}

func (a *App) sftpUploadFile(client *sftp.Client, f jsutil.ImportedFile, fn string) error {
	defer f.Content.Close()
	w, err := client.OpenFile(fn, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fmt.Errorf("%s: %v", fn, err)
	}
	buf := make([]byte, 16384)
	var total int64
	for loop := 0; ; loop++ {
		n, err := f.Content.Read(buf)
		if n > 0 {
			if nn, err := w.Write(buf[:n]); err != nil {
				w.Close()
				return err
			} else if n != nn {
				w.Close()
				return io.ErrShortWrite
			}
			total += int64(n)
			if loop%100 == 0 {
				fmt.Fprintf(a.term, "%3d%%\b\b\b\b", percent(total, f.Size))
			}
		}
		if err == io.EOF {
			fmt.Fprintf(a.term, "%3d%%\n", percent(total, f.Size))
			break
		}
		if err != nil {
			w.Close()
			return err
		}

	}
	return w.Close()
}

// percent returns n as a percentage of total, between 0 and 100. The total
// may come from the remote server and can't be trusted to be accurate.
func percent(n, total int64) int64 {
	if total <= 0 {
		return 100
	}
	return min(max(100*n/total, 0), 100)
}

// sftpSnapshot returns a copy of the state of the sftp session that runs in
// the tab, or nil if there is none.
func (a *App) sftpSnapshot() *GUISFTP {
	a.sftpMu.Lock()
	defer a.sftpMu.Unlock()
	if a.sftpState == nil {
		return nil
	}
	// The entries are never changed after they are set: they can be
	// shared.
	s := *a.sftpState
	s.Ready = a.sftpAtPrompt.Load() && a.cfg.AutoConnect == nil
	return &s
}

// sftpListing returns the entries of dir for GUISFTP, see fileEntries, with
// their links resolved.
func sftpListing(ctx context.Context, client *sftp.Client, dir string) (entries []GUIFileEntry, truncated bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	infos, err := client.ReadDirContext(ctx, dir)
	if err != nil {
		return nil, false, err
	}
	entries, truncated = fileEntries(infos, maxSFTPEntries)

	// Each link needs two requests. They run concurrently, a few at a
	// time, so that a directory with many links doesn't take a round trip
	// per request. ReadLink and Stat don't take a context: after the
	// timeout, the requests that are already sent are still waited for,
	// until the server answers or the session ends. Their results are only
	// shown.
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i := range entries {
		e := &entries[i]
		// The name of an unsafe entry isn't used, e.g. "../x".
		if e.Type != "link" || !e.Safe {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			p := path.Join(dir, e.Name)
			if target, err := client.ReadLink(p); err == nil {
				e.Link = termsafe.Name(target)
			}
			if st, err := client.Stat(p); err == nil {
				e.LinkType = fileType(st.Mode())
			}
		}()
	}
	wg.Wait()
	return entries, truncated, nil
}
