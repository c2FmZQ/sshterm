// MIT License
//
// Copyright (c) 2025 TTBT Enterprises LLC
// Copyright (c) 2025 Robin Thellend <rthellend@rthellend.com>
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
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/urfave/cli/v2"

	"github.com/c2FmZQ/sshterm/internal/jsutil"
)

func (a *App) defaultJumpHosts() string {
	jh := a.cfg.JumpHosts
	if v, ok := a.data.Params["jumpHosts"].(string); ok {
		jh = v
	}
	jh = strings.TrimSpace(jh)
	if strings.EqualFold(jh, "none") {
		return ""
	}
	return jh
}

// defaultIDP returns the URL of the default identity provider of the new
// keys, or "" if there is none. The user's setting comes first, then the
// config's.
func (a *App) defaultIDP() string {
	idp := a.cfg.IdentityProvider
	if v, ok := a.data.Params["idp"].(string); ok {
		idp = v
	}
	idp = strings.TrimSpace(idp)
	if strings.EqualFold(idp, "none") {
		return ""
	}
	return idp
}

// keyIDP returns the identity provider of a new key, from the value of an
// --idp flag: the default when it is empty, and none with "none".
func (a *App) keyIDP(idp string) string {
	idp = strings.TrimSpace(idp)
	if idp == "" {
		return a.defaultIDP()
	}
	if strings.EqualFold(idp, "none") {
		return ""
	}
	return idp
}

// checkIDP returns an error if idp isn't a valid URL.
func checkIDP(idp string) error {
	if strings.ContainsFunc(idp, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return errors.New("invalid identity provider: the URL has spaces or control characters")
	}
	if _, err := url.Parse(idp); err != nil {
		return fmt.Errorf("invalid identity provider: %w", err)
	}
	return nil
}

// shortcutsEnabled returns whether the keyboard shortcuts are on: the ones
// at the command prompt, and the ones of the tabs, see tabShortcuts. The
// user's setting comes first, then the config's, and they are on by default.
func (a *App) shortcutsEnabled() bool {
	if v, ok := a.data.Params["shortcuts"].(bool); ok {
		return v
	}
	if a.cfg.Shortcuts != nil {
		return *a.cfg.Shortcuts
	}
	return true
}

// savedTheme returns the color theme: the user's setting, which another tab
// may have changed, or the config's.
func (a *App) savedTheme() string {
	if theme, ok := a.data.Params["theme"].(string); ok {
		return theme
	}
	return a.cfg.Theme
}

func (a *App) setTheme(t string) {
	a.theme = t
	var bg, fg string
	switch t {
	case "light":
		bg, fg = "#e0e0e0", "black"
	case "green":
		bg, fg = "#003000", "lightgreen"
	default:
		// "dark", and no theme: the panel shows dark then.
		bg, fg = "black", "white"
	}
	a.cfg.Term.Get("options").Set("theme", jsutil.NewObject(map[string]any{
		"background":          bg,
		"foreground":          fg,
		"cursor":              fg,
		"cursorAccent":        bg,
		"selectionBackground": fg,
		"selectionForeground": bg,
	}))
	a.cfg.Term.Get("element").Get("parentElement").Get("style").Set("backgroundColor", bg)
}

func (a *App) setCommand() *cli.App {
	ret := &cli.App{
		Name:            "set",
		Usage:           "Set parameters",
		UsageText:       "set <gui|idp|jump-hosts|shortcuts|theme>",
		Description:     "The set command is used to change app parameters.",
		HideHelpCommand: true,
		Commands: []*cli.Command{
			{
				Name:      "gui",
				Usage:     "Show or hide the graphical command panel.",
				UsageText: "set gui [on|off|toggle]",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() > 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					if ctx.Args().Len() == 1 {
						var v bool
						switch ctx.Args().Get(0) {
						case "on":
							v = true
						case "off":
							v = false
						case "toggle":
							v = !a.guiEnabled()
						default:
							cli.ShowSubcommandHelp(ctx)
							return nil
						}
						if a.cfg.AutoConnect != nil {
							return errors.New("the gui is not available with autoConnect")
						}
						a.data.Params["gui"] = v
						if err := a.saveParams(true); err != nil {
							return err
						}
					}
					if a.guiEnabled() {
						a.term.Printf("GUI is on\n")
					} else {
						a.term.Printf("GUI is off\n")
					}
					return nil
				},
			},
			{
				Name:      "idp",
				Usage:     "Set or show the default identity provider.",
				UsageText: "set idp [<url>|none]",
				Description: "The default identity provider is used by \"keys generate\" and\n" +
					"\"keys discover\" when --idp isn't set, and by the generateKeys of\n" +
					"config.json without an identityProvider. Each key keeps the identity\n" +
					"provider that it was created with: changing the default doesn't change\n" +
					"the existing keys.",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() > 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					if ctx.Args().Len() == 1 {
						v := strings.TrimSpace(ctx.Args().Get(0))
						if strings.EqualFold(v, "none") {
							v = ""
						} else if err := checkIDP(v); err != nil {
							return err
						}
						a.data.Params["idp"] = v
						if err := a.saveParams(true); err != nil {
							return err
						}
					}
					if idp := a.defaultIDP(); idp != "" {
						a.term.Printf("Default identity provider: %s\n", idp)
					} else {
						a.term.Printf("Default identity provider: <none>\n")
					}
					return nil
				},
			},
			{
				Name:      "jump-hosts",
				Usage:     "Set or show the default jump hosts.",
				UsageText: "set jump-hosts [<jump-hosts>|none]",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() > 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					if ctx.Args().Len() == 1 {
						v := strings.TrimSpace(ctx.Args().Get(0))
						if strings.EqualFold(v, "none") {
							v = ""
						} else if v != "" {
							var parts []string
							for _, p := range strings.Split(v, ",") {
								p = strings.TrimSpace(p)
								if p == "" {
									return errors.New("invalid jump-hosts")
								}
								parts = append(parts, p)
							}
							v = strings.Join(parts, ",")
						}
						a.data.Params["jumpHosts"] = v
						if err := a.saveParams(true); err != nil {
							return err
						}
					}
					if jh := a.defaultJumpHosts(); jh != "" {
						a.term.Printf("Default jump hosts: %s\n", jh)
					} else {
						a.term.Printf("Default jump hosts: <none>\n")
					}
					return nil
				},
			},
			{
				Name:      "shortcuts",
				Usage:     "Turn the keyboard shortcuts on or off.",
				UsageText: "set shortcuts [on|off|toggle]",
				Description: "The keyboard shortcuts are listed by \"help shortcuts\". The shortcuts\n" +
					"of the tabs also work during SSH sessions. Turn them off if they\n" +
					"interfere.",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() > 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					if ctx.Args().Len() == 1 {
						var v bool
						switch ctx.Args().Get(0) {
						case "on":
							v = true
						case "off":
							v = false
						case "toggle":
							v = !a.shortcutsEnabled()
						default:
							cli.ShowSubcommandHelp(ctx)
							return nil
						}
						a.data.Params["shortcuts"] = v
						if err := a.saveParams(true); err != nil {
							return err
						}
					}
					if a.shortcutsEnabled() {
						a.term.Printf("Shortcuts are on\n")
					} else {
						a.term.Printf("Shortcuts are off\n")
					}
					return nil
				},
			},
			{
				Name:      "theme",
				Usage:     "Set the color theme.",
				UsageText: "set theme <light|dark|green>",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					switch v := ctx.Args().Get(0); v {
					case "light", "dark", "green":
						a.setTheme(v)
						a.data.Params["theme"] = v
						return a.saveParams(true)

					default:
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
				},
			},
		},
	}
	return ret
}
