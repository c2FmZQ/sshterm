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
	"errors"
	"sort"
	"strings"

	"github.com/urfave/cli/v2"
)

// isValidEndpointName reports whether name can be used both as an ssh target
// and in a jump-hosts list.
func isValidEndpointName(name string) bool {
	return strings.TrimSpace(name) != "" && !strings.ContainsAny(name, ":,@[]") && !strings.EqualFold(name, "none")
}

// addEndpoint adds an endpoint created with "ep add". The name is validated
// so that it can be used in a jump-hosts list.
func (a *App) addEndpoint(name, url, hostname string) error {
	if !isValidEndpointName(name) {
		return errors.New("invalid endpoint name")
	}
	if strings.TrimSpace(url) == "" {
		return errors.New("empty endpoint URL")
	}
	a.setEndpoint(name, url, hostname)
	return nil
}

// setEndpoint adds or replaces an endpoint without validating its name. It is
// used for preset endpoints from config.json, whose names predate the naming
// rules enforced by "ep add".
func (a *App) setEndpoint(name, url, hostname string) {
	a.data.Endpoints[name] = &endpoint{Name: name, URL: url, Hostname: hostname}
}

func (a *App) epCommand() *cli.App {
	return &cli.App{
		Name:            "ep",
		Usage:           "Manage server endpoints",
		UsageText:       "ep <list|add|delete>",
		Description:     "The ep command is used to manage server endpoints.",
		HideHelpCommand: true,
		DefaultCommand:  "list",
		Commands: []*cli.Command{
			{
				Name:      "list",
				Usage:     "List all server endpoints",
				UsageText: "ep list",
				Action: func(ctx *cli.Context) error {
					if len(a.data.Endpoints) == 0 {
						a.term.Printf("<none>\n")
						return nil
					}
					names := make([]string, 0, len(a.data.Endpoints))
					szName, szURL, szHostname := 5, 15, 8
					for _, ep := range a.data.Endpoints {
						names = append(names, ep.Name)
						szName = max(szName, len(ep.Name))
						szURL = max(szURL, len(ep.URL))
						szHostname = max(szHostname, len(ep.Hostname))
					}
					sort.Strings(names)
					a.term.Printf("%*s %*s %*s %s\n", -szName, "Name", -szURL, "URL", -szHostname, "Hostname", "Host key fingerprint")
					for _, n := range names {
						ep := a.data.Endpoints[n]
						fps := a.data.Hosts[n].fingerprints()
						if len(fps) == 0 {
							fps = []string{"n/a"}
						}
						hostname := ep.Hostname
						if hostname == "" {
							hostname = "-"
						}
						a.term.Printf("%*s %*s %*s %s\n", -szName, ep.Name, -szURL, ep.URL, -szHostname, hostname, fps[0])
						// The other keys are under the first one.
						for _, fp := range fps[1:] {
							a.term.Printf("%*s %*s %*s %s\n", -szName, "", -szURL, "", -szHostname, "", fp)
						}
					}
					return nil
				},
			},
			{
				Name:        "add",
				Usage:       "Add a new server endpoint",
				UsageText:   "ep add [--hostname <hostname>] <name> <url>",
				Description: "This command adds a server endpoint to the client.\n\nThe <url> is one that is configured on the proxy, e.g.\nwss://ssh.example.com/myserver.\n\nThe server's host certificate, if any, must be valid for <hostname>,\ni.e. <hostname> must be one of the principals listed therein. If\n--hostname isn't set, <name> is used.",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:  "hostname",
						Usage: "The server's hostname, used to validate host certificates.",
					},
				},
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 2 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					url := ctx.Args().Get(1)
					if err := a.addEndpoint(name, url, ctx.String("hostname")); err != nil {
						return err
					}
					return a.saveEndpoints(true)
				},
			},
			{
				Name:      "delete",
				Usage:     "Delete a server endpoint",
				UsageText: "ep delete <name>",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					delete(a.data.Endpoints, name)
					return a.saveEndpoints(true)
				},
			},
		},
	}
}
