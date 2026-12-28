// MIT License
//
// Copyright (c) 2026 TTBT Enterprises LLC
// Copyright (c) 2026 Robin Thellend <rthellend@rthellend.com>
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

package app

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"

	"golang.org/x/crypto/ssh"
)

// host is a known host.
type host struct {
	Name string `json:"name"`
	// Keys are the host keys, in the wire format.
	Keys [][]byte `json:"keys,omitempty"`
}

// UnmarshalJSON also reads the databases and the backups of the versions that
// had only one key by host.
func (h *host) UnmarshalJSON(b []byte) error {
	type plainHost host
	var v struct {
		plainHost
		Key []byte `json:"key"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*h = host(v.plainHost)
	if len(h.Keys) == 0 && len(v.Key) > 0 {
		h.Keys = [][]byte{v.Key}
	}
	return nil
}

// addKey adds a key to the host, unless the host already has it.
func (h *host) addKey(key []byte) {
	if !h.hasKey(key) {
		h.Keys = append(h.Keys, key)
	}
}

// keys returns the keys of the host, which may be nil.
func (h *host) keys() [][]byte {
	if h == nil {
		return nil
	}
	return h.Keys
}

// hasKey returns whether key is one of the keys of the host.
func (h *host) hasKey(key []byte) bool {
	for _, k := range h.keys() {
		if subtle.ConstantTimeCompare(k, key) == 1 {
			return true
		}
	}
	return false
}

// publicKeys returns the keys of the host, without the ones that are invalid.
func (h *host) publicKeys() []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, k := range h.keys() {
		if pub, err := ssh.ParsePublicKey(k); err == nil {
			keys = append(keys, pub)
		}
	}
	return keys
}

// fingerprints returns the fingerprints of the keys of the host.
func (h *host) fingerprints() []string {
	var fps []string
	for _, k := range h.publicKeys() {
		fps = append(fps, ssh.FingerprintSHA256(k))
	}
	return fps
}

// updateKeys replaces the keys of the host, and returns how many were added and
// removed.
func (h *host) updateKeys(keys []ssh.PublicKey) (added, removed int) {
	updated := &host{}
	for _, k := range keys {
		b := k.Marshal()
		if !h.hasKey(b) {
			added++
		}
		updated.addKey(bytes.Clone(b))
	}
	for _, k := range h.keys() {
		if !updated.hasKey(k) {
			removed++
		}
	}
	if added+removed > 0 {
		h.Keys = updated.Keys
	}
	return added, removed
}
