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
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestKnownHost(t *testing.T) {
	var pubs []ssh.PublicKey
	var blobs [][]byte
	for range 3 {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, k)
		blobs = append(blobs, k.Marshal())
	}

	var none *host
	if none.keys() != nil || none.hasKey(blobs[0]) || none.publicKeys() != nil {
		t.Error("a nil host has keys")
	}
	if h := (&host{Name: "a"}); h.keys() != nil || h.hasKey(nil) {
		t.Error("a host without keys has keys")
	}

	h := &host{Name: "a"}
	h.addKey(blobs[0])
	h.addKey(blobs[1])
	h.addKey(blobs[0])
	if want := (&host{Name: "a", Keys: blobs[:2]}); !reflect.DeepEqual(h, want) {
		t.Errorf("host = %+v, want %+v", h, want)
	}
	if !h.hasKey(blobs[0]) || !h.hasKey(blobs[1]) || h.hasKey(blobs[2]) {
		t.Error("unexpected keys")
	}

	for _, tc := range []struct {
		keys           []ssh.PublicKey
		want           [][]byte
		added, removed int
	}{
		// The same keys: nothing changes, not even their order.
		{[]ssh.PublicKey{pubs[1], pubs[0]}, blobs[:2], 0, 0},
		{[]ssh.PublicKey{pubs[1], pubs[2]}, blobs[1:], 1, 1},
		{[]ssh.PublicKey{pubs[2]}, blobs[2:], 0, 1},
		{pubs, blobs, 2, 0},
	} {
		added, removed := h.updateKeys(tc.keys)
		if added != tc.added || removed != tc.removed {
			t.Errorf("updateKeys() = %d, %d, want %d, %d", added, removed, tc.added, tc.removed)
		}
		if got := h.keys(); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("keys() = %x, want %x", got, tc.want)
		}
	}
}

// The older versions had only one key by host.
func TestKnownHostJSON(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want [][]byte
		out  string
	}{
		{`{"name":"a"}`, nil, `{"name":"a"}`},
		{`{"name":"a","key":"AQI="}`, [][]byte{{1, 2}}, `{"name":"a","keys":["AQI="]}`},
		{`{"name":"a","keys":["AQI=","Aw=="]}`, [][]byte{{1, 2}, {3}}, `{"name":"a","keys":["AQI=","Aw=="]}`},
	} {
		// Like the database and the backups.
		var hosts map[string]*host
		if err := json.Unmarshal([]byte(`{"a":`+tc.in+`}`), &hosts); err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if want := (&host{Name: "a", Keys: tc.want}); !reflect.DeepEqual(hosts["a"], want) {
			t.Errorf("%s: host = %+v, want %+v", tc.in, hosts["a"], want)
		}
		b, err := json.Marshal(hosts["a"])
		if err != nil {
			t.Fatal(err)
		}
		if got := string(b); got != tc.out {
			t.Errorf("%s: json = %s, want %s", tc.in, got, tc.out)
		}
	}
	var h host
	if err := json.Unmarshal([]byte(`{"name":"a","key":1}`), &h); err == nil {
		t.Error("invalid key: no error")
	}
}
