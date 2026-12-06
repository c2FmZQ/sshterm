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

//go:build js && wasm

package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"testing"
)

func TestCreateKeyECDSA(t *testing.T) {
	tests := []struct {
		bits  int
		curve elliptic.Curve
	}{
		{0, elliptic.P384()},
		{256, elliptic.P256()},
		{384, elliptic.P384()},
		{521, elliptic.P521()},
	}
	for _, tc := range tests {
		pub, priv, err := createKey("ecdsa", tc.bits)
		if err != nil {
			t.Fatalf("createKey(ecdsa, %d): %v", tc.bits, err)
		}
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			t.Fatalf("createKey(ecdsa, %d) pub type = %T, want *ecdsa.PublicKey", tc.bits, pub)
		}
		if ecPub.Curve != tc.curve {
			t.Errorf("createKey(ecdsa, %d) pub curve = %v, want %v", tc.bits, ecPub.Curve, tc.curve)
		}
		ecPriv, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			t.Fatalf("createKey(ecdsa, %d) priv type = %T, want *ecdsa.PrivateKey", tc.bits, priv)
		}
		if ecPriv.Curve != tc.curve {
			t.Errorf("createKey(ecdsa, %d) priv curve = %v, want %v", tc.bits, ecPriv.Curve, tc.curve)
		}
	}

	if _, _, err := createKey("ecdsa", 128); err == nil {
		t.Error("createKey(ecdsa, 128) = nil error, want error")
	}
}
