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

package preview

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestDecodeCost checks that the estimate of the memory that decoding takes
// covers what the decoders allocate, without being much more. The files in
// testdata were made with Pillow: progressive, CMYK, and lossy WebP images,
// which the Go encoders don't make, and images of 1 pixel high or wide,
// which the decoders allocate in whole blocks; and with ImageMagick: an
// interlaced PNG.
func TestDecodeCost(t *testing.T) {
	type sample struct {
		name string
		data []byte
		// worst is true when the estimate is the worst case: the
		// configuration doesn't say which one it is.
		worst bool
	}
	var samples []sample
	for _, name := range []string{
		"prog420.jpg", "prog444.jpg", "prog-wide.jpg", "wide420.jpg", "tall422.jpg", "gray-prog.jpg",
		"cmyk.jpg", "cmyk-prog.jpg", "wide.webp", "alpha.webp", "lossless.webp", "interlaced.png",
		// Flex mode: 2×4 isn't a standard ratio.
		"flex24.jpg",
	} {
		data := readTestdata(t, name)
		// The header of a VP8L image doesn't say how many groups of
		// Huffman trees it has, see manyGroupsVP8L.
		samples = append(samples, sample{name: name, data: data, worst: name == "lossless.webp"})
	}
	// Gray PNGs, without and with a tRNS chunk, which the configuration
	// doesn't see: it makes them NRGBA or NRGBA64.
	gray := encodePNG(t, image.NewGray(image.Rect(0, 0, 3000, 100)))
	gray16 := encodePNG(t, image.NewGray16(image.Rect(0, 0, 300, 200)))
	samples = append(samples,
		sample{name: "rgba.png", data: encodePNG(t, image.NewNRGBA(image.Rect(0, 0, 300, 200)))},
		sample{name: "rgba64.png", data: encodePNG(t, image.NewNRGBA64(image.Rect(0, 0, 300, 200)))},
		sample{name: "wide64.png", data: encodePNG(t, image.NewNRGBA64(image.Rect(0, 0, 100_000, 1)))},
		sample{name: "paletted.gif", data: encodeGIF(t, image.NewPaletted(image.Rect(0, 0, 300, 200), color.Palette{color.Black, color.White}))},
		sample{name: "gray.png", data: gray, worst: true},
		sample{name: "gray16.png", data: gray16, worst: true},
		sample{name: "gray-trns.png", data: withTRNS(t, gray, 2)},
		sample{name: "gray16-trns.png", data: withTRNS(t, gray16, 2)},
		// A VP8X file without alpha, which says YCbCr, around a VP8L
		// image.
		sample{name: "vp8x-vp8l.webp", data: vp8xAround(t, readTestdata(t, "lossless.webp"), 400, 300), worst: true},
		// A lossy image with an ALPH chunk, which is decoded to an
		// NYCbCrA image: raw, or compressed like a VP8L image, whose
		// groups of Huffman trees are the worst case.
		sample{name: "alph-raw.webp", data: withALPH(t, readTestdata(t, "alpha.webp"), nil, 400, 300)},
		sample{name: "alph-vp8l.webp", data: withALPH(t, readTestdata(t, "alpha.webp"), readTestdata(t, "lossless.webp"), 400, 300), worst: true},
		// An RGB JPEG: its Adobe segment, after the frame header, says
		// so.
		sample{name: "adobe-rgb.jpg", data: adobeAfterSOF(t, encodeJPEG(t, image.NewRGBA(image.Rect(0, 0, 300, 200))))},
		// Hostile images, see fixtures_test.go. The JPEGs that hide a
		// frame header are in TestDecodeCostHostile.
		sample{name: "rgb-after-jfif.jpg", data: rgbAfterJFIF(t, 300, 200)},
		sample{name: "interlaced.gif", data: interlacedGIF(t, 300, 200)},
		// The canvas of the screen is allocated by decode, not by
		// image.Decode.
		sample{name: "small-frame.gif", data: smallFrameGIF(t, 300, 200, 0), worst: true},
		sample{name: "many-groups.webp", data: manyGroupsVP8L(208, 200)},
		sample{name: "many-groups-small.webp", data: manyGroupsVP8L(40, 40)},
	)

	for _, s := range samples {
		cfg, format, err := image.DecodeConfig(bytes.NewReader(s.data))
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		est, _, ok := decodeCost(s.data, format, cfg)
		if !ok {
			t.Fatalf("%s: no estimate", s.name)
		}
		// The estimate of a GIF is the worst case: its header isn't
		// read.
		worst := s.worst || format == "gif"
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if _, _, err := image.Decode(bytes.NewReader(s.data)); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		runtime.ReadMemStats(&after)
		got := int64(after.TotalAlloc - before.TotalAlloc)
		t.Logf("%s: %d×%d, allocated %d, estimate %d", s.name, cfg.Width, cfg.Height, got, est)
		// The decoders also allocate their buffers, e.g. 4 KB to read,
		// and the tables of JPEG.
		const slack = 96 << 10
		if got > est+slack {
			t.Errorf("%s: allocated %d bytes, more than the estimate, %d", s.name, got, est)
		}
		if !worst && est > 2*got+slack {
			t.Errorf("%s: estimate %d bytes, more than twice what is allocated, %d", s.name, est, got)
		}
	}
}

// TestDecodeCostHostile checks that the estimate is that of the frame that
// image/jpeg decodes, whatever comes before it.
func TestDecodeCostHostile(t *testing.T) {
	data := readTestdata(t, "cmyk-prog.jpg")
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	want, _, ok := decodeCost(data, "jpeg", cfg)
	if !ok {
		t.Fatal("no estimate")
	}
	for name, d := range map[string][]byte{
		// A frame of another size, which a reader that isn't
		// image/jpeg's would take for the image's.
		"hidden frame": hiddenSOF(data, cfg.Width/2+1, cfg.Height*2+1),
		"junk":         append([]byte{0xff, 0xd8, 0, 1, 2}, data[2:]...),
		"fill":         append([]byte{0xff, 0xd8, 0xff, 0xff}, data[3:]...),
	} {
		c, _, err := image.DecodeConfig(bytes.NewReader(d))
		if err != nil || c != cfg {
			t.Fatalf("%s: DecodeConfig = %+v, %v", name, c, err)
		}
		if got, _, ok := decodeCost(d, "jpeg", cfg); !ok || got != want {
			t.Errorf("%s: decodeCost = %d, %v, want %d", name, got, ok, want)
		}
	}
	// WebP chunks longer than the data: refused.
	long := longVP8(t, readTestdata(t, "wide.webp"), 1<<27)
	if _, _, err := image.DecodeConfig(bytes.NewReader(long)); err != nil {
		t.Fatalf("long VP8: DecodeConfig = %v", err)
	}
	if _, err := decode(long, MaxPixels, MaxDecodeBytes); err == nil || !strings.Contains(err.Error(), "unreadable header") {
		t.Errorf("long VP8: decode() = %v, want unreadable header", err)
	}
	// A frame header that the estimate can't read, e.g. lossless, which
	// image/jpeg refuses too: no estimate.
	bad := slices.Clone(data)
	i := bytes.Index(bad, []byte{0xff, 0xc2})
	bad[i+1] = 0xc3
	if c, _, ok := decodeCost(bad, "jpeg", cfg); ok {
		t.Errorf("decodeCost() of a lossless frame = %d, want no estimate", c)
	}
}

func TestDecodeCostLimit(t *testing.T) {
	data := readTestdata(t, "prog420.jpg")
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c, _, _ := decodeCost(data, "jpeg", cfg)
	if _, err := decode(data, MaxPixels, c-1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("decode() over the budget = %v, want ErrTooLarge", err)
	}
	if _, err := decode(data, MaxPixels, c); err != nil {
		t.Errorf("decode() within the budget = %v", err)
	}
	// The limits, at the size of a 40 MP photo, 7296×5472.
	for _, tc := range []struct {
		f    jpegFrame
		want bool
	}{
		{jpegFrame{width: 7296, height: 5472, h: []int{2, 1, 1}, v: []int{2, 1, 1}}, true},
		{jpegFrame{width: 7296, height: 5472, h: []int{2, 1, 1}, v: []int{2, 1, 1}, progressive: true}, true},
		{jpegFrame{width: 7296, height: 5472, h: []int{1, 1, 1}, v: []int{1, 1, 1}, progressive: true}, false},
		{jpegFrame{width: 7296, height: 5472, h: []int{1, 1, 1, 1}, v: []int{1, 1, 1, 1}}, true},
		{jpegFrame{width: 7296, height: 5472, h: []int{1, 1, 1, 1}, v: []int{1, 1, 1, 1}, progressive: true}, false},
		// The widest: 65535 pixels, in blocks of 16.
		{jpegFrame{width: 65535, height: 610, h: []int{2, 1, 1}, v: []int{2, 1, 1}}, true},
		{jpegFrame{width: 65535, height: 610, h: []int{1, 1, 1}, v: []int{1, 1, 1}, progressive: true}, false},
	} {
		if got := tc.f.cost() <= MaxDecodeBytes; got != tc.want {
			t.Errorf("%+v: cost %d MB, within the limit = %v, want %v", tc.f, tc.f.cost()>>20, got, tc.want)
		}
	}
}

// FuzzDecodeCost checks that the decoders never allocate much more than the
// estimate, even for images that fail to decode, e.g. that are cut short.
func FuzzDecodeCost(f *testing.F) {
	testdataSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil || checkSize(cfg.Width, cfg.Height, 1<<20) != nil {
			return
		}
		est, _, ok := decodeCost(data, format, cfg)
		if !ok || est > 64<<20 {
			return
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		image.Decode(bytes.NewReader(data))
		runtime.ReadMemStats(&after)
		got := int64(after.TotalAlloc - before.TotalAlloc)
		// The buffers and tables of the decoders.
		if slack := int64(256<<10) + est/4; got > est+slack {
			t.Errorf("%s %d×%d: allocated %d bytes, the estimate is %d", format, cfg.Width, cfg.Height, got, est)
		}
	})
}

// The groups of Huffman trees of a WebP image are allowed on top of the
// limit: an ordinary lossless image of 16 MP, or a lossy one with
// compressed alpha, isn't too large.
func TestWebPGroupsAllowed(t *testing.T) {
	var b bitWriter
	b.write(0x2f, 8)
	b.write(4500-1, 14)
	b.write(3500-1, 14)
	b.write(0, 4)
	data := riff("VP8L", append(b.bytes(), make([]byte, 16)...))
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecodeConfig() = %v", err)
	}
	if c, allowance, ok := decodeCost(data, "webp", cfg); !ok || c <= MaxDecodeBytes || c-allowance > MaxDecodeBytes {
		t.Fatalf("decodeCost() = %d, %d, %v, want more than MaxDecodeBytes, without the allowance less", c, allowance, ok)
	}
	if _, err := decode(data, MaxPixels, MaxDecodeBytes); err == nil || errors.Is(err, ErrTooLarge) {
		t.Errorf("decode() = %v, want an invalid image", err)
	}
}

// A JPEG image with too many scans is refused before it is decoded.
func TestJPEGScans(t *testing.T) {
	data := encodeJPEG(t, image.NewGray(image.Rect(0, 0, 8, 8)))
	sof0 := bytes.Index(data, []byte{0xff, 0xc0})
	sos := bytes.Index(data, []byte{0xff, 0xda})
	eoi := len(data) - 2
	if sof0 < 0 || sos < 0 || !bytes.Equal(data[eoi:], []byte{0xff, 0xd9}) {
		t.Fatal("unexpected jpeg")
	}
	// Build a progressive (SOF2) 1-block grayscale JPEG with n distinct, valid
	// progressive scans: DC (0..0) followed by single-coefficient AC initial
	// (0->1) and refinement (1->0) scans. Go 1.28's image/jpeg enforces both
	// ITU-T T.81 progressive scan consistency and a 100-scan cap.
	withScans := func(n int) []byte {
		out := slices.Clone(data[:sos])
		out[sof0+1] = 0xc2 // SOF2 (progressive)
		addScan := func(ss, se, ah, al, entropy byte) {
			out = append(out,
				0xff, 0xda, 0x00, 0x08, // SOS marker + length
				0x01, 0x01, 0x00, // 1 component (id 1, dc=0, ac=0)
				ss, se, (ah<<4)|al,
				entropy,
			)
		}
		count := 0
		addScan(0, 0, 0, 0, 0x00) // DC delta 0 (00)
		count++
		for k := byte(1); k <= 63 && count < n; k++ {
			addScan(k, k, 0, 1, 0xa0) // AC EOB (1010)
			count++
		}
		for k := byte(1); k <= 63 && count < n; k++ {
			addScan(k, k, 1, 0, 0xa0) // AC refine EOB (1010)
			count++
		}
		return append(out, data[eoi:]...)
	}
	if n := readJPEG(withScans(MaxJPEGScans)).scans; n != MaxJPEGScans {
		t.Errorf("readJPEG(%d scans).scans = %d", MaxJPEGScans, n)
	}
	if _, err := decode(withScans(MaxJPEGScans), MaxPixels, MaxDecodeBytes); err != nil {
		t.Errorf("decode() with %d scans = %v", MaxJPEGScans, err)
	}
	if _, err := decode(withScans(MaxJPEGScans+1), MaxPixels, MaxDecodeBytes); !errors.Is(err, ErrTooLarge) {
		t.Errorf("decode() with %d scans = %v, want ErrTooLarge", MaxJPEGScans+1, err)
	}

	// A "motion photo": a video after the end of the image, which image/jpeg
	// doesn't read, has many FF DA bytes. Neither do FF DA bytes in a
	// comment, or in the entropy-coded data, which can't have markers, but
	// as "\xff\x00".
	motion := append(slices.Clone(data), bytes.Repeat([]byte{0xff, 0xda, 0x00, 0x10}, 1000)...)
	com := bytes.Repeat([]byte{0xff, 0xda}, 200)
	comment := append(append(slices.Clone(data[:2]), 0xff, 0xfe, byte((len(com)+2)>>8), byte(len(com)+2)), com...)
	comment = append(comment, data[2:]...)
	for name, d := range map[string][]byte{"motion photo": motion, "comment": comment} {
		if n := readJPEG(d).scans; n != 1 {
			t.Errorf("%s: readJPEG().scans = %d, want 1", name, n)
		}
		if _, err := decode(d, MaxPixels, MaxDecodeBytes); err != nil {
			t.Errorf("%s: decode() = %v", name, err)
		}
	}
}

// The first partition of a VP8 image is allocated with the length that its
// frame tag says, before it is read: it is counted, even when the chunk is
// shorter.
func TestWebPCostFirstPartition(t *testing.T) {
	data := readTestdata(t, "alpha.webp")
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	w, h := int64(cfg.Width), int64(cfg.Height)
	before, _, ok := webpCost(data, w, h)
	if !ok {
		t.Fatal("no estimate")
	}
	// The largest length: 19 bits, after the 3 bits of the version,
	// and the bit of the key frame.
	big := slices.Clone(data)
	big[20] |= 0xe0
	big[21], big[22] = 0xff, 0xff
	after, _, ok := webpCost(big, w, h)
	if !ok {
		t.Fatal("no estimate")
	}
	n := int64(binary.LittleEndian.Uint32(data[16:]))
	if want := before - n + 1<<19 - 1; after != want {
		t.Errorf("webpCost(first partition of 512 KiB) = %d, want %d", after, want)
	}
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	alloc := m.TotalAlloc
	image.Decode(bytes.NewReader(big))
	runtime.ReadMemStats(&m)
	if got := int64(m.TotalAlloc - alloc); got > after+96<<10 {
		t.Errorf("decoding allocated %d bytes, more than the estimate, %d", got, after)
	}
}

// An ALPH chunk before a VP8L chunk is decoded too, before the VP8L chunk is
// refused: its cost is counted.
func TestWebPCostAlphaBeforeVP8L(t *testing.T) {
	const w, h = 400, 300
	vp8l := riffChunk("VP8L", make([]byte, 10))
	for _, tc := range []struct {
		alph       []byte
		extra      int64
		allowances bool
	}{
		{nil, 0, false},
		// Not compressed: a byte per pixel.
		{[]byte{0}, w * h, false},
		// Compressed like a VP8L image, with its groups.
		{[]byte{1}, w*h + 8*w*h, true},
	} {
		chunks := [][]byte{vp8l}
		if tc.alph != nil {
			chunks = [][]byte{riffChunk("ALPH", tc.alph), vp8l}
		}
		data := webpFile(chunks...)
		c, allowance, ok := webpCost(data, w, h)
		if !ok {
			t.Fatalf("webpCost(ALPH %v) failed", tc.alph)
		}
		groups := min(vp8lMaxGroupsCost, int64((w+3)/4)*int64((h+3)/4)*vp8lGroupCost)
		want, wantAllowance := 8*w*h+groups+tc.extra, groups
		if tc.allowances {
			want += groups
			wantAllowance += groups
		}
		if c != want || allowance != wantAllowance {
			t.Errorf("webpCost(ALPH %v) = %d, %d, want %d, %d", tc.alph, c, allowance, want, wantAllowance)
		}
	}
}
