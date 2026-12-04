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
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The images of the tests: the encoders, the files of testdata, and the
// generators of hostile images, which are valid, and take much more memory to
// decode than their size or their dimensions say, or hide what they are from
// a reader that isn't image/jpeg's. The hostile images are in TestDecodeCost
// or TestDecodeCostHostile, and seed FuzzDecodeCost and FuzzDecode.

// readTestdata returns the file name of testdata.
func readTestdata(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// testdataSeeds adds the files of testdata, and the hostile images, to the
// seeds of f.
func testdataSeeds(f *testing.F) {
	files, err := filepath.Glob("testdata/*.*")
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range files {
		data := readTestdata(f, filepath.Base(name))
		f.Add(data)
		if strings.HasSuffix(name, ".jpg") {
			f.Add(hiddenSOF(data, 200, 100))
		}
	}
	f.Add(rgbAfterJFIF(f, 30, 20))
	f.Add(interlacedGIF(f, 30, 20))
	f.Add(smallFrameGIF(f, 60, 40, 1))
	f.Add(manyGroupsVP8L(40, 40))
}

// testImage returns a w×h image with a different color in each quadrant.
func testImage(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			c := color.NRGBA{A: 0xff}
			if x >= w/2 {
				c.R = 0xff
			}
			if y >= h/2 {
				c.G = 0xff
			}
			img.SetNRGBA(x, y, c)
		}
	}
	return img
}

func encodePNG(t testing.TB, img image.Image) []byte {
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return b.Bytes()
}

func encodeJPEG(t testing.TB, img image.Image) []byte {
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 95}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	return b.Bytes()
}

func encodeGIF(t testing.TB, img image.Image) []byte {
	var b bytes.Buffer
	if err := gif.Encode(&b, img, nil); err != nil {
		t.Fatalf("gif.Encode: %v", err)
	}
	return b.Bytes()
}

// withOrientation returns the JPEG image data with an EXIF APP1 segment that
// has the orientation o, in the byte order bo.
func withOrientation(data []byte, o uint16, bo binary.ByteOrder) []byte {
	tiff := make([]byte, 8+2+12+4)
	if bo == binary.LittleEndian {
		copy(tiff, "II")
	} else {
		copy(tiff, "MM")
	}
	bo.PutUint16(tiff[2:], 42)
	bo.PutUint32(tiff[4:], 8)
	bo.PutUint16(tiff[8:], 1)
	bo.PutUint16(tiff[10:], 0x0112)
	bo.PutUint16(tiff[12:], 3)
	bo.PutUint32(tiff[14:], 1)
	bo.PutUint16(tiff[18:], o)
	seg := append([]byte("Exif\x00\x00"), tiff...)
	app1 := []byte{0xff, 0xe1, 0, 0}
	binary.BigEndian.PutUint16(app1[2:], uint16(len(seg)+2))
	app1 = append(app1, seg...)
	return append(append(append([]byte{}, data[:2]...), app1...), data[2:]...)
}

// withTRNS returns the PNG image data, with a tRNS chunk of n bytes after
// its header.
func withTRNS(t *testing.T, data []byte, n int) []byte {
	t.Helper()
	const ihdrEnd = 8 + 8 + 13 + 4
	if string(data[12:16]) != "IHDR" {
		t.Fatal("no IHDR")
	}
	chunk := binary.BigEndian.AppendUint32(nil, uint32(n))
	chunk = append(chunk, "tRNS"...)
	chunk = append(chunk, make([]byte, n)...)
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(chunk[4:]))
	return slices.Concat(data[:ihdrEnd], chunk, data[ihdrEnd:])
}

// vp8xAround returns the VP8L image of a lossless WebP file, w×h, in a VP8X
// file without alpha.
func vp8xAround(t *testing.T, data []byte, w, h int) []byte {
	t.Helper()
	if string(data[12:16]) != "VP8L" {
		t.Fatal("no VP8L")
	}
	return webpFile(vp8xChunk(0, w, h), data[12:])
}

// withALPH returns the VP8 image of a lossy WebP file, w×h, in a VP8X file
// with an ALPH chunk: its alpha is 0x80, raw, or, if lossless is set, a WebP
// file of the same size, compressed like the VP8L image of lossless, whose
// green values it is.
func withALPH(t *testing.T, lossy, lossless []byte, w, h int) []byte {
	t.Helper()
	if string(lossy[12:16]) != "VP8 " {
		t.Fatal("no VP8")
	}
	// The header: no filter, and the compression.
	alph := append([]byte{0}, bytes.Repeat([]byte{0x80}, w*h)...)
	if lossless != nil {
		if string(lossless[12:16]) != "VP8L" {
			t.Fatal("no VP8L")
		}
		// The image stream, after the header of 5 bytes, which has
		// the size.
		n := binary.LittleEndian.Uint32(lossless[16:])
		alph = append([]byte{1}, lossless[20+5:20+n]...)
	}
	return webpFile(vp8xChunk(0x10, w, h), riffChunk("ALPH", alph), lossy[12:])
}

// vp8xChunk returns a VP8X chunk, with the flags, e.g. 0x10 for alpha, of a
// w×h image.
func vp8xChunk(flags byte, w, h int) []byte {
	return riffChunk("VP8X", []byte{flags, 0, 0, 0, byte(w - 1), byte((w - 1) >> 8), byte((w - 1) >> 16), byte(h - 1), byte((h - 1) >> 8), byte((h - 1) >> 16)})
}

// riffChunk returns a chunk of a RIFF file, padded to an even length.
func riffChunk(id string, data []byte) []byte {
	c := slices.Concat([]byte(id), binary.LittleEndian.AppendUint32(nil, uint32(len(data))), data)
	if len(data)%2 == 1 {
		c = append(c, 0)
	}
	return c
}

// webpFile returns a WebP file with the chunks.
func webpFile(chunks ...[]byte) []byte {
	body := slices.Concat(append([][]byte{[]byte("WEBP")}, chunks...)...)
	return slices.Concat([]byte("RIFF"), binary.LittleEndian.AppendUint32(nil, uint32(len(body))), body)
}

// adobeAfterSOF returns the JPEG image data, which has no JFIF segment, with
// an Adobe segment after its frame header, whose transform says RGB.
func adobeAfterSOF(t *testing.T, data []byte) []byte {
	t.Helper()
	i := bytes.Index(data, []byte{0xff, 0xc0})
	if i < 0 || bytes.Contains(data, []byte("JFIF")) {
		t.Fatal("unexpected JPEG")
	}
	i += 2 + int(binary.BigEndian.Uint16(data[i+2:]))
	adobe := []byte{0xff, 0xee, 0x00, 0x0e, 'A', 'd', 'o', 'b', 'e', 0, 100, 0, 0, 0, 0, 0}
	return slices.Concat(data[:i], adobe, data[i:])
}

// hiddenSOF returns the JPEG image data with a gray baseline frame header,
// w×h, that image/jpeg skips: in an APP1 segment, after "\xff\x00", which a
// reader that takes it for a segment would skip instead.
func hiddenSOF(data []byte, w, h int) []byte {
	b := []byte{0xff, 0xd8, 0xff, 0x00, 0x00, 0x0a, 0xff, 0xe1, 0x00, 0x13, 0, 0, 0, 0}
	b = append(b, 0xff, 0xc0, 0x00, 0x0b, 0x08, byte(h>>8), byte(h), byte(w>>8), byte(w), 0x01, 0x01, 0x11, 0x00)
	return append(b, data[2:]...)
}

// smallFrameGIF returns a w×h GIF image whose only frame, 20×10, at (w/2,
// h/2)-(w/2+20, h/2+10), has the color index fill, 0 black or 1 white.
func smallFrameGIF(t testing.TB, w, h int, fill uint8) []byte {
	t.Helper()
	frame := image.NewPaletted(image.Rect(w/2, h/2, w/2+20, h/2+10), color.Palette{color.Black, color.White})
	for i := range frame.Pix {
		frame.Pix[i] = fill
	}
	var buf bytes.Buffer
	err := gif.EncodeAll(&buf, &gif.GIF{
		Image:  []*image.Paletted{frame},
		Delay:  []int{0},
		Config: image.Config{Width: w, Height: h, ColorModel: frame.Palette},
	})
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// bitWriter writes the bits of a VP8L stream, least significant first.
type bitWriter struct {
	buf   []byte
	acc   uint64
	nBits uint
}

func (w *bitWriter) write(v uint32, n uint) {
	w.acc |= uint64(v) << w.nBits
	w.nBits += n
	for w.nBits >= 8 {
		w.buf = append(w.buf, byte(w.acc))
		w.acc >>= 8
		w.nBits -= 8
	}
}

// code writes a Huffman code of n bits, its most significant bit first.
func (w *bitWriter) code(c uint32, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.write(c>>i&1, 1)
	}
}

func (w *bitWriter) bytes() []byte {
	if w.nBits > 0 {
		return append(w.buf, byte(w.acc))
	}
	return w.buf
}

// codeLengthOrder is the order of the code lengths of the code-length code.
var codeLengthOrder = [19]uint32{17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

// tree writes a VP8L Huffman tree whose first n symbols have the code length
// l, which makes it a complete tree when n is 1<<l. Its code-length code has
// one symbol: the n code lengths take no bits.
func (w *bitWriter) tree(l, n uint32) {
	w.write(0, 1) // Not a simple code.
	nCodes := uint32(0)
	for i, c := range codeLengthOrder {
		if c == l {
			nCodes = uint32(i) + 1
		}
	}
	w.write(nCodes-4, 4)
	for _, c := range codeLengthOrder[:nCodes] {
		if c == l {
			w.write(1, 3)
		} else {
			w.write(0, 3)
		}
	}
	// The number of code lengths: n.
	w.write(1, 1)
	bits := uint32(2)
	for 1<<bits < n-2+1 {
		bits += 2
	}
	w.write((bits-2)/2, 3)
	w.write(n-2, uint(bits))
}

// simpleTree writes a VP8L Huffman tree with the one symbol 0.
func (w *bitWriter) simpleTree() {
	w.write(1, 1) // Simple.
	w.write(0, 1) // 1 symbol.
	w.write(0, 1) // Of 1 bit.
	w.write(0, 1)
}

// riff returns the WebP file of a chunk.
func riff(fourCC string, chunk []byte) []byte {
	return webpFile(riffChunk(fourCC, chunk))
}

// manyGroupsVP8L returns a lossless WebP image of w×h, at least 4×4, whose
// tiles of 4×4 each use a different group of Huffman trees, as many as the
// decoder allows, with a color cache of 2048 entries: its trees are the
// largest that there can be.
func manyGroupsVP8L(w, h int) []byte {
	var b bitWriter
	b.write(0x2f, 8)
	b.write(uint32(w-1), 14)
	b.write(uint32(h-1), 14)
	b.write(0, 1) // No alpha.
	b.write(0, 3) // Version 0.
	b.write(0, 1) // No transforms.
	b.write(1, 1) // A color cache,
	b.write(11, 4)
	b.write(1, 1) // and groups, in tiles of 4×4.
	b.write(0, 3)
	tw, th := (w+3)/4, (h+3)/4
	groups := min(tw*th, 2600)
	// The image of the groups: their indices are its green and red.
	b.write(0, 1) // No color cache.
	b.tree(8, 256)
	b.tree(4, 16)
	b.simpleTree()
	b.simpleTree()
	b.simpleTree()
	for i := range tw * th {
		g := i % groups
		b.code(uint32(g&0xff), 8)
		b.code(uint32(g>>8), 4)
	}
	// The groups. The green tree has 280 symbols, and those of the color
	// cache.
	for range groups {
		b.tree(11, 2048)
		b.tree(8, 256)
		b.tree(8, 256)
		b.tree(8, 256)
		b.tree(5, 32)
	}
	// The pixels: the first entry of the color cache, symbol 280.
	for range w * h {
		b.code(280, 11)
	}
	return riff("VP8L", b.bytes())
}

// rgbAfterJFIF returns a w×h JPEG image with a JFIF segment, which says
// YCbCr, an Adobe segment, whose transform says RGB, and another APP0
// segment: image/jpeg forgets the JFIF segment, and converts the image to
// RGBA.
func rgbAfterJFIF(t testing.TB, w, h int) []byte {
	t.Helper()
	data := encodeJPEG(t, image.NewRGBA(image.Rect(0, 0, w, h)))
	if bytes.Contains(data, []byte("JFIF")) {
		t.Fatal("unexpected JPEG")
	}
	jfif := []byte{0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0}
	adobe := []byte{0xff, 0xee, 0x00, 0x0e, 'A', 'd', 'o', 'b', 'e', 0, 100, 0, 0, 0, 0, 0}
	jfxx := []byte{0xff, 0xe0, 0x00, 0x08, 'J', 'F', 'X', 'X', 0, 0x13}
	return slices.Concat(data[:2], jfif, adobe, jfxx, data[2:])
}

// interlacedGIF returns a w×h GIF image whose rows are interlaced, which
// image/gif copies to put them in order.
func interlacedGIF(t testing.TB, w, h int) []byte {
	t.Helper()
	data := encodeGIF(t, image.NewPaletted(image.Rect(0, 0, w, h), color.Palette{color.Black, color.White}))
	i := 13
	if data[10]&0x80 != 0 {
		i += 3 << (data[10]&7 + 1)
	}
	if data[i] != 0x2c {
		t.Fatal("unexpected GIF")
	}
	// The flags of the image descriptor.
	data[i+9] |= 0x40
	return data
}

// longVP8 returns the lossy WebP image data with a VP8 chunk, and RIFF, that
// say that they are n bytes long: the VP8 decoder allocates its partitions
// from the length, before reading them.
func longVP8(t testing.TB, data []byte, n uint32) []byte {
	t.Helper()
	if string(data[12:16]) != "VP8 " {
		t.Fatal("no VP8")
	}
	data = slices.Clone(data)
	binary.LittleEndian.PutUint32(data[4:], n+12)
	binary.LittleEndian.PutUint32(data[16:], n)
	return data
}
