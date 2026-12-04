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
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestDecodeFormats(t *testing.T) {
	img := testImage(40, 30)
	for _, tc := range []struct {
		data   []byte
		format string
		w, h   int
	}{
		{encodePNG(t, img), "png", 40, 30},
		{encodeJPEG(t, img), "jpeg", 40, 30},
		{encodeGIF(t, img), "gif", 40, 30},
		{readTestdata(t, "lossless.webp"), "webp", 400, 300},
	} {
		im, err := Decode(tc.data)
		if err != nil {
			t.Errorf("Decode(%s) = %v", tc.format, err)
			continue
		}
		if im.Format != tc.format || im.Width != tc.w || im.Height != tc.h {
			t.Errorf("Decode(%s) = %s %d×%d, want %s %d×%d", tc.format, im.Format, im.Width, im.Height, tc.format, tc.w, tc.h)
		}
		out, err := im.Render(im.Bounds(), 1000, 1000)
		if err != nil || out.Rect.Dx() != tc.w || out.Rect.Dy() != tc.h {
			t.Errorf("Render(%s) = %v, %v", tc.format, out.Rect, err)
		}
	}
}

func TestDecodeErrors(t *testing.T) {
	data := encodePNG(t, testImage(100, 100))
	for _, tc := range []struct {
		name string
		data []byte
		want error
	}{
		// Not supported on purpose.
		{"bmp", append([]byte("BM"), make([]byte, 60)...), ErrUnsupported},
		{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`), ErrUnsupported},
		{"truncated", data[:len(data)/2], nil},
		{"header only", data[:20], nil},
	} {
		_, err := decode(tc.data, MaxPixels, MaxDecodeBytes)
		if err == nil {
			t.Errorf("%s: no error", tc.name)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if tc.want == nil && !strings.HasPrefix(err.Error(), "invalid png image: ") {
			t.Errorf("%s: %v, want invalid png image", tc.name, err)
		}
	}
	// The limit is checked before the image is decoded.
	if _, err := decode(data, 100*100-1, MaxDecodeBytes); !errors.Is(err, ErrTooLarge) {
		t.Errorf("decode() over the limit = %v, want ErrTooLarge", err)
	}
	if _, err := decode(data, 100*100, MaxDecodeBytes); err != nil {
		t.Errorf("decode() at the limit = %v", err)
	}
}

func TestRenderSize(t *testing.T) {
	im := &Image{Format: "png", src: testImage(400, 300), orientation: 1, Width: 400, Height: 300}
	for _, tc := range []struct {
		r          image.Rectangle
		maxW, maxH int
		w, h       int
	}{
		{im.Bounds(), 100, 100, 100, 75},
		{im.Bounds(), 1000, 1000, 400, 300},
		{im.Bounds(), 0, 0, 1, 1},
		{image.Rect(10, 10, 50, 30), 1000, 1000, 40, 20},
		// The region is clipped.
		{image.Rect(300, 200, 1000, 1000), 1000, 1000, 100, 100},
	} {
		out, err := im.Render(tc.r, tc.maxW, tc.maxH)
		if err != nil {
			t.Errorf("Render(%v, %d, %d) = %v", tc.r, tc.maxW, tc.maxH, err)
			continue
		}
		if out.Rect.Dx() != tc.w || out.Rect.Dy() != tc.h {
			t.Errorf("Render(%v, %d, %d) = %v, want %d×%d", tc.r, tc.maxW, tc.maxH, out.Rect, tc.w, tc.h)
		}
	}
	// At most MaxOutputSide, whatever the size of the box.
	wide := &Image{src: image.NewGray(image.Rect(0, 0, 10000, 2)), orientation: 1, Width: 10000, Height: 2}
	if out, err := wide.Render(wide.Bounds(), 1<<20, 1<<20); err != nil || out.Rect.Dx() != MaxOutputSide || out.Rect.Dy() != 1 {
		t.Errorf("Render(10000×2) = %v, %v, want %d×1", out.Rect, err, MaxOutputSide)
	}
	if _, err := im.Render(image.Rect(500, 500, 600, 600), 10, 10); err == nil {
		t.Error("Render() outside of the image succeeded")
	}
	// A region at full size has the pixels of the image.
	out, _ := im.Render(image.Rect(190, 140, 210, 160), 100, 100)
	if c := out.NRGBAAt(0, 0); c != (color.NRGBA{A: 0xff}) {
		t.Errorf("pixel (190, 140) = %v", c)
	}
	if c := out.NRGBAAt(19, 19); c != (color.NRGBA{R: 0xff, G: 0xff, A: 0xff}) {
		t.Errorf("pixel (209, 159) = %v", c)
	}
	// The blocks are averaged: when they are within the quadrants, the
	// quadrants keep their colors.
	sq := &Image{Format: "png", src: testImage(400, 400), orientation: 1, Width: 400, Height: 400}
	out, _ = sq.Render(sq.Bounds(), 4, 4)
	for _, p := range []struct {
		x, y int
		c    color.NRGBA
	}{
		{0, 0, color.NRGBA{A: 0xff}},
		{3, 0, color.NRGBA{R: 0xff, A: 0xff}},
		{0, 3, color.NRGBA{G: 0xff, A: 0xff}},
		{3, 3, color.NRGBA{R: 0xff, G: 0xff, A: 0xff}},
		{1, 2, color.NRGBA{G: 0xff, A: 0xff}},
	} {
		if c := out.NRGBAAt(p.x, p.y); c != p.c {
			t.Errorf("4×4 pixel (%d, %d) = %v, want %v", p.x, p.y, c, p.c)
		}
	}
}

// The averages of a very wide or very high image aren't much larger than
// the result: e.g. an image of 4,000,000×1, 16 MB, isn't averaged in blocks
// of 1×1, which would allocate 8 times more than the image.
func TestRenderExtremeProportions(t *testing.T) {
	for _, size := range []image.Point{{4_000_000, 1}, {1, 4_000_000}, {2_000_000, 2}} {
		src := image.NewNRGBA(image.Rectangle{Max: size})
		im := &Image{src: src, orientation: 1, Width: size.X, Height: size.Y}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		out, err := im.Render(im.Bounds(), 1000, 600)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatalf("Render(%v) = %v", size, err)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 1<<20 {
			t.Errorf("Render(%v) = %v, allocated %d bytes", size, out.Rect, alloc)
		}
	}
}

func TestOrientation(t *testing.T) {
	// a b c
	// d e f
	src := image.NewNRGBA(image.Rect(0, 0, 3, 2))
	names := "abcdef"
	for i := range names {
		src.SetNRGBA(i%3, i/3, color.NRGBA{R: names[i], A: 0xff})
	}
	for o, want := range map[int][]string{
		1: {"abc", "def"},
		2: {"cba", "fed"},
		3: {"fed", "cba"},
		4: {"def", "abc"},
		5: {"ad", "be", "cf"},
		6: {"da", "eb", "fc"},
		7: {"fc", "eb", "da"},
		8: {"cf", "be", "ad"},
	} {
		w, h := 3, 2
		if o >= 5 {
			w, h = 2, 3
		}
		im := &Image{src: src, orientation: o, Width: w, Height: h}
		out, err := im.Render(im.Bounds(), 100, 100)
		if err != nil {
			t.Fatalf("orientation %d: %v", o, err)
		}
		var got []string
		for y := range out.Rect.Dy() {
			var row []byte
			for x := range out.Rect.Dx() {
				row = append(row, out.NRGBAAt(x, y).R)
			}
			got = append(got, string(row))
		}
		if !slices.Equal(got, want) {
			t.Errorf("orientation %d: %q, want %q", o, got, want)
		}
		// A region, as it is shown.
		r, _ := im.Render(image.Rect(1, 0, 2, 1), 10, 10)
		if g := string(rune(r.NRGBAAt(0, 0).R)); g != want[0][1:2] {
			t.Errorf("orientation %d: pixel (1, 0) = %q, want %q", o, g, want[0][1:2])
		}
	}
}

// TestRenderMemory checks that rendering an image allocates about the size
// of the result, or twice when it is rotated, not copies of the image.
func TestRenderMemory(t *testing.T) {
	for _, tc := range []struct {
		srcW, srcH, orientation, maxW, maxH int
		// copies is the most memory that rendering takes, in sizes of
		// the result, see Render.
		copies float64
	}{
		// Resized directly, and converted in place.
		{4000, 3000, 1, 3000, 3000, 1},
		// Averaged, then resized.
		{4000, 3000, 1, 1000, 1000, 2},
		// Copied to be rotated.
		{4000, 3000, 6, 3000, 3000, 2},
		// Averaged in blocks of 2×2, 1.5 times the result in each
		// direction, then resized.
		{2999, 2249, 1, 1000, 1000, 3.3},
		// And rotated.
		{2999, 2249, 6, 1000, 1000, 4.3},
	} {
		src := testImage(tc.srcW, tc.srcH)
		w, h := tc.srcW, tc.srcH
		if tc.orientation >= 5 {
			w, h = h, w
		}
		im := &Image{src: src, orientation: tc.orientation, Width: w, Height: h}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		out, err := im.Render(im.Bounds(), tc.maxW, tc.maxH)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatal(err)
		}
		got, size := int64(after.TotalAlloc-before.TotalAlloc), int64(len(out.Pix))
		if float64(got) > tc.copies*float64(size)+64<<10 {
			t.Errorf("%d×%d, orientation %d, %d×%d: allocated %d bytes for %d", tc.srcW, tc.srcH, tc.orientation, tc.maxW, tc.maxH, got, size)
		}
		// The pixels are those of the image: the quadrants are black,
		// red, green, and yellow. Rotated, the top left is the bottom
		// left of the source, green, and the bottom right its top
		// right, red.
		topLeft, bottomRight := color.NRGBA{A: 0xff}, color.NRGBA{R: 0xff, G: 0xff, A: 0xff}
		if tc.orientation == 6 {
			topLeft, bottomRight = color.NRGBA{G: 0xff, A: 0xff}, color.NRGBA{R: 0xff, A: 0xff}
		}
		b := out.Rect
		if c := out.NRGBAAt(b.Dx()/4, b.Dy()/4); c != topLeft {
			t.Errorf("%d×%d, orientation %d, %d×%d: top left = %v, want %v", tc.srcW, tc.srcH, tc.orientation, tc.maxW, tc.maxH, c, topLeft)
		}
		if c := out.NRGBAAt(3*b.Dx()/4, 3*b.Dy()/4); c != bottomRight {
			t.Errorf("%d×%d, orientation %d, %d×%d: bottom right = %v, want %v", tc.srcW, tc.srcH, tc.orientation, tc.maxW, tc.maxH, c, bottomRight)
		}
	}
}

func TestJPEGOrientation(t *testing.T) {
	data := encodeJPEG(t, testImage(40, 30))
	if o := readJPEG(data).orientation; o != 1 {
		t.Errorf("readJPEG().orientation without EXIF = %d", o)
	}
	for _, bo := range []binary.ByteOrder{binary.BigEndian, binary.LittleEndian} {
		d := withOrientation(data, 6, bo)
		if o := readJPEG(d).orientation; o != 6 {
			t.Errorf("readJPEG(%v).orientation = %d, want 6", bo, o)
		}
		im, err := Decode(d)
		if err != nil || im.Width != 30 || im.Height != 40 {
			t.Errorf("Decode(%v) = %+v, %v, want 30×40", bo, im, err)
		}
	}
	// Invalid values and truncated data are ignored.
	if o := readJPEG(withOrientation(data, 9, binary.BigEndian)).orientation; o != 1 {
		t.Errorf("readJPEG(9).orientation = %d, want 1", o)
	}
	d := withOrientation(data, 6, binary.BigEndian)
	// The APP1 segment ends at byte 38.
	for n := range 38 {
		if o := readJPEG(d[:n]).orientation; o != 1 {
			t.Errorf("readJPEG(%d bytes).orientation = %d, want 1", n, o)
		}
	}
}

// TestModels checks the pixels of each color model, averaged, when the 4×2
// source is rendered as 2×1, and resized directly, at its size: the left
// half has a color, and the right half another one.
func TestModels(t *testing.T) {
	rect := image.Rect(0, 0, 4, 2)
	// halves calls set for each pixel, with whether it is in the right
	// half.
	halves := func(set func(x, y int, right bool)) {
		for y := range 2 {
			for x := range 4 {
				set(x, y, x >= 2)
			}
		}
	}
	white := color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}
	black := color.NRGBA{A: 0xff}

	// Semi-transparent pixels are averaged premultiplied, and returned
	// not premultiplied: the top row is half-transparent red, and the
	// bottom row transparent.
	nrgba := image.NewNRGBA(rect)
	halves(func(x, y int, right bool) {
		if right {
			nrgba.SetNRGBA(x, y, color.NRGBA{G: 100, A: 0xff})
		} else if y == 0 {
			nrgba.SetNRGBA(x, y, color.NRGBA{R: 200, A: 128})
		}
	})
	rgba := image.NewRGBA(rect)
	halves(func(x, y int, right bool) {
		if right {
			rgba.SetRGBA(x, y, color.RGBA{B: 0xff, A: 0xff})
		} else {
			rgba.SetRGBA(x, y, color.RGBA{R: 100, A: 128})
		}
	})
	// A color index past the palette is transparent.
	paletted := image.NewPaletted(rect, color.Palette{color.Black, color.White})
	halves(func(x, y int, right bool) {
		paletted.SetColorIndex(x, y, map[bool]uint8{false: 1, true: 200}[right])
	})
	gray := image.NewGray(rect)
	gray16 := image.NewGray16(rect)
	cmyk := image.NewCMYK(rect)
	halves(func(x, y int, right bool) {
		if !right {
			gray.SetGray(x, y, color.Gray{Y: 0xff})
			gray16.SetGray16(x, y, color.Gray16{Y: 0xffff})
			cmyk.SetCMYK(x, y, color.CMYK{C: 0xff})
		} else {
			cmyk.SetCMYK(x, y, color.CMYK{K: 0xff})
		}
	})
	// The Y/Cb/Cr planes of a JPEG are averaged before the conversion.
	ycbcr := image.NewYCbCr(rect, image.YCbCrSubsampleRatio420)
	halves(func(x, y int, right bool) {
		if !right {
			ycbcr.Y[ycbcr.YOffset(x, y)] = 0xff
		}
	})
	for i := range ycbcr.Cb {
		ycbcr.Cb[i], ycbcr.Cr[i] = 128, 128
	}
	// A lossy WebP image with alpha: the right half is half-transparent.
	nycbcra := image.NewNYCbCrA(rect, image.YCbCrSubsampleRatio420)
	copy(nycbcra.Y, ycbcr.Y)
	copy(nycbcra.Cb, ycbcr.Cb)
	copy(nycbcra.Cr, ycbcr.Cr)
	halves(func(x, y int, right bool) {
		nycbcra.A[nycbcra.AOffset(x, y)] = map[bool]uint8{false: 0xff, true: 0x80}[right]
	})

	for _, tc := range []struct {
		name string
		src  image.Image
		// The pixels of the 2×1 rendering, and of the top row at the
		// source's size, where they differ.
		left, right color.NRGBA
		top         *color.NRGBA
	}{
		{"nrgba", nrgba, color.NRGBA{R: 200, A: 64}, color.NRGBA{G: 100, A: 0xff}, &color.NRGBA{R: 200, A: 128}},
		{"rgba", rgba, color.NRGBA{R: 199, A: 128}, color.NRGBA{B: 0xff, A: 0xff}, nil},
		{"paletted", paletted, white, color.NRGBA{}, nil},
		{"gray", gray, white, black, nil},
		{"gray16", gray16, white, black, nil},
		{"cmyk", cmyk, color.NRGBA{G: 0xff, B: 0xff, A: 0xff}, black, nil},
		{"ycbcr", ycbcr, white, black, nil},
		{"nycbcra", nycbcra, white, color.NRGBA{A: 0x80}, nil},
	} {
		im := &Image{src: tc.src, orientation: 1, Width: 4, Height: 2}
		check := func(out *image.NRGBA, x int, want color.NRGBA) {
			t.Helper()
			got := out.NRGBAAt(x, 0)
			if diff(got.R, want.R) > 2 || diff(got.G, want.G) > 2 || diff(got.B, want.B) > 2 || diff(got.A, want.A) > 1 {
				t.Errorf("%s, %v: pixel %d = %v, want %v", tc.name, out.Rect.Max, x, got, want)
			}
		}
		out, err := im.Render(im.Bounds(), 2, 1)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		check(out, 0, tc.left)
		check(out, 1, tc.right)
		if out, err = im.Render(im.Bounds(), 10, 10); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		left := tc.left
		if tc.top != nil {
			left = *tc.top
		}
		check(out, 0, left)
		check(out, 3, tc.right)
	}
}

// TestWebPAlpha checks that a lossy WebP image with an ALPH chunk, raw or
// compressed, is decoded with its alpha.
func TestWebPAlpha(t *testing.T) {
	lossy, lossless := readTestdata(t, "alpha.webp"), readTestdata(t, "lossless.webp")
	ref, err := Decode(lossless)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
		// alpha returns the alpha of the pixel.
		alpha func(x, y int) uint8
	}{
		{"raw", withALPH(t, lossy, nil, 400, 300), func(int, int) uint8 { return 0x80 }},
		// The green values of the VP8L image.
		{"vp8l", withALPH(t, lossy, lossless, 400, 300), func(x, y int) uint8 {
			_, g, _, _ := ref.src.At(x, y).RGBA()
			return uint8(g >> 8)
		}},
	} {
		im, err := Decode(tc.data)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if _, ok := im.src.(*image.NYCbCrA); !ok {
			t.Fatalf("%s: decoded to %T, want *image.NYCbCrA", tc.name, im.src)
		}
		for _, p := range []image.Point{{0, 0}, {123, 45}, {399, 299}} {
			out, err := im.Render(image.Rectangle{Min: p, Max: p.Add(image.Pt(1, 1))}, 1, 1)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if got, want := out.NRGBAAt(0, 0).A, tc.alpha(p.X, p.Y); diff(got, want) > 1 {
				t.Errorf("%s: alpha of %v = %d, want %d", tc.name, p, got, want)
			}
		}
	}
}

func diff(a, b uint8) int {
	return max(int(a)-int(b), int(b)-int(a))
}

func FuzzDecode(f *testing.F) {
	img := testImage(20, 10)
	jpg := encodeJPEG(f, img)
	for _, seed := range [][]byte{
		encodePNG(f, img), jpg, withOrientation(jpg, 6, binary.LittleEndian), encodeGIF(f, img),
	} {
		f.Add(seed)
	}
	// Progressive, CMYK, and lossy WebP images, see TestDecodeCost, and
	// the hostile images, e.g. a GIF smaller than its screen, and an RGB
	// JPEG.
	testdataSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		im, err := decode(data, 1<<20, MaxDecodeBytes)
		if err != nil {
			return
		}
		if im.Width <= 0 || im.Height <= 0 || int64(im.Width)*int64(im.Height) > 1<<20 {
			t.Fatalf("decode() = %d×%d", im.Width, im.Height)
		}
		for _, r := range []image.Rectangle{im.Bounds(), image.Rect(im.Width/3, im.Height/3, im.Width, im.Height)} {
			if r.Empty() {
				continue
			}
			out, err := im.Render(r, 50, 40)
			if err != nil {
				t.Fatalf("Render(%v) = %v", r, err)
			}
			if w, h := out.Rect.Dx(), out.Rect.Dy(); w < 1 || h < 1 || w > 50 || h > 40 || w > r.Dx() || h > r.Dy() {
				t.Fatalf("Render(%v) = %d×%d", r, w, h)
			}
		}
	})
}

// BenchmarkRender renders a 12 MP photo, as JPEG decodes it, for a large
// screen.
func BenchmarkRender(b *testing.B) {
	src := image.NewYCbCr(image.Rect(0, 0, 4000, 3000), image.YCbCrSubsampleRatio420)
	for i := range src.Y {
		src.Y[i] = uint8(i)
	}
	im := &Image{Format: "jpeg", src: src, orientation: 6, Width: 3000, Height: 4000}
	for b.Loop() {
		if _, err := im.Render(im.Bounds(), 1920, 1440); err != nil {
			b.Fatal(err)
		}
	}
}

// A GIF whose first frame is smaller than its screen is shown at the size of
// the screen, with the frame where it is, and the rest transparent.
func TestGIFScreen(t *testing.T) {
	// The frame is white, at (100, 50)-(120, 60).
	im, err := decode(smallFrameGIF(t, 200, 100, 1), MaxPixels, MaxDecodeBytes)
	if err != nil {
		t.Fatalf("decode() = %v", err)
	}
	if im.Width != 200 || im.Height != 100 {
		t.Fatalf("decode() = %d×%d, want 200×100", im.Width, im.Height)
	}
	if _, _, _, a := im.src.At(10, 10).RGBA(); a != 0 {
		t.Errorf("At(10, 10) alpha = %d, want 0", a)
	}
	if r, _, _, a := im.src.At(105, 55).RGBA(); r != 0xffff || a != 0xffff {
		t.Errorf("At(105, 55) = %d, %d, want white", r, a)
	}
}
