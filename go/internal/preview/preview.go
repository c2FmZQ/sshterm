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

// Package preview decodes images and resizes them for the previews of the
// sftp view command. It runs in a Web Worker, in its own WASM module, see
// go/preview, so that the images, which come from servers, are decoded by
// memory-safe decoders, away from the keys.
//
// The formats are those of the registered decoders: PNG, JPEG, GIF (the
// first frame), and WebP. The images are refused before they are decoded
// if they have more than MaxPixels, if decoding them would take more than
// MaxDecodeBytes, as decodeCost estimates it from their header, or if they
// are JPEGs with more than MaxJPEGScans scans.
package preview

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"

	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

// The limits. The size of the files is limited by the view command.
const (
	// MaxPixels is the largest image that is decoded, in pixels.
	MaxPixels = 40_000_000
	// MaxDecodeBytes is the most memory that decoding an image may take,
	// as decodeCost estimates it from the image's header. The worker runs
	// in the page's process, e.g. on a phone. E.g. a 40 MP photo in a
	// baseline JPEG takes 60 MB, in a progressive one 300 MB.
	MaxDecodeBytes = 320 << 20
	// MaxOutputSide is the largest width or height of a rendered image: a
	// rendering of 4096×4096, 64 MiB, takes up to about 4.3 times that, see
	// Render, with the image, up to MaxDecodeBytes, within MaxMemory. The
	// page renders the regions of the actual size at most this size.
	MaxOutputSide = 4096
	// MaxMemory is the most memory that preview.wasm can have: go/build.sh
	// sets it in the module, see go/internal/wasmlimit. An allocation past
	// it stops the decoder with an error, whatever decodeCost estimated.
	// It is more than MaxDecodeBytes, for the file, the rendering, and the
	// garbage collector; SoftMemoryLimit makes it collect before then.
	MaxMemory = 768 << 20
	// SoftMemoryLimit is the memory limit of preview.wasm's garbage
	// collector, see runtime/debug.SetMemoryLimit.
	SoftMemoryLimit = 640 << 20
	// MaxJPEGScans is the most scans that a JPEG image may have. Each
	// one visits all the blocks of its components, even when it is
	// empty: thousands of small scans would keep the decoder busy for
	// minutes. A progressive image usually has about 10. libjpeg-turbo
	// has the same kind of limit, see its -maxscans option.
	MaxJPEGScans = 100
)

var (
	// ErrUnsupported is returned for the formats that have no decoder.
	ErrUnsupported = errors.New("unsupported image format")
	// ErrTooLarge is returned for the images that are over one of the
	// limits: MaxPixels, MaxDecodeBytes, or MaxJPEGScans.
	ErrTooLarge = errors.New("image too large")
)

// Image is a decoded image.
type Image struct {
	// Format is the image's format, e.g. "png".
	Format string
	// Width and Height are the image's size, as it is shown, i.e. after
	// the orientation of its EXIF data.
	Width, Height int

	src         image.Image
	orientation int
}

// Decode decodes data, with the limits: MaxPixels, MaxDecodeBytes, with the
// allowance of decodeCost, and MaxJPEGScans.
func Decode(data []byte) (*Image, error) {
	return decode(data, MaxPixels, MaxDecodeBytes)
}

func decode(data []byte, maxPixels, maxBytes int64) (*Image, error) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if errors.Is(err, image.ErrFormat) {
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, fmt.Errorf("invalid %s image: %w", format, err)
	}
	if err := checkSize(cfg.Width, cfg.Height, maxPixels); err != nil {
		return nil, err
	}
	c, allowance, ok := decodeCost(data, format, cfg)
	if !ok {
		return nil, fmt.Errorf("invalid %s image: unreadable header", format)
	}
	// The limit is for the pixels: the allowance is on top of it.
	if c-allowance > maxBytes {
		return nil, fmt.Errorf("%w: %d×%d, it would take %d MB to decode, the limit is %d MB", ErrTooLarge, cfg.Width, cfg.Height, (c-allowance)>>20, maxBytes>>20)
	}
	var jpg jpegInfo
	if format == "jpeg" {
		jpg = readJPEG(data)
		if jpg.scans > MaxJPEGScans {
			return nil, fmt.Errorf("%w: the jpeg image has %d scans, the limit is %d", ErrTooLarge, jpg.scans, MaxJPEGScans)
		}
	}
	src, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("invalid %s image: %w", format, err)
	}
	// The first frame of a GIF may be smaller than its logical screen,
	// which is the image's size: it is drawn where it is on the screen,
	// the rest of which is transparent, like browsers show it.
	if format == "gif" && src.Bounds() != image.Rect(0, 0, cfg.Width, cfg.Height) {
		screen := image.NewNRGBA(image.Rect(0, 0, cfg.Width, cfg.Height))
		draw.Draw(screen, src.Bounds(), src, src.Bounds().Min, draw.Src)
		src = screen
	}
	// The decoded image is what is used, e.g. the first frame of a GIF,
	// drawn on its screen: it is the size of the configuration.
	b := src.Bounds()
	im := &Image{Format: format, src: src, orientation: 1}
	if format == "jpeg" {
		im.orientation = jpg.orientation
	}
	im.Width, im.Height = b.Dx(), b.Dy()
	if im.orientation >= 5 {
		im.Width, im.Height = im.Height, im.Width
	}
	return im, nil
}

func checkSize(w, h int, maxPixels int64) error {
	if w <= 0 || h <= 0 {
		return errors.New("invalid image: empty")
	}
	if int64(w)*int64(h) > maxPixels {
		return fmt.Errorf("%w: %d×%d, the limit is %d megapixels", ErrTooLarge, w, h, maxPixels/1_000_000)
	}
	return nil
}

// Bounds returns the bounds of the image, as it is shown.
func (im *Image) Bounds() image.Rectangle {
	return image.Rect(0, 0, im.Width, im.Height)
}

// Render returns the region r of the image, as it is shown, resized to fit
// in maxW×maxH, at most MaxOutputSide, without making it larger, as
// non-premultiplied RGBA pixels. It takes up to about 3.3 times the memory
// of the result, and 4.3 times when it is rotated: the averages of blocks of
// up to 1.5 times the result in each direction, the resized result, and its
// rotated copy.
func (im *Image) Render(r image.Rectangle, maxW, maxH int) (*image.NRGBA, error) {
	r = r.Intersect(im.Bounds())
	if r.Empty() {
		return nil, errors.New("empty region")
	}
	maxW = min(max(maxW, 1), MaxOutputSide)
	maxH = min(max(maxH, 1), MaxOutputSide)
	tw, th := fit(r.Dx(), r.Dy(), maxW, maxH)

	// The region and the size in the source's orientation.
	sr := im.sourceRect(r)
	sw, sh := tw, th
	if im.orientation >= 5 {
		sw, sh = th, tw
	}
	// Average nx×ny blocks down to within 2× of the size, then resize. The
	// blocks aren't square when the proportions change, e.g. when a very
	// wide image is resized to 1 pixel high: the result of the averages is
	// never much larger than the size.
	// Without averages, the region is resized directly: a copy of it would
	// be up to 4 times the size of the result.
	nx, ny := max(1, sr.Dx()/sw), max(1, sr.Dy()/sh)
	var out *image.RGBA
	if nx == 1 && ny == 1 {
		out = image.NewRGBA(image.Rect(0, 0, sw, sh))
		draw.ApproxBiLinear.Scale(out, out.Rect, fullPalette(im.src), sr, draw.Src, nil)
	} else {
		out = boxRGBA(im.src, sr, nx, ny)
		if b := out.Bounds(); b.Dx() != sw || b.Dy() != sh {
			dst := image.NewRGBA(image.Rect(0, 0, sw, sh))
			draw.ApproxBiLinear.Scale(dst, dst.Rect, out, b, draw.Src, nil)
			out = dst
		}
	}
	return orient(out, im.orientation), nil
}

// fullPalette returns src, or, if it is paletted, src with a palette of 256
// colors, which are transparent past its own: x/image/draw doesn't check
// that the color indices are in the palette. The decoders don't return such
// indices, image/gif refuses them, and image/png extends the palette: it is
// a defense against a change of theirs, which would panic.
func fullPalette(src image.Image) image.Image {
	p, ok := src.(*image.Paletted)
	if !ok || len(p.Palette) >= 256 {
		return src
	}
	pal := make(color.Palette, 256)
	for i := range pal {
		pal[i] = color.Transparent
	}
	copy(pal, p.Palette)
	return &image.Paletted{Pix: p.Pix, Stride: p.Stride, Rect: p.Rect, Palette: pal}
}

// fit returns the size of a w×h image that fits in maxW×maxH, never larger
// than w×h.
func fit(w, h, maxW, maxH int) (int, int) {
	scale := min(float64(maxW)/float64(w), float64(maxH)/float64(h), 1)
	return max(1, int(float64(w)*scale+0.5)), max(1, int(float64(h)*scale+0.5))
}

// sourcePoint returns the point of the source image that is shown at (u, v),
// for a source image of size w×h.
func sourcePoint(u, v, w, h, orientation int) (int, int) {
	switch orientation {
	case 2: // Mirrored horizontally.
		return w - 1 - u, v
	case 3: // Rotated 180°.
		return w - 1 - u, h - 1 - v
	case 4: // Mirrored vertically.
		return u, h - 1 - v
	case 5: // Transposed.
		return v, u
	case 6: // Rotated 90° clockwise to be shown.
		return v, h - 1 - u
	case 7: // Transversed.
		return w - 1 - v, h - 1 - u
	case 8: // Rotated 90° counterclockwise to be shown.
		return w - 1 - v, u
	default:
		return u, v
	}
}

// sourceRect returns the region of the source image that is shown in r.
func (im *Image) sourceRect(r image.Rectangle) image.Rectangle {
	b := im.src.Bounds()
	x0, y0 := sourcePoint(r.Min.X, r.Min.Y, b.Dx(), b.Dy(), im.orientation)
	x1, y1 := sourcePoint(r.Max.X-1, r.Max.Y-1, b.Dx(), b.Dy(), im.orientation)
	return image.Rect(min(x0, x1), min(y0, y1), max(x0, x1)+1, max(y0, y1)+1).Add(b.Min)
}

// orient returns src, premultiplied, as it is shown, not premultiplied. Its
// pixels are converted in place when they don't move, else copied.
func orient(src *image.RGBA, orientation int) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if orientation < 2 || orientation > 8 {
		for v := range h {
			row := src.Pix[src.PixOffset(b.Min.X, b.Min.Y+v):][:4*w]
			for i := 0; i < len(row); i += 4 {
				unpremultiply(row[i:i+4], row[i:i+4])
			}
		}
		return &image.NRGBA{Pix: src.Pix, Stride: src.Stride, Rect: b}
	}
	dw, dh := w, h
	if orientation >= 5 {
		dw, dh = h, w
	}
	dst := image.NewNRGBA(image.Rect(0, 0, dw, dh))
	for v := range dh {
		for u := range dw {
			x, y := sourcePoint(u, v, w, h, orientation)
			unpremultiply(dst.Pix[dst.PixOffset(u, v):][:4], src.Pix[src.PixOffset(b.Min.X+x, b.Min.Y+y):][:4])
		}
	}
	return dst
}

// unpremultiply sets d to the premultiplied RGBA pixel s, not premultiplied.
// They may be the same.
func unpremultiply(d, s []byte) {
	switch a := s[3]; a {
	case 0xff:
		copy(d, s)
	case 0:
		clear(d)
	default:
		// A color is never more than its alpha when it is premultiplied,
		// but the resizing rounds.
		for i := range 3 {
			d[i] = uint8(min((uint32(s[i])*0xff+uint32(a)/2)/uint32(a), 0xff))
		}
		d[3] = a
	}
}

// boxRGBA returns the region r of src, with the average of each nx×ny block,
// premultiplied. The blocks at the right and bottom edges may be smaller.
func boxRGBA(src image.Image, r image.Rectangle, nx, ny int) *image.RGBA {
	ow, oh := (r.Dx()+nx-1)/nx, (r.Dy()+ny-1)/ny
	dst := image.NewRGBA(image.Rect(0, 0, ow, oh))
	// The sums of the 4 channels of each block of a row of blocks.
	sums := make([]uint64, 4*ow)
	acc, ycc := accumulator(src)
	for j := range oh {
		clear(sums)
		y0 := r.Min.Y + j*ny
		y1 := min(y0+ny, r.Max.Y)
		for y := y0; y < y1; y++ {
			acc(y, r.Min.X, r.Max.X, nx, sums)
		}
		for i := range ow {
			count := uint64((y1 - y0) * min(nx, r.Dx()-i*nx))
			s := sums[4*i : 4*i+4]
			var v [4]uint8
			for k := range 4 {
				v[k] = uint8((s[k] + count/2) / count)
			}
			if ycc {
				// The average of the planes, converted once.
				v[0], v[1], v[2] = color.YCbCrToRGB(v[0], v[1], v[2])
			}
			copy(dst.Pix[dst.PixOffset(i, j):], v[:])
		}
	}
	return dst
}

// accumulator returns a function that adds the pixels of row y of src,
// from x0 to x1, to the sums of their n-pixel blocks, premultiplied. With
// ycc, the sums are of Y, Cb, Cr, and alpha. The loops are written out for
// each model: a function call per pixel would be slower.
func accumulator(src image.Image) (acc func(y, x0, x1, n int, sums []uint64), ycc bool) {
	switch img := src.(type) {
	case *image.YCbCr:
		return func(y, x0, x1, n int, sums []uint64) {
			s, k := 0, 0
			for x := x0; x < x1; x++ {
				c := img.COffset(x, y)
				sums[s] += uint64(img.Y[img.YOffset(x, y)])
				sums[s+1] += uint64(img.Cb[c])
				sums[s+2] += uint64(img.Cr[c])
				sums[s+3] += 0xff
				if k++; k == n {
					k, s = 0, s+4
				}
			}
		}, true
	case *image.RGBA:
		return func(y, x0, x1, n int, sums []uint64) {
			s, k := 0, 0
			p := img.Pix[img.PixOffset(x0, y) : img.PixOffset(x1-1, y)+4]
			for i := 0; i < len(p); i += 4 {
				sums[s] += uint64(p[i])
				sums[s+1] += uint64(p[i+1])
				sums[s+2] += uint64(p[i+2])
				sums[s+3] += uint64(p[i+3])
				if k++; k == n {
					k, s = 0, s+4
				}
			}
		}, false
	case *image.NRGBA:
		return func(y, x0, x1, n int, sums []uint64) {
			s, k := 0, 0
			p := img.Pix[img.PixOffset(x0, y) : img.PixOffset(x1-1, y)+4]
			for i := 0; i < len(p); i += 4 {
				a := uint64(p[i+3])
				sums[s] += (uint64(p[i])*a + 0x7f) / 0xff
				sums[s+1] += (uint64(p[i+1])*a + 0x7f) / 0xff
				sums[s+2] += (uint64(p[i+2])*a + 0x7f) / 0xff
				sums[s+3] += a
				if k++; k == n {
					k, s = 0, s+4
				}
			}
		}, false
	case *image.Gray:
		return func(y, x0, x1, n int, sums []uint64) {
			s, k := 0, 0
			for _, v := range img.Pix[img.PixOffset(x0, y) : img.PixOffset(x1-1, y)+1] {
				g := uint64(v)
				sums[s] += g
				sums[s+1] += g
				sums[s+2] += g
				sums[s+3] += 0xff
				if k++; k == n {
					k, s = 0, s+4
				}
			}
		}, false
	case *image.Paletted:
		// A color index past the palette, e.g. of a corrupt GIF, is
		// transparent.
		var palette [256][4]uint64
		for i, c := range img.Palette {
			if i == len(palette) {
				break
			}
			r, g, b, a := c.RGBA()
			palette[i] = [4]uint64{uint64(r >> 8), uint64(g >> 8), uint64(b >> 8), uint64(a >> 8)}
		}
		return func(y, x0, x1, n int, sums []uint64) {
			s, k := 0, 0
			for _, v := range img.Pix[img.PixOffset(x0, y) : img.PixOffset(x1-1, y)+1] {
				c := &palette[v]
				sums[s] += c[0]
				sums[s+1] += c[1]
				sums[s+2] += c[2]
				sums[s+3] += c[3]
				if k++; k == n {
					k, s = 0, s+4
				}
			}
		}, false
	default:
		// Other models, e.g. CMYK JPEGs, are rare: slower, but correct.
		return func(y, x0, x1, n int, sums []uint64) {
			s, k := 0, 0
			for x := x0; x < x1; x++ {
				r, g, b, a := src.At(x, y).RGBA()
				sums[s] += uint64(r >> 8)
				sums[s+1] += uint64(g >> 8)
				sums[s+2] += uint64(b >> 8)
				sums[s+3] += uint64(a >> 8)
				if k++; k == n {
					k, s = 0, s+4
				}
			}
		}, false
	}
}
