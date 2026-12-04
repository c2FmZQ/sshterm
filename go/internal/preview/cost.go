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
	"image"
	"image/color"
)

// decodeCost estimates the memory, in bytes, that decoding an image takes,
// from its header, without decoding it, or returns false if it can't. It
// follows what the decoders allocate, which isn't always what the
// configuration says: e.g. a progressive JPEG keeps the coefficients of all
// its blocks, 4 bytes per pixel of each component, and the JPEG and VP8
// decoders allocate whole blocks. Where the header doesn't say what the
// decoder does, the estimate is the worst case. TestDecodeCost and
// FuzzDecodeCost check it against what the decoders allocate, with hostile
// images among others. It is an early refusal with a clear error: the
// memory of preview.wasm also has a maximum, see MaxMemory. allowance is the
// part of the cost that is allowed on top of MaxDecodeBytes, which is for
// the pixels: the groups of Huffman trees of a WebP image, see webpCost.
func decodeCost(data []byte, format string, cfg image.Config) (cost, allowance int64, ok bool) {
	w, h := int64(cfg.Width), int64(cfg.Height)
	px := w * h
	switch format {
	case "jpeg":
		// The frame that the decoder uses, see jpegSegments.
		j := readJPEG(data)
		if !j.frameOK || int64(j.frame.width) != w || int64(j.frame.height) != h {
			return 0, 0, false
		}
		return j.frame.cost(), 0, true
	case "png":
		// The image, and two rows, decompressed. An interlaced image is
		// decoded in 7 passes, each with its rows, which are then copied
		// to the image.
		bpp := pngBytesPerPixel(cfg.ColorModel)
		if len(data) > 28 && data[28] == 1 {
			return bpp * (2*px + 16*w), 0, true
		}
		return bpp * (px + 2*w), 0, true
	case "webp":
		return webpCost(data, w, h)
	case "gif":
		// The worst: the first frame, at most the size of the screen, a
		// byte per pixel, copied to put its rows in order if it is
		// interlaced, and drawn on an NRGBA image of the screen if it is
		// smaller, see decode. At most 6×MaxPixels, less than
		// MaxDecodeBytes: the header isn't read.
		return 6 * px, 0, true
	}
	// The formats that aren't registered.
	return 0, 0, false
}

// pngBytesPerPixel returns the size of a pixel of a PNG image of the color
// model, as image/png decodes it. A gray image may have a tRNS chunk, after
// the header, which makes it NRGBA, or NRGBA64.
func pngBytesPerPixel(m color.Model) int64 {
	switch m {
	case color.GrayModel, color.RGBAModel, color.NRGBAModel:
		return 4
	}
	if _, ok := m.(color.Palette); ok {
		return 1
	}
	// Gray16, RGBA64, and NRGBA64.
	return 8
}

// vp8lGroupCost is the most memory that a group of Huffman trees of a VP8L
// image takes: 5 trees, of up to 2328, 256, 256, 256, and 40 symbols, with
// 16 bytes per symbol for the nodes, and 8 for the code lengths and the
// codes. It is about 74 KB with the largest trees, see manyGroupsVP8L.
const vp8lGroupCost = 80 << 10

// vp8lMaxGroupsCost is the most memory that the groups of Huffman trees of a
// VP8L image take: it has at most 2600 groups.
//
// The code lengths of the trees of the groups that no tile uses are read too,
// then are garbage, at most about 41 MB: they aren't counted, the garbage
// collector frees them, see SoftMemoryLimit.
const vp8lMaxGroupsCost = 2600 * vp8lGroupCost

// webpCost returns the memory that decoding the w×h WebP image data takes:
// that of the image chunk that x/image/webp decodes, the first VP8 or VP8L
// chunk, and of its alpha, if it is in an ALPH chunk.
//
// The groups of Huffman trees of a VP8L image, or of the alpha of a VP8 image,
// which is compressed like one, are the allowance: an ordinary image larger
// than about 11 MP may have the most, vp8lMaxGroupsCost.
func webpCost(data []byte, w, h int64) (cost, allowance int64, ok bool) {
	// The RIFF reader allows chunks as large as the RIFF length says, and
	// the VP8 decoder allocates its partitions before reading them: the
	// length can't be more than the data.
	if len(data) < 12 || int64(binary.LittleEndian.Uint32(data[4:])) > int64(len(data))-8 {
		return 0, 0, false
	}
	px := w * h
	// A VP8L image is decoded to ARGB pixels, then to an NRGBA image. Its
	// pixels may use a different group of Huffman trees for each tile of
	// 4×4, up to 2600 groups, which take the same memory whatever the size
	// of the file, see manyGroupsVP8L.
	groups := min(vp8lMaxGroupsCost, ((w+3)/4)*((h+3)/4)*vp8lGroupCost)
	vp8l := 8 * px
	var alpha, alphaGroups int64
	for i := 12; i+8 <= len(data); {
		n := int64(binary.LittleEndian.Uint32(data[i+4:]))
		if n > int64(len(data)-i-8) {
			return 0, 0, false
		}
		chunk := data[i+8 : i+8+int(n)]
		switch string(data[i : i+4]) {
		case "ALPH":
			if len(chunk) == 0 {
				return 0, 0, false
			}
			alpha, alphaGroups = px, 0
			if chunk[0]&3 == 1 {
				// Compressed like a VP8L image, then copied.
				alpha += vp8l
				alphaGroups = groups
			}
		case "VP8 ":
			// 4:2:0 in macroblocks of 16×16, and the partitions of the
			// chunk, which are copied. The first one is allocated with
			// the length that the frame tag says, at most 512 KiB,
			// before it is read: it may be more than the chunk.
			parts := n
			if len(chunk) >= 3 {
				parts = max(n, int64(chunk[0])>>5|int64(chunk[1])<<3|int64(chunk[2])<<11)
			}
			return pad(w, 16)*pad(h, 16)*3/2 + parts + alpha + alphaGroups, alphaGroups, true
		case "VP8L":
			// An ALPH chunk before it is decoded too, before the VP8L
			// chunk is refused.
			return vp8l + groups + alpha + alphaGroups, groups + alphaGroups, true
		}
		i += 8 + int(n) + int(n&1)
	}
	return 0, 0, false
}

// pad returns n rounded up to a multiple of b.
func pad(n, b int64) int64 {
	return (n + b - 1) / b * b
}

// jpegFrame is the frame header of a JPEG image.
type jpegFrame struct {
	width, height int
	progressive   bool
	// h and v are the sampling factors of the components.
	h, v []int
	// rgb is true when the image may be RGB, which is converted to RGBA.
	rgb bool
}

// jpegInfo is what the segments of a JPEG image say, as image/jpeg reads
// them, see readJPEG.
type jpegInfo struct {
	// frame is the frame header, if frameOK.
	frame   jpegFrame
	frameOK bool
	// scans is the number of scans.
	scans int
	// orientation is the orientation of the EXIF data, from 1 to 8, or 1
	// if it has none.
	orientation int
}

// readJPEG reads the segments of a JPEG image, once, see jpegSegments:
//
//   - The frame header of an image that image/jpeg can decode: baseline,
//     extended, or progressive, with 1, 3, or 4 components. It is the first
//     one, before the first scan, like image/jpeg, which refuses a second
//     one, or a scan before it.
//   - The number of scans, until the end of the image: not after it, e.g.
//     the video of a "motion photo" can have many FF DA bytes.
//   - The EXIF orientation, from the first EXIF segment before the first
//     scan: only the orientation tag of the first IFD is read, it isn't a
//     general EXIF parser.
func readJPEG(data []byte) jpegInfo {
	j := jpegInfo{orientation: 1}
	var ids []byte
	var adobeRGB, exif bool
	jpegSegments(data, func(marker byte, seg []byte) bool {
		switch {
		case marker == 0xda:
			j.scans++
		case j.scans > 0:
			// After the first scan, only the scans, and the Adobe
			// segments, count.
		case marker >= 0xc0 && marker <= 0xc2 && j.frame.h == nil:
			j.frameOK = readSOF(seg, &j.frame, &ids)
			j.frame.progressive = marker == 0xc2
			if !j.frameOK {
				return false
			}
		case marker == 0xe1 && !exif && len(seg) >= 6 && string(seg[:6]) == "Exif\x00\x00":
			exif = true
			if v := exifOrientation(seg[6:]); v != 0 {
				j.orientation = v
			}
		}
		// See isRGB, and processApp14Marker, in image/jpeg: an Adobe
		// segment that says that the image is RGB, with the transform
		// 0, anywhere, may make it RGB. A JFIF segment makes it YCbCr,
		// but only when it is the last APP0 segment: it doesn't count.
		if marker == 0xee && len(seg) >= 12 && string(seg[:5]) == "Adobe" && seg[11] == 0 {
			adobeRGB = true
		}
		return true
	})
	j.frame.rgb = j.frameOK && len(ids) == 3 && (string(ids) == "RGB" || adobeRGB)
	return j
}

// readSOF reads the frame header seg into f, and the components' ids into
// ids. It returns false if image/jpeg can't decode the image.
func readSOF(seg []byte, f *jpegFrame, ids *[]byte) bool {
	if len(seg) < 6 {
		return false
	}
	f.height = int(binary.BigEndian.Uint16(seg[1:]))
	f.width = int(binary.BigEndian.Uint16(seg[3:]))
	n := int(seg[5])
	if n != 1 && n != 3 && n != 4 || len(seg) != 6+3*n {
		return false
	}
	for i := range n {
		c := seg[6+3*i:]
		h, v := int(c[1]>>4), int(c[1]&0xf)
		if h < 1 || h > 4 || v < 1 || v > 4 {
			return false
		}
		*ids = append(*ids, c[0])
		f.h = append(f.h, h)
		f.v = append(f.v, v)
	}
	return true
}

// cost returns the memory that image/jpeg allocates to decode the image:
// its planes, in whole blocks of the largest sampling factors, the
// coefficients of a progressive image, and the conversion to RGBA or CMYK.
func (f jpegFrame) cost() int64 {
	n := len(f.h)
	hs, vs := f.h, f.v
	if n == 1 {
		// The sampling factors of a gray image are ignored.
		hs, vs = []int{1}, []int{1}
	}
	hmax, vmax := 0, 0
	for i := range n {
		hmax, vmax = max(hmax, hs[i]), max(vmax, vs[i])
	}
	mxx := int64((f.width + 8*hmax - 1) / (8 * hmax))
	myy := int64((f.height + 8*vmax - 1) / (8 * vmax))
	// A plane of the size of the image, in whole blocks.
	full := 8 * int64(hmax) * mxx * 8 * int64(vmax) * myy
	var cost int64
	if n == 1 {
		cost = full
	} else {
		// The Y, Cb, and Cr planes. The chroma planes are full size,
		// unless their sampling is one of the standard ratios: see
		// makeImg in image/jpeg.
		cost = 3 * full
		if hs[1] == hs[2] && vs[1] == vs[2] && hs[0] == hmax && vs[0] == vmax {
			hr, vr := hmax/hs[1], vmax/vs[1]
			switch hr<<4 | vr {
			case 0x12, 0x21, 0x22, 0x41, 0x42:
				cost = full + 2*full/int64(hr*vr)
			}
		}
		if n == 4 {
			// The black plane, and the CMYK or RGBA image.
			cost += full + 4*int64(f.width)*int64(f.height)
		} else if f.rgb {
			cost += 4 * int64(f.width) * int64(f.height)
		}
	}
	if f.progressive {
		// A block of coefficients is 64 int32.
		for i := range n {
			cost += mxx * myy * int64(hs[i]*vs[i]) * 256
		}
	}
	return cost
}
