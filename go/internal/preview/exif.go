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

import "encoding/binary"

// jpegSegments calls f with the marker and the content of each segment of a
// JPEG image, until the end of the image, or until f returns false. For the
// start of a scan, SOS, the content is its header: the entropy-coded data
// that follows is skipped, like other bytes that aren't markers. It reads
// the markers exactly like image/jpeg: e.g. it skips the bytes that aren't
// markers, "\xff\x00", and the restart markers, and stops at the end of the
// image, EOI, e.g. before the video of a "motion photo". Otherwise, a file
// could hide a segment from one of them, e.g. a frame header from the
// estimate of decodeCost, or a scan from the count of readJPEG. A segment
// that is cut short stops it.
func jpegSegments(data []byte, f func(marker byte, seg []byte) bool) {
	if len(data) < 2 || data[0] != 0xff || data[1] != 0xd8 {
		return
	}
	i := 2
	for {
		if i+2 > len(data) {
			return
		}
		t0, t1 := data[i], data[i+1]
		i += 2
		for t0 != 0xff {
			// Extraneous data.
			if i >= len(data) {
				return
			}
			t0, t1 = t1, data[i]
			i++
		}
		marker := t1
		if marker == 0 {
			// "\xff\x00" is extraneous data too.
			continue
		}
		for marker == 0xff {
			// Fill bytes.
			if i >= len(data) {
				return
			}
			marker = data[i]
			i++
		}
		if marker == 0xd9 {
			// The end of the image.
			return
		}
		if marker >= 0xd0 && marker <= 0xd7 {
			// Restart markers, without a length.
			continue
		}
		if i+2 > len(data) {
			return
		}
		n := int(binary.BigEndian.Uint16(data[i:])) - 2
		i += 2
		if n < 0 || i+n > len(data) {
			return
		}
		if !f(marker, data[i:i+n]) {
			return
		}
		i += n
	}
}

// exifOrientation returns the orientation tag of the first IFD of the TIFF
// data t, or 0.
func exifOrientation(t []byte) int {
	if len(t) < 8 {
		return 0
	}
	var bo binary.ByteOrder
	switch string(t[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 0
	}
	if bo.Uint16(t[2:]) != 42 {
		return 0
	}
	ifd := uint64(bo.Uint32(t[4:]))
	if ifd+2 > uint64(len(t)) {
		return 0
	}
	count := uint64(bo.Uint16(t[ifd:]))
	for k := range count {
		e := ifd + 2 + 12*k
		if e+12 > uint64(len(t)) {
			return 0
		}
		if bo.Uint16(t[e:]) != 0x0112 {
			continue
		}
		// A SHORT, in the entry.
		if bo.Uint16(t[e+2:]) != 3 || bo.Uint32(t[e+4:]) != 1 {
			return 0
		}
		if o := int(bo.Uint16(t[e+8:])); o >= 1 && o <= 8 {
			return o
		}
		return 0
	}
	return 0
}
