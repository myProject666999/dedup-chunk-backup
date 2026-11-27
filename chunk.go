// Package backup implements a content-defined, deduplicating, local backup
// store. It uses only the Go standard library.
//
// Input is split into chunks by a gear rolling hash with the parameters fixed
// by the specification (minimum 2048 bytes, maximum 16384 bytes). Chunks are
// stored once under their SHA-256 digest. Each backup records a versioned
// snapshot manifest; garbage collection removes only blocks that no manifest
// reaches and no live backup session protects.
//
// See docs/DESIGN.md for the complete design, crash ordering and the fixed
// test vectors.
package backup

import (
	"fmt"
	"io"
)

// Chunking parameters are fixed by the specification.
const (
	// MinChunkSize is the smallest size a non-final chunk may have. A
	// boundary is only considered once a chunk has at least this many bytes.
	MinChunkSize = 2048
	// MaxChunkSize is the largest size any chunk may have; reaching it cuts
	// the chunk unconditionally.
	MaxChunkSize = 16384
	// cutMask selects the high 12 bits of the gear hash. A boundary is
	// declared when the high 12 bits of h are all zero.
	cutMask = uint64(0xFFF) << 52
)

// Gear is the 256-entry gear table. Entry i is the SplitMix64 finalisation of
// (i+1) * 0x9E3779B97F4A7C15, with all arithmetic wrapping at 64 bits.
func makeGearTable() (t [256]uint64) {
	for i := range t {
		z := uint64(i+1) * 0x9E3779B97F4A7C15
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z ^= z >> 31
		t[i] = z
	}
	return t
}

var gear = makeGearTable()

// GearTable returns a copy of the 256-entry table used by the splitter.
func GearTable() [256]uint64 { return gear }

// Splitter splits a byte stream into content-defined chunks. A Splitter is
// not safe for concurrent use.
//
// The split rule is applied byte by byte within a chunk, starting from h = 0:
//
//	h = h<<1 + gear[b]
//
// After appending byte b, the chunk is cut if its length has reached
// MaxChunkSize (forced cut), or if it is at least MinChunkSize long and the
// top 12 bits of h are zero. h resets to zero at every cut. The final chunk
// may be shorter than MinChunkSize.
type Splitter struct {
	r   io.Reader
	buf []byte // read-ahead buffer
	n   int    // valid bytes in buf
	pos int    // consumed prefix of buf

	eof     bool
	readErr error

	cur   []byte
	total int64 // bytes consumed from the underlying reader
}

const readBufferSize = 64 << 10

// NewSplitter returns a Splitter reading from r.
func NewSplitter(r io.Reader) *Splitter {
	return &Splitter{r: r, buf: make([]byte, readBufferSize)}
}

// TotalRead returns the number of bytes read from the underlying reader so far.
func (s *Splitter) TotalRead() int64 { return s.total }

// Next returns the next chunk. It returns io.EOF when the input is exhausted.
// No empty chunk is ever returned. The returned slice is freshly allocated and
// owned by the caller.
func (s *Splitter) Next() ([]byte, error) {
	cur := make([]byte, 0, MaxChunkSize)
	var h uint64

	for {
		for s.pos < s.n {
			b := s.buf[s.pos]
			s.pos++
			s.total++

			h = h<<1 + gear[b]
			cur = append(cur, b)

			n := len(cur)
			if n == MaxChunkSize || (n >= MinChunkSize && h&cutMask == 0) {
				return cur, nil
			}
		}

		// The read-ahead buffer is empty. Prefer reporting a pending read
		// error over returning a short final chunk: a partial chunk must not
		// be mistaken for the end of the input.
		if s.readErr != nil {
			return nil, s.readErr
		}
		if s.eof {
			if len(cur) > 0 {
				return cur, nil
			}
			return nil, io.EOF
		}

		n, err := s.r.Read(s.buf)
		if n > 0 && n <= len(s.buf) {
			s.n, s.pos = n, 0
			if err != nil {
				if err == io.EOF {
					s.eof = true
				} else {
					s.readErr = err
				}
			}
			continue
		}
		if n > 0 {
			// A misbehaving reader returned more bytes than the buffer holds.
			return nil, fmt.Errorf("backup: reader returned %d bytes into a %d-byte buffer", n, len(s.buf))
		}
		if err != nil {
			if err == io.EOF {
				s.eof = true
			} else {
				s.readErr = err
			}
			continue
		}
		// (0, nil): no progress. The io.Reader contract discourages this but
		// permits it; retry rather than silently truncating the input.
	}
}

// SplitBytes splits data into chunks using the fixed split rule.
func SplitBytes(data []byte) ([][]byte, error) {
	s := NewSplitter(newSliceReader(data))
	var out [][]byte
	for {
		c, err := s.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, c)
	}
}

// sliceReader is an allocation-free io.Reader over a byte slice.
type sliceReader struct{ data []byte }

func newSliceReader(b []byte) *sliceReader { return &sliceReader{data: b} }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}
