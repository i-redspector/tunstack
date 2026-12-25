package tunstack

import "slices"

// Sequence numbers wrap around, so they are compared by their distance
// (RFC 9293 section 3.4).
func seqLT(a, b uint32) bool  { return int32(a-b) < 0 }
func seqLEQ(a, b uint32) bool { return int32(a-b) <= 0 }

func maxSeq(a, b uint32) uint32 {
	if seqLT(a, b) {
		return b
	}
	return a
}

// ring is a byte queue that grows when needed. Whoever writes to it keeps
// it within bounds.
type ring struct {
	buf  []byte
	head int
	n    int
}

func (r *ring) write(p []byte) {
	if r.n+len(p) > len(r.buf) {
		grown := make([]byte, max(2*len(r.buf), r.n+len(p), 4096))
		r.peek(grown[:r.n], 0)
		r.buf, r.head = grown, 0
	}
	tail := r.head + r.n
	if tail >= len(r.buf) {
		tail -= len(r.buf)
	}
	k := copy(r.buf[tail:], p)
	copy(r.buf, p[k:])
	r.n += len(p)
}

// peek fills p from off bytes after the head. The bytes must be there.
func (r *ring) peek(p []byte, off int) {
	if len(p) == 0 {
		return
	}
	i := r.head + off
	if i >= len(r.buf) {
		i -= len(r.buf)
	}
	k := copy(p, r.buf[i:])
	copy(p[k:], r.buf)
}

func (r *ring) discard(k int) {
	r.n -= k
	r.head += k
	if r.head >= len(r.buf) {
		r.head -= len(r.buf)
	}
	if r.n == 0 {
		r.head = 0
	}
}

func (r *ring) read(p []byte) int {
	k := min(len(p), r.n)
	r.peek(p[:k], 0)
	r.discard(k)
	return k
}

const maxHeldSegments = 4096

type heldSegment struct {
	seq  uint32
	data []byte
}

// outOfOrder holds segments that came in after a gap.
type outOfOrder struct {
	segs  []heldSegment // sorted by seq, may overlap
	bytes int
}

// insert keeps a copy of data unless it is there already. next is the
// sequence number at the start of the gap. It returns false if there was no
// room.
func (o *outOfOrder) insert(seq uint32, data []byte, next uint32, limit int) bool {
	i, found := slices.BinarySearchFunc(o.segs, seq-next, func(s heldSegment, off uint32) int {
		return int(s.seq-next) - int(off)
	})
	if found {
		if len(o.segs[i].data) >= len(data) {
			return true
		}
		o.bytes -= len(o.segs[i].data)
		o.segs = slices.Delete(o.segs, i, i+1)
	}
	if o.bytes+len(data) > limit || len(o.segs) == maxHeldSegments {
		return false // the peer will send it again
	}
	o.segs = slices.Insert(o.segs, i, heldSegment{seq, slices.Clone(data)})
	o.bytes += len(data)
	return true
}

// pop returns the bytes that follow next, or nil if there is still a gap.
func (o *outOfOrder) pop(next uint32) []byte {
	for len(o.segs) > 0 && seqLEQ(o.segs[0].seq, next) {
		s := o.segs[0]
		o.segs = slices.Delete(o.segs, 0, 1)
		o.bytes -= len(s.data)
		if have := int(next - s.seq); have < len(s.data) {
			return s.data[have:]
		}
	}
	return nil
}
