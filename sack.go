package tunstack

import (
	"iter"
	"slices"

	"github.com/i-redspector/tunstack/wire"
)

// addBlock puts b at the front of the list and merges the blocks it touches.
// This gives the order that RFC 2018 section 4 asks for: the block with the
// newest segment first, then the others from new to old.
func addBlock(blocks []wire.SackBlock, b wire.SackBlock) []wire.SackBlock {
	kept := blocks[:0]
	for _, o := range blocks {
		if seqLT(o.End, b.Start) || seqLT(b.End, o.Start) {
			kept = append(kept, o)
			continue
		}
		if seqLT(o.Start, b.Start) {
			b.Start = o.Start
		}
		if seqLT(b.End, o.End) {
			b.End = o.End
		}
	}
	return slices.Insert(kept, 0, b)
}

// scoreboard is what the sender knows from SACK options (RFC 6675).
type scoreboard struct {
	mss     int
	blocks  []wire.SackBlock // received by the peer; sorted, apart, all above una
	bytes   int              // in blocks
	highRxt uint32           // everything lost below this was sent again
}

func (s *scoreboard) reset(una uint32) {
	*s = scoreboard{mss: s.mss, highRxt: una}
}

// update takes in the blocks of an ACK and forgets everything below una. It
// reports whether the ACK told us anything new.
func (s *scoreboard) update(h *wire.TCP, una, sndMax uint32) bool {
	before := s.bytes
	dropped := 0
	for len(s.blocks) > 0 && seqLEQ(s.blocks[0].Start, una) {
		// The peer acknowledged into a block, so it has taken the whole block
		// or (if it threw data away) wants the rest again.
		dropped += int(s.blocks[0].End - s.blocks[0].Start)
		s.blocks = s.blocks[1:]
	}
	for _, b := range h.Sacks[:h.NumSacks] {
		if !seqLT(b.Start, b.End) || !seqLT(una, b.Start) || seqLT(sndMax, b.End) {
			continue // nonsense, or a duplicate report (RFC 2883)
		}
		s.blocks = addBlock(s.blocks, b)
	}
	slices.SortFunc(s.blocks, func(a, b wire.SackBlock) int { return int(int32(a.Start - b.Start)) })
	s.bytes = 0
	for _, b := range s.blocks {
		s.bytes += int(b.End - b.Start)
	}
	s.highRxt = maxSeq(s.highRxt, una)
	return s.bytes > before-dropped
}

// hole is a range that the peer has not reported.
type hole struct {
	start, end uint32
	lost       bool
}

// holes goes over the ranges below the highest reported byte. A hole counts
// as lost once three segments' worth of data above it has arrived.
func (s *scoreboard) holes(una uint32) iter.Seq[hole] {
	return func(yield func(hole) bool) {
		above := s.bytes
		for i, b := range s.blocks {
			lost := above > 2*s.mss || len(s.blocks)-i >= 3
			if !yield(hole{una, b.Start, lost}) {
				return
			}
			above -= int(b.End - b.Start)
			una = b.End
		}
	}
}

// firstLost reports whether the segment at una is lost.
func (s *scoreboard) firstLost(una uint32) bool {
	for h := range s.holes(una) {
		return h.lost
	}
	return false
}

// pipe estimates how much of [una, nxt) is still on its way. During recovery,
// what is lost and not yet sent again doesn't count.
func (s *scoreboard) pipe(una, nxt uint32, recovering bool) int {
	n := int(nxt - una)
	for _, b := range s.blocks {
		if !seqLT(b.Start, nxt) {
			break
		}
		if seqLT(nxt, b.End) {
			b.End = nxt
		}
		n -= int(b.End - b.Start)
	}
	if !recovering {
		return n
	}
	for h := range s.holes(una) {
		if !h.lost {
			break // those above aren't lost either
		}
		h.start = maxSeq(h.start, s.highRxt)
		if seqLT(h.start, h.end) {
			n -= int(h.end - h.start)
		}
	}
	return max(n, 0)
}

// next picks what to send again. With any set, it also takes holes that are
// not lost for certain; the sender does this when it has no new data.
func (s *scoreboard) next(una uint32, any bool) (seq uint32, n int) {
	for h := range s.holes(una) {
		if !h.lost && !any {
			break
		}
		h.start = maxSeq(h.start, s.highRxt)
		if seqLT(h.start, h.end) {
			return h.start, min(int(h.end-h.start), s.mss)
		}
	}
	return 0, 0
}

// skip moves seq past data that the peer has, and returns how much is
// missing from there to the next block (or limit, if there is none).
func (s *scoreboard) skip(seq uint32, limit int) (uint32, int) {
	for _, b := range s.blocks {
		if seqLT(seq, b.Start) {
			return seq, min(limit, int(b.Start-seq))
		}
		if seqLT(seq, b.End) {
			limit -= int(b.End - seq)
			seq = b.End
		}
	}
	return seq, limit
}
