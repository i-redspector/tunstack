package tunstack

import (
	"net/netip"
	"slices"
	"time"

	"github.com/i-redspector/tunstack/wire"
)

const (
	reasmTimeout  = 30 * time.Second
	reasmMaxBytes = 1 << 20
	reasmMaxFrags = 64 // per datagram; 64 KiB at MTU 1500 needs 45
)

type reasmKey struct {
	src, dst netip.Addr
	id       uint16
	proto    uint8
}

type fragment struct {
	off  int
	data []byte
}

type datagram struct {
	frags    []fragment // sorted by offset, no overlaps
	bytes    int
	total    int // -1 until the last fragment is here
	deadline time.Time
	bad      bool
}

// reassembler puts IP fragments back together. Only the receive loop uses it,
// so it has no lock, and old entries are dropped when the next fragment comes
// in rather than by a timer.
type reassembler struct {
	m     map[reasmKey]*datagram
	bytes int
}

// add stores a fragment and returns the whole payload if it was the last one
// missing.
func (r *reassembler) add(h wire.IPv4, data []byte, now time.Time) []byte {
	if r.m == nil {
		r.m = make(map[reasmKey]*datagram)
	}
	for k, d := range r.m {
		if now.After(d.deadline) {
			r.drop(k)
		}
	}
	end := h.FragOffset + len(data)
	if end > 65535-wire.IPv4HeaderLen || len(data) == 0 || h.MoreFrags && len(data)%8 != 0 {
		return nil
	}
	if r.bytes+len(data) > reasmMaxBytes {
		return nil
	}
	key := reasmKey{h.Src, h.Dst, h.ID, h.Proto}
	d := r.m[key]
	if d == nil {
		d = &datagram{total: -1, deadline: now.Add(reasmTimeout)}
		r.m[key] = d
	}
	if d.bad {
		return nil
	}

	i, dup := slices.BinarySearchFunc(d.frags, h.FragOffset, func(f fragment, off int) int { return f.off - off })
	if dup && len(d.frags[i].data) == len(data) {
		return nil // plain duplicate
	}
	overlaps := dup ||
		i > 0 && d.frags[i-1].off+len(d.frags[i-1].data) > h.FragOffset ||
		i < len(d.frags) && end > d.frags[i].off
	pastEnd := d.total >= 0 && (end > d.total || !h.MoreFrags && end != d.total) ||
		!h.MoreFrags && len(d.frags) > 0 && lastEnd(d.frags) > end
	if overlaps || pastEnd || len(d.frags) == reasmMaxFrags {
		// Honest senders don't do this. Forget the data but remember the key,
		// so that later fragments don't start a new datagram.
		r.bytes -= d.bytes
		*d = datagram{deadline: d.deadline, bad: true}
		return nil
	}

	d.frags = slices.Insert(d.frags, i, fragment{h.FragOffset, slices.Clone(data)})
	d.bytes += len(data)
	r.bytes += len(data)
	if !h.MoreFrags {
		d.total = end
	}
	if d.bytes != d.total {
		return nil
	}
	out := make([]byte, 0, d.total)
	for _, f := range d.frags {
		out = append(out, f.data...)
	}
	r.drop(key)
	return out
}

func lastEnd(f []fragment) int {
	l := f[len(f)-1]
	return l.off + len(l.data)
}

func (r *reassembler) drop(k reasmKey) {
	r.bytes -= r.m[k].bytes
	delete(r.m, k)
}
