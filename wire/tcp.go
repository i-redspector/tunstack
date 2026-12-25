package wire

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

const TCPHeaderLen = 20

// Flags is the TCP control byte.
type Flags uint8

const (
	FIN Flags = 1 << iota
	SYN
	RST
	PSH
	ACK
)

func (f Flags) String() string {
	var s []string
	for i, name := range []string{"FIN", "SYN", "RST", "PSH", "ACK"} {
		if f&(1<<i) != 0 {
			s = append(s, name)
		}
	}
	return strings.Join(s, "|")
}

type TCP struct {
	SrcPort, DstPort uint16
	Seq, Ack         uint32
	Flags            Flags
	Window           uint16

	// Options that belong on segments with SYN set.
	MSS       uint16 // 0 if absent
	WndScale  uint8
	HasWScale bool
	SackOK    bool

	Sacks    [4]SackBlock
	NumSacks int
}

// SackBlock is a range of sequence numbers that has been received (RFC 2018).
// End is the number after the last byte.
type SackBlock struct {
	Start, End uint32
}

const (
	optEnd    = 0
	optNop    = 1
	optMSS    = 2
	optWScale = 3
	optSackOK = 4
	optSack   = 5
)

func ParseTCP(src, dst netip.Addr, b []byte) (TCP, []byte, error) {
	var h TCP
	if len(b) < TCPHeaderLen {
		return h, nil, ErrTruncated
	}
	hlen := int(b[12]>>4) * 4
	if hlen < TCPHeaderLen {
		return h, nil, ErrMalformed
	}
	if hlen > len(b) {
		return h, nil, ErrTruncated
	}
	if transportChecksum(src, dst, ProtoTCP, b) != 0 {
		return h, nil, ErrChecksum
	}
	h = TCP{
		SrcPort: binary.BigEndian.Uint16(b[0:]),
		DstPort: binary.BigEndian.Uint16(b[2:]),
		Seq:     binary.BigEndian.Uint32(b[4:]),
		Ack:     binary.BigEndian.Uint32(b[8:]),
		Flags:   Flags(b[13] & 0x1f),
		Window:  binary.BigEndian.Uint16(b[14:]),
	}
	h.parseOptions(b[TCPHeaderLen:hlen])
	return h, b[hlen:], nil
}

func (h *TCP) parseOptions(o []byte) {
	for len(o) > 0 {
		switch o[0] {
		case optEnd:
			return
		case optNop:
			o = o[1:]
			continue
		}
		if len(o) < 2 || o[1] < 2 || int(o[1]) > len(o) {
			return
		}
		body := o[2:o[1]]
		switch {
		case o[0] == optMSS && len(body) == 2:
			h.MSS = binary.BigEndian.Uint16(body)
		case o[0] == optWScale && len(body) == 1:
			h.HasWScale = true
			h.WndScale = min(body[0], 14) // RFC 7323 section 2.3
		case o[0] == optSackOK && len(body) == 0:
			h.SackOK = true
		case o[0] == optSack && len(body)%8 == 0:
			h.NumSacks = min(len(body)/8, len(h.Sacks))
			for i := range h.NumSacks {
				h.Sacks[i] = SackBlock{
					Start: binary.BigEndian.Uint32(body[8*i:]),
					End:   binary.BigEndian.Uint32(body[8*i+4:]),
				}
			}
		}
		o = o[o[1]:]
	}
}

// Len is the length of the encoded header.
func (h *TCP) Len() int {
	n := TCPHeaderLen
	if h.MSS != 0 {
		n += 4
	}
	if h.HasWScale {
		n += 4
	}
	if h.SackOK {
		n += 4
	}
	if h.NumSacks > 0 {
		n += 4 + 8*h.NumSacks
	}
	return n
}

// Put writes the header into seg, whose payload is already in place after
// h.Len() bytes, and fills in the checksum.
func (h *TCP) Put(seg []byte, src, dst netip.Addr) {
	hlen := h.Len()
	binary.BigEndian.PutUint16(seg[0:], h.SrcPort)
	binary.BigEndian.PutUint16(seg[2:], h.DstPort)
	binary.BigEndian.PutUint32(seg[4:], h.Seq)
	binary.BigEndian.PutUint32(seg[8:], h.Ack)
	seg[12] = uint8(hlen/4) << 4
	seg[13] = uint8(h.Flags)
	binary.BigEndian.PutUint16(seg[14:], h.Window)
	clear(seg[16:20]) // checksum and urgent pointer
	o := seg[TCPHeaderLen:hlen]
	if h.MSS != 0 {
		o[0], o[1] = optMSS, 4
		binary.BigEndian.PutUint16(o[2:], h.MSS)
		o = o[4:]
	}
	if h.HasWScale {
		o[0], o[1], o[2], o[3] = optNop, optWScale, 3, h.WndScale
		o = o[4:]
	}
	if h.SackOK {
		o[0], o[1], o[2], o[3] = optNop, optNop, optSackOK, 2
		o = o[4:]
	}
	if h.NumSacks > 0 {
		o[0], o[1], o[2], o[3] = optNop, optNop, optSack, uint8(2+8*h.NumSacks)
		for i, b := range h.Sacks[:h.NumSacks] {
			binary.BigEndian.PutUint32(o[4+8*i:], b.Start)
			binary.BigEndian.PutUint32(o[8+8*i:], b.End)
		}
	}
	binary.BigEndian.PutUint16(seg[16:], transportChecksum(src, dst, ProtoTCP, seg))
}
