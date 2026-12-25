package wire

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	ProtoICMP = 1
	ProtoTCP  = 6
	ProtoUDP  = 17
)

// IPv4HeaderLen is the size of the header we send. We never send IP options.
const IPv4HeaderLen = 20

var (
	ErrTruncated = errors.New("wire: packet too short")
	ErrMalformed = errors.New("wire: malformed header")
	ErrChecksum  = errors.New("wire: bad checksum")
)

type IPv4 struct {
	TOS        uint8
	ID         uint16
	DontFrag   bool
	MoreFrags  bool
	FragOffset int // in bytes
	TTL        uint8
	Proto      uint8
	Src, Dst   netip.Addr
}

// ParseIPv4 checks the header of pkt and returns it with the payload. The
// payload aliases pkt. IP options are skipped.
func ParseIPv4(pkt []byte) (IPv4, []byte, error) {
	var h IPv4
	if len(pkt) < IPv4HeaderLen {
		return h, nil, ErrTruncated
	}
	if pkt[0]>>4 != 4 {
		return h, nil, ErrMalformed
	}
	hlen := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	if hlen < IPv4HeaderLen || total < hlen {
		return h, nil, ErrMalformed
	}
	if total > len(pkt) {
		return h, nil, ErrTruncated
	}
	if Checksum(pkt[:hlen]) != 0 {
		return h, nil, ErrChecksum
	}
	frag := binary.BigEndian.Uint16(pkt[6:])
	h = IPv4{
		TOS:        pkt[1],
		ID:         binary.BigEndian.Uint16(pkt[4:]),
		DontFrag:   frag&0x4000 != 0,
		MoreFrags:  frag&0x2000 != 0,
		FragOffset: int(frag&0x1fff) * 8,
		TTL:        pkt[8],
		Proto:      pkt[9],
		Src:        netip.AddrFrom4([4]byte(pkt[12:16])),
		Dst:        netip.AddrFrom4([4]byte(pkt[16:20])),
	}
	return h, pkt[hlen:total], nil
}

// Put writes the header into the first 20 bytes of b.
func (h *IPv4) Put(b []byte, payloadLen int) {
	b[0] = 0x45
	b[1] = h.TOS
	binary.BigEndian.PutUint16(b[2:], uint16(IPv4HeaderLen+payloadLen))
	binary.BigEndian.PutUint16(b[4:], h.ID)
	frag := uint16(h.FragOffset / 8)
	if h.DontFrag {
		frag |= 0x4000
	}
	if h.MoreFrags {
		frag |= 0x2000
	}
	binary.BigEndian.PutUint16(b[6:], frag)
	b[8] = h.TTL
	b[9] = h.Proto
	b[10], b[11] = 0, 0
	src, dst := h.Src.As4(), h.Dst.As4()
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	binary.BigEndian.PutUint16(b[10:], Checksum(b[:IPv4HeaderLen]))
}
