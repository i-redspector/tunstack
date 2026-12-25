package wire

import (
	"encoding/binary"
	"net/netip"
)

const UDPHeaderLen = 8

type UDP struct {
	SrcPort, DstPort uint16
}

func ParseUDP(src, dst netip.Addr, b []byte) (UDP, []byte, error) {
	if len(b) < UDPHeaderLen {
		return UDP{}, nil, ErrTruncated
	}
	n := int(binary.BigEndian.Uint16(b[4:]))
	if n < UDPHeaderLen {
		return UDP{}, nil, ErrMalformed
	}
	if n > len(b) {
		return UDP{}, nil, ErrTruncated
	}
	b = b[:n]
	// A zero checksum means that the sender did not compute one.
	if binary.BigEndian.Uint16(b[6:]) != 0 && transportChecksum(src, dst, ProtoUDP, b) != 0 {
		return UDP{}, nil, ErrChecksum
	}
	h := UDP{
		SrcPort: binary.BigEndian.Uint16(b[0:]),
		DstPort: binary.BigEndian.Uint16(b[2:]),
	}
	return h, b[UDPHeaderLen:], nil
}

// Append adds the encoded datagram to b.
func (h *UDP) Append(b []byte, src, dst netip.Addr, payload []byte) []byte {
	start := len(b)
	b = binary.BigEndian.AppendUint16(b, h.SrcPort)
	b = binary.BigEndian.AppendUint16(b, h.DstPort)
	b = binary.BigEndian.AppendUint16(b, uint16(UDPHeaderLen+len(payload)))
	b = append(b, 0, 0)
	b = append(b, payload...)
	sum := transportChecksum(src, dst, ProtoUDP, b[start:])
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(b[start+6:], sum)
	return b
}
