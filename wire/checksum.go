// Package wire parses and builds IPv4, ICMP, UDP and TCP headers.
package wire

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

// Sum adds b to a running ones' complement sum. Only the last slice of a
// packet may have an odd length.
func Sum(b []byte, start uint16) uint16 {
	s := uint64(start)
	var carry uint64
	for len(b) >= 8 {
		s, carry = bits.Add64(s, binary.BigEndian.Uint64(b), carry)
		b = b[8:]
	}
	var tail uint64
	if len(b) >= 4 {
		tail += uint64(binary.BigEndian.Uint32(b))
		b = b[4:]
	}
	if len(b) >= 2 {
		tail += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		tail += uint64(b[0]) << 8
	}
	s, carry = bits.Add64(s, tail, carry)
	s, carry = bits.Add64(s, 0, carry)
	s += carry

	s = s>>32 + s&0xffffffff
	s = s>>32 + s&0xffffffff
	s = s>>16 + s&0xffff
	s = s>>16 + s&0xffff
	return uint16(s)
}

// Checksum is the internet checksum of b (RFC 1071).
func Checksum(b []byte) uint16 {
	return ^Sum(b, 0)
}

// pseudoSum is the sum of the pseudo header that TCP and UDP cover.
func pseudoSum(src, dst netip.Addr, proto uint8, length int) uint16 {
	var ph [12]byte
	s, d := src.As4(), dst.As4()
	copy(ph[0:], s[:])
	copy(ph[4:], d[:])
	ph[9] = proto
	binary.BigEndian.PutUint16(ph[10:], uint16(length))
	return Sum(ph[:], 0)
}

func transportChecksum(src, dst netip.Addr, proto uint8, seg []byte) uint16 {
	return ^Sum(seg, pseudoSum(src, dst, proto, len(seg)))
}
