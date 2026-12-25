package wire

import "encoding/binary"

const (
	ICMPEchoReply    = 0
	ICMPUnreachable  = 3
	ICMPEchoRequest  = 8
	ICMPTimeExceeded = 11
)

// Codes for ICMPUnreachable.
const (
	CodeNetUnreachable   = 0
	CodeHostUnreachable  = 1
	CodeProtoUnreachable = 2
	CodePortUnreachable  = 3
	CodeFragNeeded       = 4
	CodeAdminProhibited  = 13
)

const ICMPHeaderLen = 8

type ICMP struct {
	Type, Code uint8
	Rest       uint32 // id and seq for echo, next hop MTU for CodeFragNeeded
}

func (h *ICMP) EchoID() uint16  { return uint16(h.Rest >> 16) }
func (h *ICMP) EchoSeq() uint16 { return uint16(h.Rest) }

func ParseICMP(b []byte) (ICMP, []byte, error) {
	if len(b) < ICMPHeaderLen {
		return ICMP{}, nil, ErrTruncated
	}
	if Checksum(b) != 0 {
		return ICMP{}, nil, ErrChecksum
	}
	return ICMP{Type: b[0], Code: b[1], Rest: binary.BigEndian.Uint32(b[4:])}, b[ICMPHeaderLen:], nil
}

// Append adds the encoded message to b.
func (h *ICMP) Append(b, payload []byte) []byte {
	start := len(b)
	b = append(b, h.Type, h.Code, 0, 0)
	b = binary.BigEndian.AppendUint32(b, h.Rest)
	b = append(b, payload...)
	binary.BigEndian.PutUint16(b[start+2:], Checksum(b[start:]))
	return b
}
