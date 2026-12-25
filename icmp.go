package tunstack

import (
	"context"
	"encoding/binary"
	"net/netip"
	"syscall"
	"time"

	"github.com/i-redspector/tunstack/wire"
)

type pingReply struct {
	seq uint16
	at  time.Time
	err error
}

func (s *Stack) inputICMP(h wire.IPv4, b []byte) {
	m, payload, err := wire.ParseICMP(b)
	if err != nil {
		return
	}
	switch m.Type {
	case wire.ICMPEchoRequest:
		r := wire.ICMP{Type: wire.ICMPEchoReply, Rest: m.Rest}
		s.sendIP(h.Src, wire.ProtoICMP, r.Append(nil, payload))
	case wire.ICMPEchoReply:
		s.deliverPing(m, nil)
	case wire.ICMPUnreachable, wire.ICMPTimeExceeded:
		s.inputICMPError(m, payload)
	}
}

// inputICMPError passes an error to the socket whose packet caused it. The
// payload is that packet's IP header and at least 8 bytes more.
func (s *Stack) inputICMPError(m wire.ICMP, b []byte) {
	if len(b) < wire.IPv4HeaderLen {
		return
	}
	hlen := int(b[0]&0x0f) * 4
	if b[0]>>4 != 4 || hlen < wire.IPv4HeaderLen || len(b) < hlen+8 {
		return
	}
	src := netip.AddrFrom4([4]byte(b[12:16]))
	dst := netip.AddrFrom4([4]byte(b[16:20]))
	proto := b[9]
	b = b[hlen:]
	if src != s.addr {
		return
	}
	local := binary.BigEndian.Uint16(b[0:])
	remote := netip.AddrPortFrom(dst, binary.BigEndian.Uint16(b[2:]))

	switch proto {
	case wire.ProtoTCP:
		s.mu.Lock()
		c := s.conns[connID{local, remote}]
		s.mu.Unlock()
		if c != nil {
			c.inputICMPError(m, binary.BigEndian.Uint32(b[4:]))
		}
	case wire.ProtoUDP:
		s.mu.Lock()
		u := s.udp[local]
		s.mu.Unlock()
		if u != nil && m.Type == wire.ICMPUnreachable {
			u.inputICMPError(remote, icmpErrno(m))
		}
	case wire.ProtoICMP:
		if b[0] == wire.ICMPEchoRequest {
			s.deliverPing(wire.ICMP{Rest: binary.BigEndian.Uint32(b[4:])}, icmpErrno(m))
		}
	}
}

func icmpErrno(m wire.ICMP) error {
	if m.Type == wire.ICMPUnreachable {
		switch m.Code {
		case wire.CodeNetUnreachable:
			return syscall.ENETUNREACH
		case wire.CodeProtoUnreachable, wire.CodePortUnreachable:
			return syscall.ECONNREFUSED
		}
	}
	return syscall.EHOSTUNREACH
}

// sendUnreachable tells the sender of the packet (h, payload) that nobody
// wanted it.
func (s *Stack) sendUnreachable(h wire.IPv4, payload []byte, code uint8) {
	if !s.icmpRate.allow(time.Now()) {
		return
	}
	orig := make([]byte, wire.IPv4HeaderLen, wire.IPv4HeaderLen+8)
	h.MoreFrags, h.FragOffset = false, 0
	h.Put(orig, len(payload))
	orig = append(orig, payload[:min(8, len(payload))]...)
	m := wire.ICMP{Type: wire.ICMPUnreachable, Code: code}
	s.sendIP(h.Src, wire.ProtoICMP, m.Append(nil, orig))
}

func (s *Stack) deliverPing(m wire.ICMP, err error) {
	s.mu.Lock()
	ch := s.pings[m.EchoID()]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- pingReply{m.EchoSeq(), time.Now(), err}:
		default:
		}
	}
}

// Ping sends one echo request and returns the time until the reply.
func (s *Stack) Ping(ctx context.Context, dst netip.Addr) (time.Duration, error) {
	if err := s.checkRemote(dst); err != nil {
		return 0, err
	}
	ch := make(chan pingReply, 1)
	s.mu.Lock()
	id, err := s.pickPort(func(p uint16) bool { return s.pings[p] == nil })
	if err != nil {
		s.mu.Unlock()
		return 0, err
	}
	s.pings[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pings, id)
		s.mu.Unlock()
	}()

	m := wire.ICMP{Type: wire.ICMPEchoRequest, Rest: uint32(id)<<16 | 1}
	sent := time.Now()
	if err := s.sendIP(dst, wire.ProtoICMP, m.Append(nil, make([]byte, 56))); err != nil {
		return 0, err
	}
	select {
	case r := <-ch:
		return r.at.Sub(sent), r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.done:
		return 0, errStackClosed
	}
}
