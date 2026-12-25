// Package tunstack is a TCP/IP stack that runs in user space. It takes IP
// packets from a Link, usually a TUN device, and offers net.Conn,
// net.Listener and net.PacketConn on top.
package tunstack

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/i-redspector/tunstack/wire"
)

// Link moves whole IP packets.
//
// WritePacket is called with stack locks held. It must not keep the slice
// after it returns, block for long, or call back into the stack.
type Link interface {
	ReadPacket(b []byte) (int, error)
	WritePacket(b []byte) error
	MTU() int
	Close() error
}

const (
	defaultTTL     = 64
	minMTU         = 100
	ephemeralFirst = 49152
	ephemeralCount = 65536 - ephemeralFirst
)

// Stack is one host with one address on one link.
type Stack struct {
	link   Link
	addr   netip.Addr
	mtu    int
	secret [16]byte // key for initial sequence numbers
	start  time.Time
	ipID   atomic.Uint32
	done   chan struct{} // closed when the receive loop has ended

	reasm    reassembler
	icmpRate limiter
	noSack   bool // for tests

	// mu guards the tables below. It may be taken with a Conn's lock held,
	// never the other way round.
	mu        sync.Mutex
	closed    bool
	conns     map[connID]*Conn
	listeners map[uint16]*Listener
	udp       map[uint16]*UDPConn
	pings     map[uint16]chan pingReply
	nextPort  uint32
}

// New starts a stack that answers for addr on link. Closing the stack closes
// the link.
func New(link Link, addr netip.Addr) (*Stack, error) {
	if !addr.Is4() {
		return nil, fmt.Errorf("tunstack: %v is not an IPv4 address", addr)
	}
	// An ACK with four SACK blocks has to fit.
	if link.MTU() < minMTU || link.MTU() > 65535 {
		return nil, fmt.Errorf("tunstack: bad MTU %d", link.MTU())
	}
	s := &Stack{
		link:      link,
		addr:      addr,
		mtu:       link.MTU(),
		start:     time.Now(),
		done:      make(chan struct{}),
		icmpRate:  limiter{rate: 100, burst: 100},
		conns:     make(map[connID]*Conn),
		listeners: make(map[uint16]*Listener),
		udp:       make(map[uint16]*UDPConn),
		pings:     make(map[uint16]chan pingReply),
	}
	rand.Read(s.secret[:])
	var b [2]byte
	rand.Read(b[:])
	s.nextPort = uint32(b[0])<<8 | uint32(b[1])
	go s.receive()
	return s, nil
}

// Addr is the address the stack answers for.
func (s *Stack) Addr() netip.Addr { return s.addr }

// Close resets all connections and closes the link.
func (s *Stack) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.closed = true
	var conns []*Conn
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	var closers []interface{ Close() error }
	for _, l := range s.listeners {
		closers = append(closers, l)
	}
	for _, u := range s.udp {
		closers = append(closers, u)
	}
	s.mu.Unlock()

	for _, c := range conns {
		c.abort(net.ErrClosed)
	}
	for _, c := range closers {
		c.Close()
	}
	err := s.link.Close()
	<-s.done
	return err
}

func (s *Stack) receive() {
	defer close(s.done)
	buf := make([]byte, 65535)
	for {
		n, err := s.link.ReadPacket(buf)
		if err != nil {
			return
		}
		s.input(buf[:n])
	}
}

// input handles one packet. Nothing may keep a reference to pkt.
func (s *Stack) input(pkt []byte) {
	h, payload, err := wire.ParseIPv4(pkt)
	if err != nil || h.Dst != s.addr || !validSource(h.Src) || h.Src == s.addr {
		return
	}
	if h.MoreFrags || h.FragOffset != 0 {
		if payload = s.reasm.add(h, payload, time.Now()); payload == nil {
			return
		}
	}
	switch h.Proto {
	case wire.ProtoICMP:
		s.inputICMP(h, payload)
	case wire.ProtoUDP:
		s.inputUDP(h, payload)
	case wire.ProtoTCP:
		s.inputTCP(h, payload)
	default:
		s.sendUnreachable(h, payload, wire.CodeProtoUnreachable)
	}
}

func validSource(a netip.Addr) bool {
	return !a.IsUnspecified() && !a.IsMulticast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// checkRemote refuses destinations that would never come back to us right.
func (s *Stack) checkRemote(a netip.Addr) error {
	if !a.Is4() {
		return syscall.EAFNOSUPPORT
	}
	if !validSource(a) || a == s.addr {
		return syscall.EHOSTUNREACH
	}
	return nil
}

// sendIP sends payload in one packet, or in fragments if it doesn't fit.
func (s *Stack) sendIP(dst netip.Addr, proto uint8, payload []byte) error {
	h := wire.IPv4{ID: uint16(s.ipID.Add(1)), TTL: defaultTTL, Proto: proto, Src: s.addr, Dst: dst}
	if len(payload) > 65535-wire.IPv4HeaderLen {
		return syscall.EMSGSIZE
	}
	room := s.mtu - wire.IPv4HeaderLen
	if len(payload) > room {
		room &^= 7 // offsets count in units of 8 bytes
	}
	pkt := make([]byte, wire.IPv4HeaderLen+min(room, len(payload)))
	for {
		n := min(room, len(payload)-h.FragOffset)
		h.MoreFrags = h.FragOffset+n < len(payload)
		h.Put(pkt, n)
		copy(pkt[wire.IPv4HeaderLen:], payload[h.FragOffset:h.FragOffset+n])
		if err := s.link.WritePacket(pkt[:wire.IPv4HeaderLen+n]); err != nil {
			return err
		}
		if !h.MoreFrags {
			return nil
		}
		h.FragOffset += n
	}
}

// pickPort calls free with ephemeral ports until it returns true. The caller
// holds s.mu.
func (s *Stack) pickPort(free func(port uint16) bool) (uint16, error) {
	for range ephemeralCount {
		p := uint16(ephemeralFirst + s.nextPort%ephemeralCount)
		s.nextPort++
		if free(p) {
			return p, nil
		}
	}
	return 0, syscall.EADDRNOTAVAIL
}

var errStackClosed = errors.New("tunstack: stack is closed")

// limiter is a token bucket.
type limiter struct {
	rate, burst float64

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last.IsZero() {
		l.tokens = l.burst
	} else {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	}
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}
