package tunstack

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/i-redspector/tunstack/wire"
)

const (
	defaultMSS = 536 // when the peer sends no MSS option (RFC 9293 section 3.7.1)
	minMSS     = 64  // a peer that offers less is up to no good
	backlog    = 128
)

// initialSeq picks a sequence number that outsiders can't guess, but that
// still moves forward for a reused pair of ports (RFC 6528).
func (s *Stack) initialSeq(id connID) uint32 {
	b := append([]byte(nil), s.secret[:]...)
	b = binary.BigEndian.AppendUint16(b, id.port)
	b = append(b, id.remote.Addr().AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, id.remote.Port())
	sum := sha256.Sum256(b)
	clock := uint32(time.Since(s.start) / (4 * time.Microsecond))
	return binary.BigEndian.Uint32(sum[:]) + clock
}

func (s *Stack) inputTCP(ip wire.IPv4, b []byte) {
	h, data, err := wire.ParseTCP(ip.Src, ip.Dst, b)
	if err != nil {
		return
	}
	id := connID{h.DstPort, netip.AddrPortFrom(ip.Src, h.SrcPort)}
	s.mu.Lock()
	c, l := s.conns[id], s.listeners[h.DstPort]
	s.mu.Unlock()

	if c != nil && c.input(&h, data) {
		return
	}
	const control = wire.SYN | wire.ACK | wire.RST | wire.FIN
	switch {
	case l != nil && h.Flags&control == wire.SYN:
		l.input(id, &h)
	case h.Flags&wire.RST == 0:
		s.refuse(id, &h, len(data))
	}
}

// refuse answers a segment that belongs to no connection (RFC 9293 section
// 3.5.2, group 1).
func (s *Stack) refuse(id connID, h *wire.TCP, dataLen int) {
	r := wire.TCP{SrcPort: id.port, DstPort: id.remote.Port(), Flags: wire.RST}
	if h.Flags&wire.ACK != 0 {
		r.Seq = h.Ack
	} else {
		r.Flags |= wire.ACK
		r.Ack = h.Seq + segmentLen(h, dataLen)
	}
	seg := make([]byte, wire.TCPHeaderLen)
	r.Put(seg, s.addr, id.remote.Addr())
	s.sendIP(id.remote.Addr(), wire.ProtoTCP, seg)
}

// segmentLen is the sequence space a segment takes up.
func segmentLen(h *wire.TCP, dataLen int) uint32 {
	n := uint32(dataLen)
	if h.Flags&wire.SYN != 0 {
		n++
	}
	if h.Flags&wire.FIN != 0 {
		n++
	}
	return n
}

func (s *Stack) addConn(c *Conn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errStackClosed
	}
	s.conns[c.id] = c
	return nil
}

func (s *Stack) removeConn(c *Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[c.id] == c {
		delete(s.conns, c.id)
	}
}

// Conns lists the open connections, including those in TIME-WAIT.
func (s *Stack) Conns() []ConnInfo {
	s.mu.Lock()
	conns := make([]*Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	infos := make([]ConnInfo, len(conns))
	for i, c := range conns {
		infos[i] = c.Info()
	}
	return infos
}

// DialContext has the signature that http.Transport and net.Resolver want.
// The address must be an IP and a port; the stack does no name lookups.
func (s *Stack) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	switch network {
	case "tcp", "tcp4":
		c, err := s.DialTCP(ctx, ap)
		if err != nil {
			return nil, err // not c, which would be a non-nil interface
		}
		return c, nil
	case "udp", "udp4":
		u, err := s.DialUDP(ap)
		if err != nil {
			return nil, err
		}
		return u, nil
	}
	return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
}

// DialTCP connects to remote.
func (s *Stack) DialTCP(ctx context.Context, remote netip.AddrPort) (*Conn, error) {
	fail := func(err error) (*Conn, error) {
		if errors.Is(err, context.DeadlineExceeded) {
			err = os.ErrDeadlineExceeded
		}
		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: net.TCPAddrFromAddrPort(remote), Err: err}
	}
	if err := s.checkRemote(remote.Addr()); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fail(errStackClosed)
	}
	port, err := s.pickPort(func(p uint16) bool {
		return s.conns[connID{p, remote}] == nil && s.listeners[p] == nil
	})
	if err != nil {
		s.mu.Unlock()
		return fail(err)
	}
	c := s.newConn(connID{port, remote})
	c.state = SynSent
	s.conns[c.id] = c
	s.mu.Unlock()

	c.mu.Lock()
	if c.state == SynSent { // unless the stack was closed just now
		c.sendSyn()
	}
	c.mu.Unlock()

	select {
	case <-c.opened:
	case <-ctx.Done():
		c.abort(ctx.Err())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return fail(c.err)
	}
	return c, nil
}

// Listener accepts TCP connections. It implements net.Listener.
type Listener struct {
	s    *Stack
	port uint16

	mu      sync.Mutex
	ready   *sync.Cond
	queue   []*Conn // handshake done, waiting for Accept
	pending int     // handshake in progress
	closed  bool
}

// ListenTCP listens on a port. Port 0 picks a free one.
func (s *Stack) ListenTCP(port uint16) (*Listener, error) {
	l := &Listener{s: s}
	l.ready = sync.NewCond(&l.mu)
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	switch {
	case s.closed:
		err = errStackClosed
	case port == 0:
		port, err = s.pickPort(func(p uint16) bool { return s.listeners[p] == nil })
	case s.listeners[port] != nil:
		err = syscall.EADDRINUSE
	}
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: "tcp", Err: err}
	}
	l.port = port
	s.listeners[port] = l
	return l, nil
}

// input handles a SYN.
func (l *Listener) input(id connID, h *wire.TCP) {
	l.mu.Lock()
	if l.closed || l.pending+len(l.queue) >= backlog {
		l.mu.Unlock()
		return // the peer will send its SYN again
	}
	l.pending++
	l.mu.Unlock()

	c := l.s.newConn(id)
	c.mu.Lock()
	defer c.mu.Unlock()
	if l.s.addConn(c) != nil {
		l.handshakeFailed()
		return
	}
	c.listener = l
	c.state = SynRcvd
	c.takeSyn(h)
	c.sendSyn()
}

func (l *Listener) handshakeFailed() {
	l.mu.Lock()
	l.pending--
	l.mu.Unlock()
}

// handshakeDone queues c for Accept. It returns false if nobody will ever
// accept it.
func (l *Listener) handshakeDone(c *Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending--
	if l.closed {
		return false
	}
	l.queue = append(l.queue, c)
	l.ready.Signal()
	return true
}

// AcceptTCP waits for the next connection.
func (l *Listener) AcceptTCP() (*Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.queue) == 0 && !l.closed {
		l.ready.Wait()
	}
	if l.closed {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: l.Addr(), Err: net.ErrClosed}
	}
	c := l.queue[0]
	l.queue[0] = nil
	l.queue = l.queue[1:]
	return c, nil
}

func (l *Listener) Accept() (net.Conn, error) {
	c, err := l.AcceptTCP()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Close stops listening and resets the connections that nobody accepted.
func (l *Listener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return &net.OpError{Op: "close", Net: "tcp", Addr: l.Addr(), Err: net.ErrClosed}
	}
	l.closed = true
	queue := l.queue
	l.queue = nil
	l.ready.Broadcast()
	l.mu.Unlock()

	l.s.mu.Lock()
	delete(l.s.listeners, l.port)
	l.s.mu.Unlock()
	for _, c := range queue {
		c.abort(net.ErrClosed)
	}
	return nil
}

func (l *Listener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(l.s.addr, l.port))
}
