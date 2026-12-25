package tunstack

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/i-redspector/tunstack/wire"
)

const udpQueueBytes = 256 << 10

type udpPacket struct {
	from netip.AddrPort
	data []byte
}

// UDPConn is a UDP socket. It implements net.PacketConn, and net.Conn if it
// came from DialUDP.
type UDPConn struct {
	s      *Stack
	port   uint16
	remote netip.AddrPort // zero if not connected

	mu       sync.Mutex
	readable *sync.Cond
	queue    []udpPacket
	queued   int
	err      error // from ICMP, reported once
	closed   bool
	rdl      deadline
}

// ListenUDP opens a UDP socket. Port 0 picks a free one.
func (s *Stack) ListenUDP(port uint16) (*UDPConn, error) {
	return s.newUDP(port, netip.AddrPort{})
}

// DialUDP opens a UDP socket that talks to one remote address.
func (s *Stack) DialUDP(remote netip.AddrPort) (*UDPConn, error) {
	if err := s.checkRemote(remote.Addr()); err != nil {
		return nil, &net.OpError{Op: "dial", Net: "udp", Addr: net.UDPAddrFromAddrPort(remote), Err: err}
	}
	return s.newUDP(0, remote)
}

func (s *Stack) newUDP(port uint16, remote netip.AddrPort) (*UDPConn, error) {
	u := &UDPConn{s: s, remote: remote}
	u.readable = sync.NewCond(&u.mu)
	s.mu.Lock()
	defer s.mu.Unlock()
	err := error(nil)
	switch {
	case s.closed:
		err = errStackClosed
	case port == 0:
		port, err = s.pickPort(func(p uint16) bool { return s.udp[p] == nil })
	case s.udp[port] != nil:
		err = syscall.EADDRINUSE
	}
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: "udp", Err: err}
	}
	u.port = port
	s.udp[port] = u
	return u, nil
}

func (s *Stack) inputUDP(ip wire.IPv4, b []byte) {
	h, data, err := wire.ParseUDP(ip.Src, ip.Dst, b)
	if err != nil {
		return
	}
	from := netip.AddrPortFrom(ip.Src, h.SrcPort)
	s.mu.Lock()
	u := s.udp[h.DstPort]
	s.mu.Unlock()
	if u == nil || u.remote.IsValid() && u.remote != from {
		s.sendUnreachable(ip, b, wire.CodePortUnreachable)
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed || u.queued+len(data) > udpQueueBytes {
		return
	}
	u.queue = append(u.queue, udpPacket{from, append([]byte(nil), data...)})
	u.queued += len(data) + 1 // so that empty packets can't pile up for free
	u.readable.Signal()
}

func (u *UDPConn) inputICMPError(remote netip.AddrPort, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.remote == remote { // an unconnected socket couldn't tell which send failed
		u.err = err
		u.readable.Broadcast()
	}
}

func (u *UDPConn) opError(op string, remote netip.AddrPort, err error) error {
	e := &net.OpError{Op: op, Net: "udp", Source: u.LocalAddr(), Err: err}
	if remote.IsValid() {
		e.Addr = net.UDPAddrFromAddrPort(remote)
	}
	return e
}

// ReadFromAddrPort reads one datagram. What doesn't fit in b is lost.
func (u *UDPConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for {
		switch {
		case u.closed:
			return 0, netip.AddrPort{}, u.opError("read", u.remote, net.ErrClosed)
		case u.rdl.expired():
			return 0, netip.AddrPort{}, u.opError("read", u.remote, os.ErrDeadlineExceeded)
		case len(u.queue) > 0:
			p := u.queue[0]
			u.queue[0] = udpPacket{}
			u.queue = u.queue[1:]
			u.queued -= len(p.data) + 1
			return copy(b, p.data), p.from, nil
		case u.err != nil:
			err := u.err
			u.err = nil
			return 0, netip.AddrPort{}, u.opError("read", u.remote, err)
		}
		u.readable.Wait()
	}
}

func (u *UDPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := u.ReadFromAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(from), nil
}

func (u *UDPConn) Read(b []byte) (int, error) {
	n, _, err := u.ReadFromAddrPort(b)
	return n, err
}

// WriteToAddrPort sends b as one datagram, in fragments if it has to.
func (u *UDPConn) WriteToAddrPort(b []byte, to netip.AddrPort) (int, error) {
	if err := u.s.checkRemote(to.Addr()); err != nil {
		return 0, u.opError("write", to, err)
	}
	if len(b) > 65535-wire.IPv4HeaderLen-wire.UDPHeaderLen {
		return 0, u.opError("write", to, syscall.EMSGSIZE)
	}
	u.mu.Lock()
	closed := u.closed
	u.mu.Unlock()
	if closed {
		return 0, u.opError("write", to, net.ErrClosed)
	}
	h := wire.UDP{SrcPort: u.port, DstPort: to.Port()}
	if err := u.s.sendIP(to.Addr(), wire.ProtoUDP, h.Append(nil, u.s.addr, to.Addr(), b)); err != nil {
		return 0, u.opError("write", to, err)
	}
	return len(b), nil
}

func (u *UDPConn) WriteTo(b []byte, to net.Addr) (int, error) {
	a, ok := to.(*net.UDPAddr)
	if !ok {
		return 0, u.opError("write", netip.AddrPort{}, syscall.EINVAL)
	}
	ap := a.AddrPort()
	return u.WriteToAddrPort(b, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
}

func (u *UDPConn) Write(b []byte) (int, error) {
	if !u.remote.IsValid() {
		return 0, u.opError("write", netip.AddrPort{}, syscall.EDESTADDRREQ)
	}
	return u.WriteToAddrPort(b, u.remote)
}

func (u *UDPConn) Close() error {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return u.opError("close", u.remote, net.ErrClosed)
	}
	u.closed = true
	u.queue = nil
	u.rdl.stop()
	u.readable.Broadcast()
	u.mu.Unlock()

	u.s.mu.Lock()
	delete(u.s.udp, u.port)
	u.s.mu.Unlock()
	return nil
}

func (u *UDPConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(u.s.addr, u.port))
}

func (u *UDPConn) RemoteAddr() net.Addr {
	if !u.remote.IsValid() {
		return nil
	}
	return net.UDPAddrFromAddrPort(u.remote)
}

func (u *UDPConn) SetReadDeadline(t time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return u.opError("set", u.remote, net.ErrClosed)
	}
	u.rdl.set(t, u.readable)
	return nil
}

// SetWriteDeadline does nothing, since writes never wait.
func (u *UDPConn) SetWriteDeadline(time.Time) error { return nil }

func (u *UDPConn) SetDeadline(t time.Time) error { return u.SetReadDeadline(t) }

// deadline wakes up the waiters of a condition when its time has come. The
// lock of the condition guards it.
type deadline struct {
	at    time.Time
	timer *time.Timer
}

func (d *deadline) set(t time.Time, cond *sync.Cond) {
	d.stop()
	d.at = t
	if !t.IsZero() {
		d.timer = time.AfterFunc(time.Until(t), func() {
			// Taking the lock makes sure that no waiter sits between its
			// check of the deadline and its Wait.
			cond.L.Lock()
			defer cond.L.Unlock()
			cond.Broadcast()
		})
	}
	cond.Broadcast()
}

func (d *deadline) stop() {
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
}

func (d *deadline) expired() bool {
	return !d.at.IsZero() && !time.Now().Before(d.at)
}
