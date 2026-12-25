package tunstack

import (
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/i-redspector/tunstack/wire"
)

// State is a TCP connection state (RFC 9293 section 3.3.2). There is no
// LISTEN, because a Listener is not a Conn here.
type State uint8

const (
	Closed State = iota
	SynSent
	SynRcvd
	Established
	FinWait1
	FinWait2
	CloseWait
	Closing
	LastAck
	TimeWait
)

var stateNames = [...]string{"CLOSED", "SYN-SENT", "SYN-RECEIVED", "ESTABLISHED", "FIN-WAIT-1",
	"FIN-WAIT-2", "CLOSE-WAIT", "CLOSING", "LAST-ACK", "TIME-WAIT"}

func (s State) String() string { return stateNames[s] }

const (
	sndBufSize = 512 << 10
	rcvBufSize = 512 << 10

	// Smallest window shift that lets us offer all of rcvBufSize.
	rcvScale = 4
)

// connID names a connection. The local address is always the stack's.
type connID struct {
	port   uint16
	remote netip.AddrPort
}

// Conn is a TCP connection. It implements net.Conn.
type Conn struct {
	s        *Stack
	id       connID
	listener *Listener     // until the handshake is done, for passive opens
	opened   chan struct{} // closed when the handshake is done or has failed

	writeMu sync.Mutex // keeps concurrent Writes from mixing their data

	mu       sync.Mutex
	readable *sync.Cond
	writable *sync.Cond
	rdl, wdl deadline
	state    State
	err      error // why the connection died, if it did
	released bool  // the user has called Close

	// Send side. Bytes from sndBufSeq on are in sndBuf; those before sndNxt
	// have been sent. sndMax is the highest sndNxt so far, since a timeout
	// moves sndNxt back.
	iss       uint32
	sndUna    uint32
	sndNxt    uint32
	sndMax    uint32
	sndWnd    uint32
	sndMaxWnd uint32 // largest window the peer ever offered
	sndWl1    uint32 // seq and ack of the last window update
	sndWl2    uint32
	sndShift  uint8
	mss       int
	dontFrag  bool
	sndBuf    ring
	sndBufSeq uint32
	finQueued bool
	finAcked  bool

	// Receive side. rcvAdv is the right edge of the window we offered.
	irs       uint32
	rcvNxt    uint32
	rcvAdv    uint32
	rcvShift  uint8
	useScale  bool // we may send the window scale option
	useSack   bool // we may send SACK options, and expect them
	rcvBuf    ring
	held      outOfOrder
	sacks     []wire.SackBlock // what held has, newest first
	finSeq    uint32
	finSeen   bool // a FIN is somewhere ahead, at finSeq
	rcvFin    bool // everything up to the FIN has arrived
	unacked   int
	ackNow    bool
	challenge limiter

	board scoreboard

	cc  congestion
	rtt rttEstimator

	timing   bool // a segment is being timed
	timedSeq uint32
	timedAt  time.Time
	lastSend time.Time
	retries  int
	probes   int // since the window closed
	// Probes since the last ACK. A peer may keep its window closed for as
	// long as it likes, but it has to answer.
	unanswered int
	synResent  bool

	rexmt    connTimer
	persist  connTimer
	delack   connTimer
	lifetime connTimer // TIME-WAIT, and FIN-WAIT-2 after Close

	resent uint64 // segments sent again

	pkt []byte // scratch space for the outgoing packet
}

func (s *Stack) newConn(id connID) *Conn {
	c := &Conn{
		s:         s,
		id:        id,
		opened:    make(chan struct{}),
		mss:       s.mtu - wire.IPv4HeaderLen - wire.TCPHeaderLen,
		dontFrag:  true,
		useScale:  true,
		useSack:   !s.noSack,
		challenge: limiter{rate: 5, burst: 5},
		rtt:       rttEstimator{rto: initialRTO},
		pkt:       make([]byte, s.mtu),
	}
	c.readable = sync.NewCond(&c.mu)
	c.writable = sync.NewCond(&c.mu)
	c.rexmt = connTimer{c: c, f: c.onRetransmit}
	c.persist = connTimer{c: c, f: c.onPersist}
	c.delack = connTimer{c: c, f: c.onDelayedAck}
	c.lifetime = connTimer{c: c, f: c.onLifetime}
	c.iss = s.initialSeq(id)
	c.sndUna, c.sndNxt, c.sndMax = c.iss, c.iss, c.iss
	c.sndBufSeq = c.iss + 1
	return c
}

func (c *Conn) opError(op string, err error) error {
	return &net.OpError{Op: op, Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: err}
}

func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		switch {
		case c.released:
			return 0, c.opError("read", net.ErrClosed)
		case c.rdl.expired():
			return 0, c.opError("read", os.ErrDeadlineExceeded)
		case c.rcvBuf.n > 0:
			n := c.rcvBuf.read(b)
			c.offerWindow()
			return n, nil
		case c.rcvFin:
			return 0, io.EOF
		case c.err != nil:
			return 0, c.opError("read", c.err)
		}
		c.readable.Wait()
	}
}

func (c *Conn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	done := 0
	for {
		switch {
		case c.released:
			return done, c.opError("write", net.ErrClosed)
		case c.err != nil:
			return done, c.opError("write", c.err)
		case c.finQueued:
			return done, c.opError("write", syscall.EPIPE)
		case c.wdl.expired():
			return done, c.opError("write", os.ErrDeadlineExceeded)
		case done == len(b):
			return done, nil
		}
		room := sndBufSize - c.sndBuf.n
		if room == 0 {
			c.writable.Wait()
			continue
		}
		n := min(room, len(b)-done)
		c.sndBuf.write(b[done : done+n])
		done += n
		c.output()
	}
}

// CloseWrite sends a FIN after the data written so far. Reading goes on.
func (c *Conn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return c.opError("close", net.ErrClosed)
	}
	if c.err != nil {
		return c.opError("close", c.err)
	}
	c.queueFin()
	return nil
}

// Close ends the connection. Data already written is still delivered in the
// background. If received data was never read, the peer gets a reset, so that
// it knows that the data was lost (RFC 2525 section 2.17).
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return c.opError("close", net.ErrClosed)
	}
	c.released = true
	c.rdl.stop()
	c.wdl.stop()
	c.readable.Broadcast()
	c.writable.Broadcast()
	if c.state == Closed {
		return nil
	}
	if c.rcvBuf.n > 0 {
		c.sendReset()
		c.terminate(net.ErrClosed)
		return nil
	}
	c.queueFin()
	if c.state == FinWait2 {
		c.lifetime.arm(finWait2Timeout)
	}
	return nil
}

func (c *Conn) queueFin() {
	if c.finQueued {
		return
	}
	switch c.state {
	case Established:
		c.state = FinWait1
	case CloseWait:
		c.state = LastAck
	default:
		return
	}
	c.finQueued = true
	c.writable.Broadcast()
	c.output()
}

// abort resets the connection.
func (c *Conn) abort(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == Closed {
		return
	}
	if c.state != SynSent && c.state != TimeWait {
		c.sendReset()
	}
	c.terminate(err)
}

// terminate moves to CLOSED. A nil err means that both sides are done.
func (c *Conn) terminate(err error) {
	if c.state == Closed {
		return
	}
	handshake := c.state == SynSent || c.state == SynRcvd
	c.state = Closed
	c.err = err
	for _, t := range []*connTimer{&c.rexmt, &c.persist, &c.delack, &c.lifetime} {
		t.stop()
	}
	c.sndBuf = ring{}
	c.held = outOfOrder{}
	if c.released {
		c.rcvBuf = ring{}
	}
	c.readable.Broadcast()
	c.writable.Broadcast()
	c.s.removeConn(c)
	if handshake {
		close(c.opened)
		if c.listener != nil {
			c.listener.handshakeFailed()
		}
	}
}

func (c *Conn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.s.addr, c.id.port))
}

func (c *Conn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.id.remote) }

func (c *Conn) SetDeadline(t time.Time) error {
	return c.setDeadlines(t, true, true)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.setDeadlines(t, true, false)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.setDeadlines(t, false, true)
}

func (c *Conn) setDeadlines(t time.Time, read, write bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return c.opError("set", net.ErrClosed)
	}
	if read {
		c.rdl.set(t, c.readable)
	}
	if write {
		c.wdl.set(t, c.writable)
	}
	return nil
}

// ConnInfo is a snapshot of a connection.
type ConnInfo struct {
	Local, Remote netip.AddrPort
	State         State
	SRTT, RTO     time.Duration
	Cwnd          int
	Ssthresh      int
	SendWindow    int
	InFlight      int
	Retransmits   uint64
}

// Info returns the current state of the connection.
func (c *Conn) Info() ConnInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return ConnInfo{
		Local:       netip.AddrPortFrom(c.s.addr, c.id.port),
		Remote:      c.id.remote,
		State:       c.state,
		SRTT:        c.rtt.srtt,
		RTO:         c.rtt.rto,
		Cwnd:        c.cc.cwnd,
		Ssthresh:    c.cc.ssthresh,
		SendWindow:  int(c.sndWnd),
		InFlight:    int(c.sndNxt - c.sndUna),
		Retransmits: c.resent,
	}
}
