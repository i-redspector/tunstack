package tunstack

import (
	"syscall"
	"time"

	"github.com/i-redspector/tunstack/wire"
)

const maxUnscaledWindow = 65535

// transmit builds and sends one segment with n bytes of sndBuf from seq on.
func (c *Conn) transmit(seq uint32, flags wire.Flags, n int) {
	h := wire.TCP{
		SrcPort: c.id.port,
		DstPort: c.id.remote.Port(),
		Seq:     seq,
		Flags:   flags,
	}
	if flags&wire.SYN != 0 {
		h.MSS = uint16(c.s.mtu - wire.IPv4HeaderLen - wire.TCPHeaderLen)
		h.HasWScale, h.WndScale = c.useScale, rcvScale
		h.SackOK = c.useSack
	} else if c.useSack && n == 0 && flags&wire.ACK != 0 {
		h.NumSacks = copy(h.Sacks[:], c.sacks)
	}
	if flags&wire.ACK != 0 {
		h.Ack = c.rcvNxt
		h.Window = c.window(flags)
		c.ackNow = false
		c.unacked = 0
		c.delack.stop()
	} else if flags&wire.SYN != 0 {
		h.Window = maxUnscaledWindow
	}

	hlen := wire.IPv4HeaderLen + h.Len()
	if hlen+n > len(c.pkt) {
		// Only when the MTU is tiny or the peer's MSS is below minMSS.
		c.pkt = make([]byte, hlen+n)
	}
	pkt := c.pkt[:hlen+n]
	if n > 0 {
		c.sndBuf.peek(pkt[hlen:], int(seq-c.sndBufSeq))
	}
	remote := c.id.remote.Addr()
	h.Put(pkt[wire.IPv4HeaderLen:], c.s.addr, remote)
	ip := wire.IPv4{
		ID:       uint16(c.s.ipID.Add(1)),
		DontFrag: c.dontFrag,
		TTL:      defaultTTL,
		Proto:    wire.ProtoTCP,
		Src:      c.s.addr,
		Dst:      remote,
	}
	ip.Put(pkt, h.Len()+n)
	c.s.link.WritePacket(pkt) // a failed write is a lost packet
}

// window returns the window field to send and moves rcvAdv to match.
func (c *Conn) window(flags wire.Flags) uint16 {
	offered := max(int(int32(c.rcvAdv-c.rcvNxt)), 0)
	space := c.rcvSpace()
	// Open the window in big steps (RFC 9293 section 3.8.6.2.2) and never
	// take back what was offered.
	if space < offered+min(rcvBufSize/2, c.mss) {
		space = offered
	}
	shift := c.rcvShift
	if flags&wire.SYN != 0 {
		shift = 0
	}
	field := min(space>>shift, maxUnscaledWindow)
	// Rounding may show the peer a few bytes less than before. They are still
	// accepted, as rcvAdv does not move back.
	if edge := c.rcvNxt + uint32(field)<<shift; seqLT(c.rcvAdv, edge) {
		c.rcvAdv = edge
	}
	return uint16(field)
}

// rcvSpace is the largest window we could offer.
func (c *Conn) rcvSpace() int {
	return min(max(rcvBufSize-c.rcvBuf.n, 0), maxUnscaledWindow<<c.rcvShift)
}

// offerWindow sends an ACK if the user has read enough for the peer to care.
func (c *Conn) offerWindow() {
	if c.state != Established && c.state != FinWait1 && c.state != FinWait2 {
		return
	}
	grow := c.rcvSpace() - int(c.rcvAdv-c.rcvNxt)
	if grow >= min(rcvBufSize, maxUnscaledWindow<<c.rcvShift)/4 {
		c.sendAck()
	}
}

// sendSyn sends our SYN, with an ACK if the peer's SYN is here.
func (c *Conn) sendSyn() {
	flags := wire.SYN
	if c.state == SynRcvd {
		flags |= wire.ACK
	}
	c.timedAt = time.Now()
	c.transmit(c.iss, flags, 0)
	c.sndNxt = c.iss + 1
	c.sndMax = c.sndNxt
	c.rexmt.arm(c.rtt.rto)
}

// sendAck sends an ACK without data. Its number is sndMax and not sndNxt: after
// a timeout sndNxt may be below what the peer has already, and the peer would
// then throw away the ACK. If both sides time out at once, neither gets out.
func (c *Conn) sendAck() {
	c.transmit(c.sndMax, wire.ACK, 0)
}

func (c *Conn) sendReset() {
	c.transmit(c.sndMax, wire.RST|wire.ACK, 0)
}

// sendChallenge answers a segment that looks forged (RFC 5961). The limit
// keeps an attacker from using us to flood the peer.
func (c *Conn) sendChallenge() {
	if c.challenge.allow(time.Now()) {
		c.ackNow = true
	}
}

// output sends what the windows allow, then an ACK if one is still due.
func (c *Conn) output() {
	if c.state == Closed || c.state == SynSent || c.state == SynRcvd {
		return
	}
	if c.sndNxt == c.sndMax && c.sndNxt == c.sndUna && c.sndBuf.n > 0 && time.Since(c.lastSend) > c.rtt.rto {
		c.cc.restart()
	}
	if c.ackNow && len(c.held.segs) > 0 {
		// The peer takes this as a hint of loss only if it comes without data.
		c.sendAck()
	}
	for c.sendNext() {
	}
	if c.ackNow {
		c.sendAck()
	}

	unsent := !c.finAcked && c.sndNxt != c.sendEnd()
	switch {
	case c.sndNxt != c.sndUna:
		c.persist.stop()
		c.probes = 0
		if !c.rexmt.armed() {
			c.rexmt.arm(c.rtt.rto)
		}
	case unsent:
		// The window is closed. If the update that opens it gets lost, both
		// sides would wait forever, so ask from time to time.
		c.rexmt.stop()
		if !c.persist.armed() {
			c.persist.arm(backoff(c.rtt.rto, c.probes))
		}
	default:
		c.rexmt.stop()
		c.persist.stop()
	}
}

// sendEnd is the sequence number after everything that is queued.
func (c *Conn) sendEnd() uint32 {
	end := c.sndBufSeq + uint32(c.sndBuf.n)
	if c.finQueued {
		end++
	}
	return end
}

// inFlight is how much we think is on its way to the peer.
func (c *Conn) inFlight() int {
	if c.useSack {
		return c.board.pipe(c.sndUna, c.sndNxt, c.cc.recovering)
	}
	return int(c.sndNxt - c.sndUna)
}

// sendNext sends one segment, if there is one to send: a lost one first, then
// from sndNxt on.
func (c *Conn) sendNext() bool {
	room := c.cc.window() - c.inFlight()
	if c.useSack && c.cc.recovering && room >= c.mss {
		idle := c.sndNxt == c.sendEnd() || c.sndNxt-c.sndUna >= c.sndWnd
		if seq, n := c.board.next(c.sndUna, idle); n > 0 {
			c.board.highRxt = seq + uint32(n)
			c.resend(seq, n)
			return true
		}
	}

	if c.useSack && c.sndNxt != c.sndMax {
		// We are going over old data after a timeout.
		c.sndNxt, _ = c.board.skip(c.sndNxt, 0)
	}
	avail := int(int32(c.sndBufSeq + uint32(c.sndBuf.n) - c.sndNxt))
	if avail < 0 || avail == 0 && !c.finQueued {
		return false
	}
	sent := int(c.sndNxt - c.sndUna)
	peerRoom := int(c.sndWnd) - sent
	n := min(avail, c.mss, peerRoom, room)
	if c.useSack && c.sndNxt != c.sndMax {
		_, n = c.board.skip(c.sndNxt, n)
	}
	if avail > 0 {
		if n <= 0 {
			return false
		}
		// Don't send a small segment only because the window is nearly full
		// (RFC 9293 section 3.8.6.2.1).
		if n < c.mss && n < avail && n < int(c.sndMaxWnd/2) && sent > 0 {
			return false
		}
	} else if peerRoom <= 0 {
		return false
	} else {
		n = 0
	}

	flags := wire.ACK
	size := uint32(n)
	if n == avail && n > 0 {
		flags |= wire.PSH
	}
	if c.finQueued && n == avail && n < peerRoom {
		flags |= wire.FIN
		size++
	}
	if size == 0 {
		return false
	}
	c.transmit(c.sndNxt, flags, n)
	if c.sndNxt == c.sndMax {
		if !c.timing {
			c.timing = true
			c.timedSeq = c.sndNxt + size
			c.timedAt = time.Now()
		}
	} else {
		c.resent++
	}
	c.sndNxt += size
	if seqLT(c.sndMax, c.sndNxt) {
		c.sndMax = c.sndNxt
	}
	c.lastSend = time.Now()
	return true
}

// resendFirst sends the oldest unacknowledged segment again.
func (c *Conn) resendFirst() {
	n := min(c.mss, int(c.sndMax-c.sndUna))
	c.board.highRxt = c.sndUna + uint32(n)
	c.resend(c.sndUna, n)
}

// resend sends n numbers from seq on again. The last one may be our FIN.
func (c *Conn) resend(seq uint32, n int) {
	c.timing = false // Karn: the next ACK could be for either copy
	flags := wire.ACK
	if left := int(c.sndBufSeq + uint32(c.sndBuf.n) - seq); n > left {
		n = left
		flags |= wire.FIN
	}
	c.resent++
	c.transmit(seq, flags, n)
}

func (c *Conn) onDelayedAck() {
	c.ackNow = true
	c.output()
}

// onRetransmit goes back to the first unacknowledged byte and starts over
// with a window of one segment. The receiver keeps what came in after the
// gap, so its next ACK lets us skip most of it.
func (c *Conn) onRetransmit() {
	c.retries++
	if c.state == SynSent || c.state == SynRcvd {
		if c.retries > maxSynRetries {
			c.terminate(syscall.ETIMEDOUT)
			return
		}
		c.synResent = true
		c.resent++
		c.rtt.rto = backoff(c.rtt.rto, 1)
		c.sendSyn()
		return
	}
	if c.retries > maxRetries {
		c.sendReset()
		c.terminate(syscall.ETIMEDOUT)
		return
	}
	c.cc.onTimeout(int(c.sndMax-c.sndUna), c.sndMax, c.retries == 1)
	c.rtt.rto = backoff(c.rtt.rto, 1)
	c.timing = false
	c.sndNxt = c.sndUna
	// The peer may have thrown away what it reported (RFC 2018 section 8). If
	// not, its next ACK reports it again.
	c.board.reset(c.sndUna)
	c.output()
}

// onPersist asks for the current window. The segment is an old, empty one,
// which the peer has to answer with an ACK.
func (c *Conn) onPersist() {
	c.probes++
	c.unanswered++
	if c.unanswered > maxRetries {
		c.sendReset()
		c.terminate(syscall.ETIMEDOUT)
		return
	}
	c.transmit(c.sndUna-1, wire.ACK, 0)
	c.output()
}

func (c *Conn) onLifetime() {
	c.terminate(nil)
}
