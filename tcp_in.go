package tunstack

import (
	"slices"
	"syscall"
	"time"

	"github.com/i-redspector/tunstack/wire"
)

// input handles a segment, in the order of RFC 9293 section 3.10.7. It
// returns false if the segment is not for this connection after all: the
// connection is gone, or it is in TIME-WAIT and the segment opens a new one.
func (c *Conn) input(h *wire.TCP, data []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.state {
	case Closed:
		return false
	case SynSent:
		c.inputSynSent(h)
	case TimeWait:
		if h.Flags&(wire.SYN|wire.ACK|wire.RST) == wire.SYN && seqLT(c.rcvNxt, h.Seq) {
			c.terminate(nil)
			return false
		}
		c.inputOpen(h, data)
	default:
		c.inputOpen(h, data)
	}
	c.output()
	return true
}

func (c *Conn) inputSynSent(h *wire.TCP) {
	if h.Flags&wire.ACK != 0 && h.Ack != c.iss+1 {
		if h.Flags&wire.RST == 0 {
			c.s.refuse(c.id, h, 0)
		}
		return
	}
	if h.Flags&wire.RST != 0 {
		if h.Flags&wire.ACK != 0 {
			c.terminate(syscall.ECONNREFUSED)
		}
		return
	}
	if h.Flags&wire.SYN == 0 {
		return
	}
	c.takeSyn(h)
	if h.Flags&wire.ACK != 0 {
		c.establish(h)
		c.ackNow = true
		return
	}
	// Both sides sent a SYN at the same time.
	c.state = SynRcvd
	c.sendSyn()
}

// takeSyn reads the peer's sequence number and options from its SYN.
func (c *Conn) takeSyn(h *wire.TCP) {
	c.irs = h.Seq
	c.rcvNxt = h.Seq + 1
	if c.state == SynSent {
		c.rcvAdv = c.rcvNxt + maxUnscaledWindow // what our own SYN offered
	} else {
		c.rcvAdv = c.rcvNxt
	}
	peer := int(h.MSS)
	if peer == 0 {
		peer = defaultMSS
	}
	c.mss = max(min(peer, c.mss), minMSS)
	c.useScale = h.HasWScale
	if h.HasWScale {
		c.sndShift, c.rcvShift = h.WndScale, rcvScale
	}
	c.useSack = c.useSack && h.SackOK
	c.sndWnd = uint32(h.Window) // never scaled in a SYN
	c.sndMaxWnd = c.sndWnd
	c.sndWl1, c.sndWl2 = h.Seq, h.Ack
}

// establish finishes the handshake. h acknowledges our SYN.
func (c *Conn) establish(h *wire.TCP) {
	c.state = Established
	c.sndUna = c.iss + 1
	c.sndNxt = c.sndUna
	c.rexmt.stop()
	c.retries = 0
	c.cc.init(c.mss, c.sndUna, c.synResent, c.useSack)
	c.board.mss = c.mss
	c.board.reset(c.sndUna)
	if c.synResent {
		c.rtt.rto = synLostRTO
	} else {
		c.rtt.sample(time.Since(c.timedAt))
	}
	c.timing = false
	if h.Flags&wire.SYN == 0 {
		c.setWindow(h)
	}
	close(c.opened)
	if l := c.listener; l != nil {
		c.listener = nil
		if !l.handshakeDone(c) {
			c.sendReset()
			c.terminate(syscall.ECONNRESET)
		}
	}
}

func (c *Conn) setWindow(h *wire.TCP) {
	c.sndWnd = uint32(h.Window) << c.sndShift
	c.sndMaxWnd = max(c.sndMaxWnd, c.sndWnd)
	c.sndWl1, c.sndWl2 = h.Seq, h.Ack
}

// inputOpen handles a segment in every state from SYN-RECEIVED on.
func (c *Conn) inputOpen(h *wire.TCP, data []byte) {
	fin := h.Flags&wire.FIN != 0
	seq := h.Seq

	// The peer sent its SYN again, so our SYN-ACK got lost.
	if c.state == SynRcvd && h.Flags&(wire.SYN|wire.ACK|wire.RST) == wire.SYN && seq == c.irs {
		c.synResent = true
		c.resent++
		c.sendSyn()
		return
	}

	if !c.acceptable(seq, segmentLen(h, len(data))) {
		if h.Flags&wire.RST == 0 {
			c.ackNow = true
			if c.state == TimeWait && fin {
				c.lifetime.arm(timeWaitTimeout)
			}
		}
		return
	}

	// RFC 5961: a blind attacker can hit the window, but not the exact number.
	if h.Flags&wire.RST != 0 {
		switch {
		case c.state == TimeWait: // RFC 1337
		case seq != c.rcvNxt:
			c.sendChallenge()
		default:
			c.terminate(syscall.ECONNRESET)
		}
		return
	}
	if h.Flags&wire.SYN != 0 {
		c.sendChallenge()
		return
	}
	if h.Flags&wire.ACK == 0 {
		return
	}

	if c.state == SynRcvd {
		if h.Ack != c.iss+1 {
			c.s.refuse(c.id, h, len(data))
			return
		}
		c.establish(h)
		if c.state == Closed {
			return
		}
	} else if !c.processAck(h, len(data)) {
		return
	}
	if c.state == Closed {
		return
	}

	// Cut off what we already have and what is past the window.
	if old := int32(c.rcvNxt - seq); old > 0 {
		data = data[min(int(old), len(data)):]
		seq = c.rcvNxt
		c.ackNow = true
	}
	if room := int32(c.rcvAdv - seq); len(data) >= int(room) {
		if len(data) > int(room) || fin {
			c.ackNow = true
			// A FIN right at the edge is let through, as it needs no space.
			fin = fin && len(data) == int(room)
		}
		data = data[:max(room, 0)]
	}
	c.receive(seq, data, fin)
}

// acceptable is the test from RFC 9293 section 3.4, table 5, except that a
// closed window still lets the ACK of a segment at rcvNxt through.
func (c *Conn) acceptable(seq, length uint32) bool {
	if seq == c.rcvNxt {
		return true
	}
	wnd := c.rcvAdv - c.rcvNxt
	if seq-c.rcvNxt < wnd {
		return true
	}
	return length > 0 && seq+length-1-c.rcvNxt < wnd
}

// processAck handles the acknowledgment and the window. It returns false if
// the segment has to be dropped.
func (c *Conn) processAck(h *wire.TCP, dataLen int) bool {
	ack := h.Ack
	if seqLT(c.sndMax, ack) || seqLT(ack, c.sndUna-c.sndMaxWnd) {
		c.sendChallenge()
		return false
	}
	// With SACK, an ACK that reports new data is a duplicate even if it brings
	// data or a new window.
	inFlight := c.inFlight()
	news := c.useSack && c.board.update(h, maxSeq(ack, c.sndUna), c.sndMax)
	switch {
	case seqLT(c.sndUna, ack):
		c.newAck(ack, inFlight)
	case ack == c.sndUna && c.sndNxt != c.sndUna && (news || segmentLen(h, dataLen) == 0 &&
		uint32(h.Window)<<c.sndShift == c.sndWnd):
		c.dupAck()
	}
	if c.state == Closed {
		return false
	}
	if seqLT(c.sndWl1, h.Seq) || c.sndWl1 == h.Seq && seqLEQ(c.sndWl2, ack) {
		c.setWindow(h)
	}
	c.unanswered = 0
	return true
}

func (c *Conn) newAck(ack uint32, inFlight int) {
	acked := ack - c.sndUna
	n := min(int(acked), c.sndBuf.n)
	c.sndBuf.discard(n)
	c.sndBufSeq += uint32(n)
	c.sndUna = ack
	if seqLT(c.sndNxt, ack) {
		c.sndNxt = ack
	}
	c.retries = 0
	c.rexmt.stop() // output starts it again if anything is left
	if c.timing && seqLEQ(c.timedSeq, ack) {
		c.timing = false
		c.rtt.sample(time.Since(c.timedAt))
	}
	resend := c.cc.onAck(ack, int(acked), inFlight, c.inFlight())
	// With SACK, the scoreboard knows what to send again. Only when the end of
	// the window got lost there is nothing above it that would tell.
	if resend && (!c.useSack || len(c.board.blocks) == 0 && c.board.highRxt == ack) {
		c.resendFirst()
	}
	if sndBufSize-c.sndBuf.n >= sndBufSize/4 {
		c.writable.Broadcast()
	}
	if c.finQueued && !c.finAcked && ack == c.sndBufSeq+1 {
		c.finAcked = true
		switch c.state {
		case FinWait1:
			c.state = FinWait2
			if c.released {
				c.lifetime.arm(finWait2Timeout)
			}
		case Closing:
			c.enterTimeWait()
		case LastAck:
			c.terminate(nil)
		}
	}
}

func (c *Conn) dupAck() {
	lost := c.useSack && c.board.firstLost(c.sndUna)
	if c.cc.onDupAck(c.sndUna, c.sndMax, lost) {
		c.resendFirst()
	}
}

func (c *Conn) enterTimeWait() {
	c.state = TimeWait
	c.lifetime.arm(timeWaitTimeout)
}

// receive takes data and FIN that lie within the window.
func (c *Conn) receive(seq uint32, data []byte, fin bool) {
	if len(data) == 0 && !fin || c.rcvFin {
		return
	}
	if c.released && len(data) > 0 {
		// Nobody will read this. Tell the peer.
		c.sendReset()
		c.terminate(syscall.ECONNRESET)
		return
	}
	if fin && !c.finSeen {
		c.finSeen = true
		c.finSeq = seq + uint32(len(data))
	}
	if seq != c.rcvNxt {
		// An ACK at once lets the sender notice the gap (RFC 5681 section 4.2).
		c.ackNow = true
		if len(data) > 0 {
			if c.held.insert(seq, data, c.rcvNxt, rcvBufSize) {
				c.sacks = addBlock(c.sacks, wire.SackBlock{Start: seq, End: seq + uint32(len(data))})
			}
		}
		return
	}
	if len(c.held.segs) > 0 {
		c.ackNow = true
	}
	for len(data) > 0 {
		c.rcvBuf.write(data)
		c.rcvNxt += uint32(len(data))
		c.unacked += len(data)
		data = c.held.pop(c.rcvNxt)
	}
	c.sacks = slices.DeleteFunc(c.sacks, func(b wire.SackBlock) bool { return seqLEQ(b.End, c.rcvNxt) })
	c.readable.Broadcast()
	if c.finSeen && c.rcvNxt == c.finSeq {
		c.rcvNxt++
		if seqLT(c.rcvAdv, c.rcvNxt) {
			c.rcvAdv = c.rcvNxt
		}
		c.rcvFin = true
		c.ackNow = true
		switch c.state {
		case Established:
			c.state = CloseWait
		case FinWait1:
			c.state = Closing
		case FinWait2:
			c.enterTimeWait()
		}
		return
	}
	if c.unacked >= 2*(c.s.mtu-wire.IPv4HeaderLen-wire.TCPHeaderLen) {
		c.ackNow = true
	} else if !c.delack.armed() {
		c.delack.arm(delayedAckTime)
	}
}

// inputICMPError handles an ICMP error about the segment that started at seq.
func (c *Conn) inputICMPError(m wire.ICMP, seq uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == Closed || seqLT(seq, c.sndUna) || !seqLT(seq, c.sndMax) {
		return // stale or forged
	}
	switch {
	case m.Type == wire.ICMPUnreachable && m.Code == wire.CodeFragNeeded:
		if c.state != SynSent && c.state != SynRcvd {
			c.lowerMTU(int(m.Rest & 0xffff))
		}
	case c.state == SynSent:
		c.terminate(icmpErrno(m))
	}
	// Other errors may pass, so an open connection ignores them (RFC 5461).
}

// lowerMTU is path MTU discovery (RFC 1191).
func (c *Conn) lowerMTU(mtu int) {
	mss := mtu - wire.IPv4HeaderLen - wire.TCPHeaderLen
	if mss <= defaultMSS {
		// Don't let a forged message make us send tiny segments. Routers may
		// split these instead.
		mss = defaultMSS
		c.dontFrag = false
	}
	if mss >= c.mss {
		return
	}
	c.mss = mss
	c.cc.mss = mss
	c.board.mss = mss
	c.board.reset(c.sndUna)
	c.sndNxt = c.sndUna
	c.timing = false
	c.output()
}
