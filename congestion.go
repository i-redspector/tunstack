package tunstack

import "math"

// congestion is NewReno: slow start and congestion avoidance from RFC 5681,
// fast recovery from RFC 6582, limited transmit from RFC 3042. Sizes are in
// bytes.
type congestion struct {
	mss        int
	cwnd       int
	ssthresh   int
	acked      int // since cwnd last grew, in congestion avoidance
	dupAcks    int
	recovering bool
	recover    uint32 // sndMax when the last loss was noticed
}

func (cc *congestion) init(mss int, seq uint32, synLost bool) {
	*cc = congestion{mss: mss, ssthresh: math.MaxInt32, recover: seq}
	if synLost {
		cc.cwnd = mss
	} else {
		cc.cwnd = cc.initialWindow()
	}
}

// initialWindow is from RFC 6928.
func (cc *congestion) initialWindow() int {
	return min(10*cc.mss, max(2*cc.mss, 14600))
}

// window is how much may be in flight.
func (cc *congestion) window() int {
	if !cc.recovering {
		// The first two duplicate ACKs each let one new segment out, so that
		// small windows still produce a third.
		return cc.cwnd + min(cc.dupAcks, 2)*cc.mss
	}
	return cc.cwnd
}

// restart is called when the connection was idle, since cwnd says nothing
// about the path by then.
func (cc *congestion) restart() {
	cc.cwnd = min(cc.cwnd, cc.initialWindow())
}

// onAck handles an ACK for new data. It returns true if the first segment
// after ack is lost too.
func (cc *congestion) onAck(ack uint32, acked, before, inFlight int) (resend bool) {
	if cc.recovering {
		if seqLT(ack, cc.recover) {
			cc.cwnd = max(cc.cwnd-acked, cc.mss)
			if acked >= cc.mss {
				cc.cwnd += cc.mss
			}
			return true
		}
		cc.recovering = false
		cc.dupAcks = 0
		cc.cwnd = min(cc.ssthresh, max(inFlight, cc.mss)+cc.mss)
		return false
	}
	cc.dupAcks = 0
	if before < cc.cwnd/2 {
		return false // the application is the limit, not cwnd
	}
	if cc.cwnd < cc.ssthresh {
		cc.cwnd += min(acked, 2*cc.mss)
		return false
	}
	cc.acked += acked
	if cc.acked >= cc.cwnd {
		cc.acked -= cc.cwnd
		cc.cwnd += cc.mss
	}
	return false
}

// onDupAck returns true on the third duplicate.
func (cc *congestion) onDupAck(una, sndMax uint32) (resend bool) {
	cc.dupAcks++
	if cc.recovering {
		cc.cwnd += cc.mss // a segment has left the network
		return false
	}
	// ACKs below recover are echoes of an earlier loss.
	if cc.dupAcks != 3 || seqLT(una, cc.recover) {
		return false
	}
	cc.ssthresh = max(int(sndMax-una)/2, 2*cc.mss)
	cc.cwnd = cc.ssthresh + 3*cc.mss
	cc.recovering = true
	cc.recover = sndMax
	cc.acked = 0
	return true
}

func (cc *congestion) onTimeout(inFlight int, sndMax uint32, first bool) {
	if first {
		cc.ssthresh = max(inFlight/2, 2*cc.mss)
	}
	cc.cwnd = cc.mss
	cc.acked = 0
	cc.dupAcks = 0
	cc.recovering = false
	cc.recover = sndMax
}
