package tunstack

import "time"

const (
	initialRTO = time.Second     // RFC 6298 section 2.1
	synLostRTO = 3 * time.Second // RFC 6298 section 5.7
	maxRTO     = 60 * time.Second

	// RFC 6298 says one second, but like Linux we go lower: the delayed ACKs
	// that the rule allows for take 40 ms on most systems, not 500.
	minRTO = 200 * time.Millisecond

	delayedAckTime  = 40 * time.Millisecond
	timeWaitTimeout = 60 * time.Second // two segment lifetimes of 30 s
	finWait2Timeout = 60 * time.Second

	maxSynRetries = 5
	maxRetries    = 12
)

func backoff(d time.Duration, doublings int) time.Duration {
	for range doublings {
		d = min(2*d, maxRTO)
	}
	return d
}

// connTimer runs f with the lock of its connection held.
type connTimer struct {
	c  *Conn
	f  func()
	t  *time.Timer
	at time.Time // zero when not armed
}

func (t *connTimer) armed() bool { return !t.at.IsZero() }

func (t *connTimer) arm(d time.Duration) {
	t.at = time.Now().Add(d)
	if t.t == nil {
		t.t = time.AfterFunc(d, t.fire)
	} else {
		t.t.Reset(d)
	}
}

func (t *connTimer) stop() {
	if t.armed() {
		t.at = time.Time{}
		t.t.Stop()
	}
}

func (t *connTimer) fire() {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	// The timer may have been stopped or moved while we waited for the lock.
	if !t.armed() || time.Now().Before(t.at) {
		return
	}
	t.at = time.Time{}
	t.f()
}

// rttEstimator computes the retransmission timeout (RFC 6298).
type rttEstimator struct {
	srtt, rttvar time.Duration
	rto          time.Duration
}

func (e *rttEstimator) sample(r time.Duration) {
	if e.srtt == 0 {
		e.srtt = r
		e.rttvar = r / 2
	} else {
		e.rttvar = (3*e.rttvar + (e.srtt - r).Abs()) / 4
		e.srtt = (7*e.srtt + r) / 8
	}
	e.rto = min(max(e.srtt+max(4*e.rttvar, time.Millisecond), minRTO), maxRTO)
}
