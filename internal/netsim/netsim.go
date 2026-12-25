// Package netsim is a bad network for tests. It loses, delays, duplicates and
// reorders packets.
package netsim

import (
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"
)

// Link is the same as tunstack.Link.
type Link interface {
	ReadPacket(b []byte) (int, error)
	WritePacket(b []byte) error
	MTU() int
	Close() error
}

type Config struct {
	MTU       int           // 1500 if 0
	Delay     time.Duration // one way
	Jitter    time.Duration // extra random delay; reorders packets
	Loss      float64       // chance to lose a packet, 0 to 1
	Duplicate float64
	Rate      int           // bits per second, 0 for no limit
	Queue     time.Duration // longest wait for a slot when Rate is set
	Seed      uint64

	// Drop, if set, is asked about every packet. from is 0 or 1, the end that
	// sent it.
	Drop func(from int, pkt []byte) bool
}

// End is one end of a simulated link.
type End struct {
	mtu  int
	out  *direction
	in   *direction
	once *sync.Once
}

// Pipe returns the two ends of a link.
func Pipe(cfg Config) (*End, *End) {
	if cfg.MTU == 0 {
		cfg.MTU = 1500
	}
	done := make(chan struct{})
	var dirs [2]*direction
	for i := range dirs {
		dirs[i] = &direction{
			cfg:   cfg,
			from:  i,
			done:  done,
			ready: make(chan []byte, 8192),
			rand:  rand.New(rand.NewPCG(cfg.Seed, uint64(i))),
		}
	}
	once := new(sync.Once)
	return &End{cfg.MTU, dirs[0], dirs[1], once}, &End{cfg.MTU, dirs[1], dirs[0], once}
}

func (e *End) MTU() int { return e.mtu }

func (e *End) ReadPacket(b []byte) (int, error) {
	select {
	case p := <-e.in.ready:
		return copy(b, p), nil
	case <-e.in.done:
		return 0, net.ErrClosed
	}
}

func (e *End) WritePacket(b []byte) error {
	select {
	case <-e.out.done:
		return net.ErrClosed
	default:
	}
	e.out.send(b)
	return nil
}

// Close closes both ends.
func (e *End) Close() error {
	e.once.Do(func() { close(e.in.done) })
	return nil
}

type arrival struct {
	at  time.Time
	pkt []byte
}

type direction struct {
	cfg   Config
	from  int
	done  chan struct{}
	ready chan []byte

	mu       sync.Mutex
	rand     *rand.Rand
	free     time.Time // when the last queued packet has been sent
	arrivals []arrival // sorted by time
	timer    *time.Timer
}

func (d *direction) send(b []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg.Drop != nil && d.cfg.Drop(d.from, b) {
		return
	}
	now := time.Now()
	at := now
	if d.cfg.Rate > 0 {
		if d.free.Before(now) {
			d.free = now
		}
		if d.free.Sub(now) > d.cfg.Queue {
			return
		}
		d.free = d.free.Add(time.Duration(len(b)) * 8 * time.Second / time.Duration(d.cfg.Rate))
		at = d.free
	}
	if d.rand.Float64() < d.cfg.Loss {
		return
	}
	copies := 1
	if d.rand.Float64() < d.cfg.Duplicate {
		copies = 2
	}
	for range copies {
		t := at.Add(d.cfg.Delay)
		if d.cfg.Jitter > 0 {
			t = t.Add(time.Duration(d.rand.Int64N(int64(d.cfg.Jitter))))
		}
		if !t.After(now) && len(d.arrivals) == 0 {
			d.deliver(slices.Clone(b))
			continue
		}
		i := len(d.arrivals)
		for i > 0 && d.arrivals[i-1].at.After(t) {
			i--
		}
		d.arrivals = slices.Insert(d.arrivals, i, arrival{t, slices.Clone(b)})
		if i == 0 {
			d.wait()
		}
	}
}

func (d *direction) deliver(pkt []byte) {
	select {
	case d.ready <- pkt:
	default: // receiver is too slow
	}
}

func (d *direction) wait() {
	delay := time.Until(d.arrivals[0].at)
	if d.timer == nil {
		d.timer = time.AfterFunc(delay, d.due)
	} else {
		d.timer.Reset(delay)
	}
}

func (d *direction) due() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for len(d.arrivals) > 0 && !d.arrivals[0].at.After(now) {
		d.deliver(d.arrivals[0].pkt)
		d.arrivals = slices.Delete(d.arrivals, 0, 1)
	}
	if len(d.arrivals) > 0 {
		d.wait()
	}
}

type wrapped struct {
	*End
	real Link
}

// Wrap puts a simulated link in front of a real one.
func Wrap(real Link, cfg Config) Link {
	cfg.MTU = real.MTU()
	near, far := Pipe(cfg)
	pump := func(dst, src Link) {
		buf := make([]byte, 65535)
		for {
			n, err := src.ReadPacket(buf)
			if err != nil {
				return
			}
			dst.WritePacket(buf[:n])
		}
	}
	go pump(far, real)
	go pump(real, far)
	return &wrapped{near, real}
}

func (w *wrapped) Close() error {
	w.End.Close()
	return w.real.Close()
}
