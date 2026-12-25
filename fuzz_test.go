package tunstack

import (
	"fmt"
	"io"
	"net/netip"
	"testing"

	"github.com/i-redspector/tunstack/wire"
)

// sink is a link that goes nowhere.
type sink struct{ done chan struct{} }

func (l sink) ReadPacket([]byte) (int, error) { <-l.done; return 0, io.EOF }
func (l sink) WritePacket([]byte) error       { return nil }
func (l sink) MTU() int                       { return 1500 }
func (l sink) Close() error                   { close(l.done); return nil }

// FuzzConn plays random segments, timeouts and calls against a connection and
// checks that its numbers stay consistent. The byte at sequence number n is
// always byte(n), so the test can tell whether the data it reads is right.
func FuzzConn(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	// Both kinds of recovery, then a timeout.
	loss := []byte{1, 255, 1, 255, 5, 20, 5, 30, 5, 40, 5, 50, 5, 60, 0, 20, 30, 255, 0, 0, 3, 5, 50, 5, 60, 3}
	f.Add(append([]byte{0}, loss...))
	f.Add(append([]byte{1}, loss...))
	f.Add([]byte("\x06\x10\x00\x10\x00\x01\x00\x00\x00\x00\x02\x00\x01\x00\x00\x00\x03"))
	f.Fuzz(func(t *testing.T, script []byte) {
		if len(script) == 0 || len(script) > 2000 {
			return
		}
		s, err := New(sink{make(chan struct{})}, addrB)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.noSack = script[0]&1 != 0
		script = script[1:]
		l, _ := s.ListenTCP(80)
		id := connID{80, netip.AddrPortFrom(addrA, 5000)}
		const iss = 1<<32 - 3000
		l.input(id, &wire.TCP{Seq: iss, Flags: wire.SYN, Window: 5000, MSS: 500, SackOK: true, HasWScale: true, WndScale: 2})
		c := s.conns[id]
		c.input(&wire.TCP{Seq: iss + 1, Ack: c.iss + 1, Flags: wire.ACK, Window: 5000}, nil)

		next := func() uint32 {
			if len(script) == 0 {
				return 0
			}
			b := script[0]
			script = script[1:]
			return uint32(b)
		}
		readAt := uint32(iss + 1)
		buf := make([]byte, 4000)
		for len(script) > 0 && c.state != Closed {
			switch op := next(); op % 8 {
			default:
				h := wire.TCP{
					Seq:    c.rcvNxt + (next()-20)*100,
					Ack:    c.sndUna + (next()-20)*100,
					Flags:  wire.ACK,
					Window: uint16(next() * 8),
				}
				if op&0x18 == 0x18 {
					h.Ack = c.sndMax
				}
				x := next()
				if x&0xf0 == 0xf0 {
					h.Flags = wire.Flags(next())
				}
				if x&0x0f == 0x0f {
					h.NumSacks = 2
					for i := range 2 {
						h.Sacks[i].Start = c.sndUna + next()*50
						h.Sacks[i].End = h.Sacks[i].Start + next()*50
					}
				}
				data := make([]byte, next()*5)
				for i := range data {
					data[i] = byte(h.Seq + uint32(i))
				}
				c.input(&h, data)
			case 1:
				if c.sndBuf.n < 100_000 { // or it would block
					c.Write(buf[:next()*15])
				}
			case 2:
				if c.rcvBuf.n > 0 {
					n, _ := c.Read(buf[:1+next()*15])
					for i, b := range buf[:n] {
						if b != byte(readAt+uint32(i)) {
							t.Fatalf("wrong byte at %d", i)
						}
					}
					readAt += uint32(n)
				}
			case 3:
				for _, tm := range []*connTimer{&c.rexmt, &c.persist, &c.delack} {
					if tm.armed() {
						c.mu.Lock()
						tm.stop()
						tm.f()
						c.mu.Unlock()
						break
					}
				}
			case 5: // a duplicate ACK, as after a loss
				h := wire.TCP{Seq: c.rcvNxt, Ack: c.sndUna, Flags: wire.ACK, Window: uint16(c.sndWnd >> c.sndShift), NumSacks: 1}
				h.Sacks[0].Start = c.sndUna + next()*50
				h.Sacks[0].End = h.Sacks[0].Start + 500
				c.input(&h, nil)
			case 4:
				if next() < 20 {
					c.CloseWrite()
				}
			}
			c.mu.Lock()
			problem := check(c)
			c.mu.Unlock()
			if problem != "" {
				t.Fatal(problem)
			}
		}
	})
}

// check returns what is wrong with c, if anything.
func check(c *Conn) string {
	if c.state == Closed {
		return ""
	}
	bad := func(what string) string {
		return fmt.Sprintf("%s: state %v, una %d, nxt %d, max %d, end %d, blocks %v, highRxt %d, cwnd %d, buffered %d",
			what, c.state, c.sndUna, c.sndNxt, c.sndMax, c.sendEnd(), c.board.blocks, c.board.highRxt, c.cc.cwnd, c.rcvBuf.n)
	}
	if seqLT(c.sndNxt, c.sndUna) || seqLT(c.sndMax, c.sndNxt) || seqLT(c.sendEnd(), c.sndMax) {
		return bad("send numbers out of order")
	}
	last := c.sndUna
	for _, b := range c.board.blocks {
		if !seqLT(last, b.Start) || !seqLT(b.Start, b.End) || seqLT(c.sndMax, b.End) {
			return bad("broken scoreboard")
		}
		last = b.End
	}
	if n := c.inFlight(); n < 0 || n > int(c.sndNxt-c.sndUna) {
		return bad("wrong amount in flight")
	}
	if c.cc.cwnd < c.cc.mss {
		return bad("cwnd below one segment")
	}
	if c.rcvBuf.n > rcvBufSize || seqLT(c.rcvAdv, c.rcvNxt) || c.held.bytes > rcvBufSize {
		return bad("too much buffered")
	}
	if len(c.held.segs) > 0 && !seqLT(c.rcvNxt, c.held.segs[0].seq) {
		return bad("held data that is due")
	}
	if c.sndNxt != c.sndUna && !c.rexmt.armed() {
		return bad("data in flight and no timer")
	}
	if c.sndNxt == c.sndUna && c.sndNxt != c.sendEnd() && !c.finAcked && !c.persist.armed() {
		return bad("data waiting and no timer")
	}
	return ""
}
