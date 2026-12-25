package tunstack

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/i-redspector/tunstack/internal/netsim"
	"github.com/i-redspector/tunstack/wire"
)

// peer is the other host, played by the test one segment at a time. Sequence
// numbers are relative to the two initial ones, so data starts at 1.
type peer struct {
	t    *testing.T
	s    *Stack
	link *netsim.End
	port uint16
	iss  uint32 // ours
	irs  uint32 // the stack's
}

type segment struct {
	at   time.Time
	h    wire.TCP
	data []byte
}

const (
	peerMSS    = 1000
	peerWindow = 60000
)

func newPeer(t *testing.T) *peer {
	stackEnd, peerEnd := netsim.Pipe(netsim.Config{})
	s, err := New(stackEnd, addrB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &peer{t: t, s: s, link: peerEnd, port: 80, iss: 0xffffff00} // wraps soon
}

func (p *peer) send(h wire.TCP, data []byte) {
	h.SrcPort, h.DstPort = 5000, p.port
	h.Seq += p.iss
	if h.Flags&wire.ACK != 0 {
		h.Ack += p.irs
	}
	hlen := wire.IPv4HeaderLen + h.Len()
	pkt := append(make([]byte, hlen), data...)
	h.Put(pkt[wire.IPv4HeaderLen:], addrA, addrB)
	ip := wire.IPv4{TTL: 64, Proto: wire.ProtoTCP, Src: addrA, Dst: addrB}
	ip.Put(pkt, len(pkt)-wire.IPv4HeaderLen)
	p.link.WritePacket(pkt)
}

// ack sends an ACK for everything below n, with an open window.
func (p *peer) ack(seq, n uint32, data []byte) {
	p.send(wire.TCP{Seq: seq, Ack: n, Flags: wire.ACK, Window: peerWindow}, data)
}

// recv waits for the next segment.
func (p *peer) recv() segment {
	p.t.Helper()
	got := make(chan segment, 1)
	go func() {
		buf := make([]byte, 2000)
		n, err := p.link.ReadPacket(buf)
		if err != nil {
			return
		}
		ip, b, err := wire.ParseIPv4(buf[:n])
		if err != nil {
			return
		}
		h, data, err := wire.ParseTCP(ip.Src, ip.Dst, b)
		if err != nil {
			return
		}
		if h.Flags&wire.SYN != 0 {
			p.irs = h.Seq
		}
		h.Seq -= p.irs
		h.Ack -= p.iss
		for i := range h.NumSacks {
			h.Sacks[i].Start -= p.iss
			h.Sacks[i].End -= p.iss
		}
		got <- segment{time.Now(), h, data}
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(5 * time.Minute):
		p.t.Fatal("no segment came")
		panic("unreachable")
	}
}

func (p *peer) expect(flags wire.Flags, seq, ack uint32, n int) segment {
	p.t.Helper()
	s := p.recv()
	if s.h.Flags&^wire.PSH != flags || s.h.Seq != seq || s.h.Ack != ack || len(s.data) != n {
		p.t.Fatalf("got %v seq %d ack %d with %d bytes,\nwant %v seq %d ack %d with %d bytes",
			s.h.Flags, s.h.Seq, s.h.Ack, len(s.data), flags, seq, ack, n)
	}
	return s
}

// quiet checks that nothing is on its way to us. A ping makes sure that there
// is something to read; its reply has to come first.
func (p *peer) quiet() {
	p.t.Helper()
	synctest.Wait()
	m := wire.ICMP{Type: wire.ICMPEchoRequest}
	ip := wire.IPv4{TTL: 1, Proto: wire.ProtoICMP, Src: addrA, Dst: addrB}
	pkt := m.Append(make([]byte, wire.IPv4HeaderLen), nil)
	ip.Put(pkt, wire.ICMPHeaderLen)
	p.link.WritePacket(pkt)
	n, err := p.link.ReadPacket(pkt)
	if err != nil {
		p.t.Fatal(err)
	}
	if h, _, err := wire.ParseIPv4(pkt[:n]); err != nil || h.Proto != wire.ProtoICMP {
		p.t.Fatalf("got a packet of protocol %d, want none", pkt[9])
	}
}

// accept opens a connection to a listener of the stack.
func (p *peer) accept(sack bool) *Conn {
	p.t.Helper()
	l, err := p.s.ListenTCP(p.port)
	if err != nil {
		p.t.Fatal(err)
	}
	p.send(wire.TCP{Flags: wire.SYN, Window: peerWindow, MSS: peerMSS, SackOK: sack}, nil)
	p.expect(wire.SYN|wire.ACK, 0, 1, 0)
	p.ack(1, 1, nil)
	c, err := l.AcceptTCP()
	if err != nil {
		p.t.Fatal(err)
	}
	return c
}

func (p *peer) wantState(c *Conn, want State) {
	p.t.Helper()
	synctest.Wait()
	if got := c.Info().State; got != want {
		p.t.Fatalf("state is %v, want %v", got, want)
	}
}

func scripted(name string, t *testing.T, f func(t *testing.T, p *peer)) {
	t.Run(name, func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { f(t, newPeer(t)) })
	})
}

func TestHandshake(t *testing.T) {
	scripted("lost SYN-ACK", t, func(t *testing.T, p *peer) {
		p.s.ListenTCP(p.port)
		p.send(wire.TCP{Flags: wire.SYN, Window: 1000, MSS: 1000}, nil)
		first := p.expect(wire.SYN|wire.ACK, 0, 1, 0)
		for _, after := range []time.Duration{1, 3, 7, 15, 31} {
			s := p.expect(wire.SYN|wire.ACK, 0, 1, 0)
			if d := s.at.Sub(first.at); d != after*time.Second {
				t.Errorf("sent again after %v, want %vs", d, int(after))
			}
		}
		time.Sleep(time.Minute)
		if len(p.s.Conns()) != 0 {
			t.Error("half-open connection was not dropped")
		}
	})
	scripted("SYN again", t, func(t *testing.T, p *peer) {
		p.s.ListenTCP(p.port)
		syn := wire.TCP{Flags: wire.SYN, Window: 1000, MSS: 1000}
		p.send(syn, nil)
		a := p.expect(wire.SYN|wire.ACK, 0, 1, 0)
		p.send(syn, nil)
		b := p.expect(wire.SYN|wire.ACK, 0, 1, 0)
		if !a.at.Equal(b.at) {
			t.Errorf("answered after %v", b.at.Sub(a.at))
		}
	})
	scripted("wrong ACK", t, func(t *testing.T, p *peer) {
		p.s.ListenTCP(p.port)
		p.send(wire.TCP{Flags: wire.SYN, Window: 1000}, nil)
		p.expect(wire.SYN|wire.ACK, 0, 1, 0)
		p.ack(1, 100, nil)
		if s := p.recv(); s.h.Flags != wire.RST || s.h.Seq != 100 {
			t.Errorf("got %+v, want RST with seq 100", s.h)
		}
	})
	scripted("both open", t, func(t *testing.T, p *peer) {
		done := make(chan error)
		go func() {
			_, err := p.s.DialContext(t.Context(), "tcp", "10.0.0.1:5000")
			done <- err
		}()
		syn := p.recv()
		if syn.h.Flags != wire.SYN {
			t.Fatalf("got %v", syn.h.Flags)
		}
		p.port = syn.h.SrcPort
		p.send(wire.TCP{Flags: wire.SYN, Window: 1000}, nil)
		p.expect(wire.SYN|wire.ACK, 0, 1, 0)
		p.ack(1, 1, nil)
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	scripted("closed port", t, func(t *testing.T, p *peer) {
		p.send(wire.TCP{Flags: wire.SYN, Window: 1000}, nil)
		if s := p.recv(); s.h.Flags != wire.RST|wire.ACK || s.h.Ack != 1 {
			t.Errorf("got %+v, want RST|ACK for 1", s.h)
		}
	})
}

func TestReceiver(t *testing.T) {
	data := randomBytes(5000)
	scripted("delayed ACK", t, func(t *testing.T, p *peer) {
		p.accept(false)
		start := time.Now()
		p.ack(1, 1, data[:100])
		if s := p.expect(wire.ACK, 1, 101, 0); s.at.Sub(start) != delayedAckTime {
			t.Errorf("ACK after %v", s.at.Sub(start))
		}
		// Two full segments get an ACK at once.
		start = time.Now()
		p.ack(101, 1, data[:1460])
		p.ack(1561, 1, data[:1460])
		if s := p.expect(wire.ACK, 1, 3021, 0); !s.at.Equal(start) {
			t.Errorf("ACK after %v", s.at.Sub(start))
		}
	})
	scripted("gaps", t, func(t *testing.T, p *peer) {
		c := p.accept(true)
		at := func(from, to uint32) { p.ack(from, 1, data[from-1:to-1]) }
		sacks := func(s segment, want ...wire.SackBlock) {
			t.Helper()
			if got := s.h.Sacks[:s.h.NumSacks]; !slices.Equal(got, want) {
				t.Errorf("SACK blocks %v, want %v", got, want)
			}
		}
		at(1001, 2001)
		sacks(p.expect(wire.ACK, 1, 1, 0), wire.SackBlock{Start: 1001, End: 2001})
		at(3001, 4001)
		sacks(p.expect(wire.ACK, 1, 1, 0), wire.SackBlock{Start: 3001, End: 4001}, wire.SackBlock{Start: 1001, End: 2001})
		at(1501, 2501) // overlaps
		sacks(p.expect(wire.ACK, 1, 1, 0), wire.SackBlock{Start: 1001, End: 2501}, wire.SackBlock{Start: 3001, End: 4001})
		at(1, 1201) // fills the first gap and more
		sacks(p.expect(wire.ACK, 1, 2501, 0), wire.SackBlock{Start: 3001, End: 4001})
		at(2001, 3001)
		sacks(p.expect(wire.ACK, 1, 4001, 0))
		got := make([]byte, 4000)
		if _, err := io.ReadFull(c, got); err != nil || !slices.Equal(got, data[:4000]) {
			t.Errorf("wrong data, %v", err)
		}
	})
	scripted("FIN before data", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		p.send(wire.TCP{Seq: 101, Ack: 1, Flags: wire.ACK | wire.FIN, Window: peerWindow}, nil)
		p.expect(wire.ACK, 1, 1, 0)
		p.wantState(c, Established)
		p.ack(1, 1, data[:100])
		p.expect(wire.ACK, 1, 102, 0)
		p.wantState(c, CloseWait)
		if got, err := io.ReadAll(c); err != nil || !slices.Equal(got, data[:100]) {
			t.Errorf("got %d bytes, %v", len(got), err)
		}
	})
}

func TestSender(t *testing.T) {
	data := randomBytes(20000)
	scripted("fast retransmit", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		go c.Write(data)
		for i := range uint32(10) { // the initial window
			p.expect(wire.ACK, 1+i*1000, 1, 1000)
		}
		p.quiet()
		start := time.Now()
		p.ack(1, 1001, nil)
		p.expect(wire.ACK, 10001, 1, 1000)
		p.expect(wire.ACK, 11001, 1, 1000)
		// The segment at 1001 is lost. The first two duplicates let new data
		// out, the third brings the lost segment.
		p.ack(1, 1001, nil)
		p.expect(wire.ACK, 12001, 1, 1000)
		p.ack(1, 1001, nil)
		p.expect(wire.ACK, 13001, 1, 1000)
		p.ack(1, 1001, nil)
		if s := p.expect(wire.ACK, 1001, 1, 1000); s.at.Sub(start) > 10*time.Millisecond {
			t.Errorf("sent again after %v", s.at.Sub(start))
		}
		if i := c.Info(); i.Ssthresh != 6500 || i.Retransmits != 1 {
			t.Errorf("ssthresh %d, %d sent again, want 6500 and 1", i.Ssthresh, i.Retransmits)
		}
	})
	scripted("SACK recovery", t, func(t *testing.T, p *peer) {
		c := p.accept(true)
		go c.Write(data[:10000])
		for i := range uint32(10) {
			p.expect(wire.ACK, 1+i*1000, 1, 1000)
		}
		// 1, 3001 and 4001 are lost. One ACK tells.
		h := wire.TCP{Seq: 1, Ack: 1, Flags: wire.ACK, Window: peerWindow, NumSacks: 2}
		h.Sacks[0] = wire.SackBlock{Start: p.irs + 5001, End: p.irs + 10001}
		h.Sacks[1] = wire.SackBlock{Start: p.irs + 1001, End: p.irs + 3001}
		p.send(h, nil)
		p.expect(wire.ACK, 1, 1, 1000)
		p.expect(wire.ACK, 3001, 1, 1000)
		p.expect(wire.ACK, 4001, 1, 1000)
		p.quiet()
		p.ack(1, 10001, nil)
		if i := c.Info(); i.Retransmits != 3 {
			t.Errorf("%d segments sent again, want 3", i.Retransmits)
		}
	})
	scripted("timeout", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		c.Write(data[:100])
		last := p.expect(wire.ACK, 1, 1, 100).at
		for want := minRTO; want < 10*time.Second; want *= 2 {
			s := p.expect(wire.ACK, 1, 1, 100)
			if d := s.at.Sub(last); d != want {
				t.Errorf("sent again after %v, want %v", d, want)
			}
			last = s.at
		}
		// In the end it gives up.
		for {
			if s := p.recv(); s.h.Flags&wire.RST != 0 {
				break
			}
		}
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ETIMEDOUT) {
			t.Errorf("got %v, want ETIMEDOUT", err)
		}
	})
	scripted("closed window", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		p.send(wire.TCP{Seq: 1, Ack: 1, Flags: wire.ACK, Window: 0}, nil)
		synctest.Wait()
		last := time.Now()
		c.Write(data[:100])
		for want := minRTO; want <= maxRTO; want *= 2 {
			s := p.expect(wire.ACK, 0, 1, 0)
			if d := s.at.Sub(last); d != want {
				t.Errorf("probe after %v, want %v", d, want)
			}
			last = s.at
			p.send(wire.TCP{Seq: 1, Ack: 1, Flags: wire.ACK, Window: 0}, nil)
		}
		p.ack(1, 1, nil)
		p.expect(wire.ACK, 1, 1, 100)
	})
}

func TestForgedSegments(t *testing.T) {
	scripted("reset", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		p.send(wire.TCP{Seq: 100, Flags: wire.RST}, nil)
		p.expect(wire.ACK, 1, 1, 0) // challenge
		p.wantState(c, Established)
		p.send(wire.TCP{Seq: 200000, Flags: wire.RST}, nil)
		p.quiet()
		p.wantState(c, Established)
		p.send(wire.TCP{Seq: 1, Flags: wire.RST}, nil)
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("got %v", err)
		}
	})
	scripted("SYN", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		for range 10 {
			p.send(wire.TCP{Seq: 50, Flags: wire.SYN}, nil)
		}
		for range 5 { // the limit
			p.expect(wire.ACK, 1, 1, 0)
		}
		p.quiet()
		p.wantState(c, Established)
	})
	scripted("ACK for the future", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		p.ack(1, 5000, []byte("evil"))
		p.expect(wire.ACK, 1, 1, 0)
		c.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := c.Read(make([]byte, 9)); err == nil {
			t.Errorf("read %d bytes of forged data", n)
		}
	})
}

func TestCloseStates(t *testing.T) {
	fin := wire.TCP{Seq: 1, Ack: 1, Flags: wire.FIN | wire.ACK, Window: peerWindow}
	scripted("we close first", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		c.CloseWrite()
		p.expect(wire.FIN|wire.ACK, 1, 1, 0)
		p.wantState(c, FinWait1)
		p.ack(1, 2, nil)
		p.wantState(c, FinWait2)
		p.ack(1, 2, []byte("more")) // still allowed
		fin := wire.TCP{Seq: 5, Ack: 2, Flags: wire.FIN | wire.ACK, Window: peerWindow}
		p.send(fin, nil)
		p.expect(wire.ACK, 2, 6, 0)
		p.wantState(c, TimeWait)
		time.Sleep(30 * time.Second)
		p.send(fin, nil) // our ACK got lost, so the 60 seconds start again
		p.expect(wire.ACK, 2, 6, 0)
		time.Sleep(59 * time.Second)
		p.wantState(c, TimeWait)
		time.Sleep(time.Second)
		p.wantState(c, Closed)
		if got, err := io.ReadAll(c); err != nil || string(got) != "more" {
			t.Errorf("got %q, %v", got, err)
		}
	})
	scripted("peer closes first", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		p.send(fin, nil)
		p.expect(wire.ACK, 1, 2, 0)
		p.wantState(c, CloseWait)
		c.Write([]byte("bye"))
		p.expect(wire.ACK, 1, 2, 3)
		c.Close()
		p.expect(wire.FIN|wire.ACK, 4, 2, 0)
		p.wantState(c, LastAck)
		p.ack(2, 5, nil)
		p.wantState(c, Closed)
	})
	scripted("both close", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		c.Close()
		p.expect(wire.FIN|wire.ACK, 1, 1, 0)
		p.send(fin, nil)
		p.expect(wire.ACK, 2, 2, 0)
		p.wantState(c, Closing)
		p.ack(2, 2, nil)
		p.wantState(c, TimeWait)
	})
	scripted("peer never closes", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		c.Close()
		p.expect(wire.FIN|wire.ACK, 1, 1, 0)
		p.ack(1, 2, nil)
		p.wantState(c, FinWait2)
		time.Sleep(finWait2Timeout)
		p.wantState(c, Closed)
	})
	scripted("data after Close", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		c.Close()
		p.expect(wire.FIN|wire.ACK, 1, 1, 0)
		p.ack(1, 2, []byte("nobody reads this"))
		if s := p.recv(); s.h.Flags&wire.RST == 0 {
			t.Errorf("got %v, want RST", s.h.Flags)
		}
		p.wantState(c, Closed)
	})
	scripted("new SYN in TIME-WAIT", t, func(t *testing.T, p *peer) {
		c := p.accept(false)
		c.Close()
		p.expect(wire.FIN|wire.ACK, 1, 1, 0)
		p.send(wire.TCP{Seq: 1, Ack: 2, Flags: wire.FIN | wire.ACK, Window: peerWindow}, nil)
		p.expect(wire.ACK, 2, 2, 0)
		p.wantState(c, TimeWait)
		p.iss += 100000
		p.send(wire.TCP{Flags: wire.SYN, Window: peerWindow}, nil)
		p.expect(wire.SYN|wire.ACK, 0, 1, 0)
	})
}

// Our own numbers wrap in the middle of a transfer.
func TestSequenceWrap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := twoStacks(t, netsim.Config{Delay: time.Millisecond, Loss: 0.02})
		l, _ := b.ListenTCP(80)
		id := connID{port: ephemeralFirst, remote: netip.AddrPortFrom(addrB, 80)}
		for i := 0; ; i++ {
			a.secret[0], a.secret[1], a.secret[2] = byte(i), byte(i>>8), byte(i>>16)
			if a.initialSeq(id) > 1<<32-100_000 {
				break
			}
		}
		a.nextPort = 0
		ca, err := a.DialTCP(t.Context(), id.remote)
		if err != nil {
			t.Fatal(err)
		}
		cb, _ := l.AcceptTCP()
		if ca.iss < 1<<32-100_000 {
			t.Fatalf("initial number is %d", ca.iss)
		}
		transfer(t, ca, cb, randomBytes(500_000))
	})
}
