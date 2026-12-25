package tunstack

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/i-redspector/tunstack/internal/netsim"
	"github.com/i-redspector/tunstack/wire"
)

var (
	addrA = netip.MustParseAddr("10.0.0.1")
	addrB = netip.MustParseAddr("10.0.0.2")
)

// twoStacks connects two stacks over a simulated network. Tests that use it
// run in a synctest bubble, where time is virtual.
func twoStacks(t *testing.T, cfg netsim.Config) (a, b *Stack) {
	t.Helper()
	la, lb := netsim.Pipe(cfg)
	a, err := New(la, addrA)
	if err != nil {
		t.Fatal(err)
	}
	b, err = New(lb, addrB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Close()
		b.Close()
	})
	return a, b
}

func randomBytes(n int) []byte {
	r := rand.NewChaCha8([32]byte{1})
	b := make([]byte, n)
	r.Read(b)
	return b
}

func TestPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := twoStacks(t, netsim.Config{Delay: 15 * time.Millisecond})
		rtt, err := a.Ping(t.Context(), addrB)
		if err != nil || rtt != 30*time.Millisecond {
			t.Fatalf("got %v, %v, want 30ms", rtt, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := a.Ping(ctx, netip.MustParseAddr("10.0.0.99")); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("nobody there: got %v", err)
		}
	})
}

func TestUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := twoStacks(t, netsim.Config{Delay: time.Millisecond, Jitter: 5 * time.Millisecond})
		server, err := b.ListenUDP(53)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.ListenUDP(53); !errors.Is(err, syscall.EADDRINUSE) {
			t.Errorf("second listen: got %v", err)
		}
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := server.ReadFrom(buf)
				if err != nil {
					return
				}
				server.WriteTo(buf[:n], from)
			}
		}()
		c, err := a.DialContext(t.Context(), "udp", "10.0.0.2:53")
		if err != nil {
			t.Fatal(err)
		}
		// Everything over 1472 bytes goes out in fragments, and the jitter
		// mixes them up.
		buf := make([]byte, 65535)
		for _, size := range []int{0, 1, 1472, 1473, 9000, 65507} {
			msg := randomBytes(size)
			if _, err := c.Write(msg); err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			n, err := c.Read(buf)
			if err != nil || !bytes.Equal(buf[:n], msg) {
				t.Errorf("size %d: got %d bytes, %v", size, n, err)
			}
		}
		if _, err := c.Write(make([]byte, 65508)); !errors.Is(err, syscall.EMSGSIZE) {
			t.Errorf("too big: got %v", err)
		}
	})
}

func TestUDPPortUnreachable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := twoStacks(t, netsim.Config{})
		c, err := a.DialUDP(netip.AddrPortFrom(addrB, 9))
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("anyone?"))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("got %v, want ECONNREFUSED", err)
		}
	})
}

func TestUDPDeadlineAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := twoStacks(t, netsim.Config{})
		c, err := a.ListenUDP(0)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		c.SetReadDeadline(start.Add(3 * time.Second))
		_, _, err = c.ReadFrom(make([]byte, 1))
		var ne net.Error
		if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("got %v", err)
		}
		if d := time.Since(start); d != 3*time.Second {
			t.Errorf("woke up after %v", d)
		}
		c.SetReadDeadline(time.Time{})
		time.AfterFunc(time.Second, func() { c.Close() })
		if _, _, err := c.ReadFrom(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("got %v", err)
		}
	})
}

func TestReassembly(t *testing.T) {
	now := time.Now()
	payload := randomBytes(100)
	frag := func(id uint16, from, to int) (wire.IPv4, []byte) {
		return wire.IPv4{ID: id, Src: addrA, Dst: addrB, Proto: 17, FragOffset: from, MoreFrags: to < 100}, payload[from:to]
	}
	add := func(r *reassembler, id uint16, from, to int) []byte {
		h, b := frag(id, from, to)
		return r.add(h, b, now)
	}

	var r reassembler
	add(&r, 1, 80, 100)
	add(&r, 2, 0, 40)
	add(&r, 1, 0, 40)
	add(&r, 1, 0, 40) // duplicate
	if got := add(&r, 1, 40, 80); !bytes.Equal(got, payload) {
		t.Fatalf("got %d bytes", len(got))
	}
	if len(r.m) != 1 || r.bytes != 40 {
		t.Errorf("%d datagrams and %d bytes left, want 1 and 40", len(r.m), r.bytes)
	}

	// Overlaps poison the whole datagram.
	if add(&r, 2, 32, 80); add(&r, 2, 40, 80) != nil || add(&r, 2, 80, 100) != nil || r.bytes != 0 {
		t.Errorf("overlap accepted")
	}

	// Unfinished datagrams go away after 30 seconds.
	add(&r, 3, 0, 40)
	now = now.Add(31 * time.Second)
	add(&r, 4, 0, 40)
	if len(r.m) != 1 || r.bytes != 40 {
		t.Errorf("%d datagrams and %d bytes left, want 1 and 40", len(r.m), r.bytes)
	}

	// Data past the end, whichever comes first.
	r = reassembler{}
	h, _ := frag(5, 0, 40)
	h.MoreFrags = false
	r.add(h, payload[:40], now)
	add(&r, 6, 80, 100)
	if add(&r, 6, 0, 40); r.bytes != 60 {
		t.Errorf("%d bytes held, want 60", r.bytes)
	}
}
