package tunstack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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

// connect returns both ends of a new connection from a to b.
func connect(t *testing.T, a, b *Stack) (ca, cb *Conn) {
	t.Helper()
	l, err := b.ListenTCP(0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ca, err = a.DialTCP(t.Context(), netip.AddrPortFrom(addrB, l.port))
	if err != nil {
		t.Fatal(err)
	}
	cb, err = l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	return ca, cb
}

// transfer sends data each way at once, closes, and checks what arrives.
func transfer(t *testing.T, ca, cb *Conn, data []byte) {
	t.Helper()
	errs := make(chan error)
	for _, c := range []*Conn{ca, cb} {
		go func() {
			_, err := c.Write(data)
			if err == nil {
				err = c.CloseWrite()
			}
			errs <- err
		}()
		go func() {
			got, err := io.ReadAll(c)
			if err == nil && !bytes.Equal(got, data) {
				err = fmt.Errorf("received %d bytes that differ from the %d sent", len(got), len(data))
			}
			errs <- err
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	ca.Close()
	cb.Close()
}

func TestTransfer(t *testing.T) {
	const ms = time.Millisecond
	for name, cfg := range map[string]netsim.Config{
		"perfect":     {},
		"delay":       {Delay: 50 * ms},
		"loss 1%":     {Delay: 10 * ms, Loss: 0.01},
		"loss 20%":    {Delay: 10 * ms, Loss: 0.20},
		"reorder":     {Delay: 10 * ms, Jitter: 10 * ms},
		"duplicate":   {Delay: 10 * ms, Duplicate: 0.3},
		"everything":  {Delay: 10 * ms, Jitter: 5 * ms, Loss: 0.05, Duplicate: 0.05},
		"small mtu":   {Delay: 1 * ms, MTU: 100, Loss: 0.01},
		"slow, queue": {Delay: 10 * ms, Rate: 5_000_000, Queue: 20 * ms},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range uint64(6) {
				synctest.Test(t, func(t *testing.T) {
					cfg.Seed = seed
					a, b := twoStacks(t, cfg)
					a.noSack = seed%2 == 1
					ca, cb := connect(t, a, b)
					transfer(t, ca, cb, randomBytes(500_000))
					time.Sleep(3 * time.Minute)
					if n := len(a.Conns()) + len(b.Conns()); n != 0 {
						t.Errorf("%d connections left over: %v %v", n, a.Conns(), b.Conns())
					}
				})
			}
		})
	}
}

// One flow over a 20 Mbit/s bottleneck should fill most of it. The queue holds
// a round trip's worth of data, so slow start runs into heavy loss.
func TestThroughput(t *testing.T) {
	t.Run("sack", func(t *testing.T) { testThroughput(t, false, 0.8) })
	t.Run("no sack", func(t *testing.T) { testThroughput(t, true, 0.5) })
}

func testThroughput(t *testing.T, noSack bool, want float64) {
	synctest.Test(t, func(t *testing.T) {
		const rate = 20_000_000
		a, b := twoStacks(t, netsim.Config{Delay: 20 * time.Millisecond, Rate: rate, Queue: 40 * time.Millisecond})
		a.noSack = noSack
		ca, cb := connect(t, a, b)
		data := randomBytes(20 << 20)
		start := time.Now()
		go func() {
			ca.Write(data)
			ca.Close()
		}()
		n, err := io.Copy(io.Discard, cb)
		if err != nil || int(n) != len(data) {
			t.Fatalf("got %d bytes, %v", n, err)
		}
		used := float64(n) * 8 / time.Since(start).Seconds() / rate
		t.Logf("used %.0f%% of the link", 100*used)
		if used < want {
			t.Errorf("used only %.0f%% of the link", 100*used)
		}
	})
}

func TestDialRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := twoStacks(t, netsim.Config{})
		_, err := a.DialTCP(t.Context(), netip.AddrPortFrom(addrB, 81))
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("got %v", err)
		}
		if _, err := a.DialTCP(t.Context(), netip.AddrPortFrom(addrA, 80)); !errors.Is(err, syscall.EHOSTUNREACH) {
			t.Errorf("own address: got %v", err)
		}
	})
}

func TestDialTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := twoStacks(t, netsim.Config{Loss: 1})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := a.DialTCP(ctx, netip.AddrPortFrom(addrB, 80))
		if ne, ok := errors.AsType[net.Error](err); !ok || !ne.Timeout() || time.Since(start) != 5*time.Second {
			t.Errorf("with deadline: got %v after %v", err, time.Since(start))
		}
		// Without one, six SYNs go out: after 0, 1, 3, 7, 15 and 31 s. The
		// last gets 32 s for its answer.
		start = time.Now()
		_, err = a.DialTCP(t.Context(), netip.AddrPortFrom(addrB, 80))
		if !errors.Is(err, syscall.ETIMEDOUT) || time.Since(start) != 63*time.Second {
			t.Errorf("without: got %v after %v", err, time.Since(start))
		}
		if len(a.Conns()) != 0 {
			t.Error("connections left over")
		}
	})
}

func TestReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := twoStacks(t, netsim.Config{})
		ca, cb := connect(t, a, b)
		ca.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := ca.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
		// The connection still works after a timeout.
		ca.SetReadDeadline(time.Time{})
		cb.Write([]byte("x"))
		if n, err := ca.Read(make([]byte, 9)); n != 1 || err != nil {
			t.Fatalf("got %d, %v", n, err)
		}
	})
}

// Nobody reads, so the sender must stop once both buffers are full, and go
// on when the reader wakes up.
func TestFlowControl(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := twoStacks(t, netsim.Config{Delay: time.Millisecond})
		ca, cb := connect(t, a, b)
		data := randomBytes(3 << 20)
		ca.SetWriteDeadline(time.Now().Add(10 * time.Minute))
		n, err := ca.Write(data)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
		// A blocked Write only wakes up when a quarter of the buffer is free.
		if limit := sndBufSize + rcvBufSize; n > limit || n < limit-sndBufSize/4-4096 {
			t.Errorf("wrote %d bytes, want nearly %d", n, limit)
		}
		if held := cb.rcvBuf.n; held > rcvBufSize {
			t.Errorf("receiver holds %d bytes", held)
		}
		ca.SetWriteDeadline(time.Time{})
		go func() {
			ca.Write(data[n:])
			ca.Close()
		}()
		got, err := io.ReadAll(cb)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("got %d of %d bytes, %v", len(got), len(data), err)
		}
	})
}

func TestCloseWithUnreadData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := twoStacks(t, netsim.Config{})
		ca, cb := connect(t, a, b)
		ca.Write([]byte("never read"))
		synctest.Wait()
		cb.Close()
		if _, err := ca.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("got %v, want ECONNRESET", err)
		}
		if _, err := ca.Write([]byte("x")); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("got %v, want ECONNRESET", err)
		}
	})
}

func TestStackClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := twoStacks(t, netsim.Config{Delay: time.Millisecond})
		ca, cb := connect(t, a, b)
		l, _ := b.ListenTCP(80)
		time.AfterFunc(time.Second, func() { b.Close() })
		if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("accept: %v", err)
		}
		if _, err := cb.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("read: %v", err)
		}
		ca.SetReadDeadline(time.Now().Add(time.Second))
		ca.Read(make([]byte, 1))
		if _, err := b.DialTCP(t.Context(), netip.AddrPortFrom(addrA, 1)); !errors.Is(err, errStackClosed) {
			t.Errorf("dial: %v", err)
		}
	})
}

// Routers that can't fragment drop big packets and say so.
func TestPathMTU(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var a *Stack
		tooBig := 0
		drop := func(from int, pkt []byte) bool {
			if from != 0 || len(pkt) <= 1000 {
				return false
			}
			tooBig++
			m := wire.ICMP{Type: wire.ICMPUnreachable, Code: wire.CodeFragNeeded, Rest: 1000}
			ip := wire.IPv4{TTL: 1, Proto: wire.ProtoICMP, Src: netip.MustParseAddr("10.9.9.9"), Dst: addrA}
			msg := m.Append(make([]byte, wire.IPv4HeaderLen), pkt[:28])
			ip.Put(msg, len(msg)-wire.IPv4HeaderLen)
			time.AfterFunc(time.Millisecond, func() { a.input(msg) })
			return true
		}
		var b *Stack
		a, b = twoStacks(t, netsim.Config{Delay: time.Millisecond, Drop: drop})
		ca, cb := connect(t, a, b)
		transferOneWay(t, ca, cb, randomBytes(100_000))
		if tooBig == 0 || tooBig > 10 {
			t.Errorf("%d packets were too big, want one window at most", tooBig)
		}
	})
}

func transferOneWay(t *testing.T, from, to *Conn, data []byte) {
	t.Helper()
	go func() {
		from.Write(data)
		from.Close()
	}()
	got, err := io.ReadAll(to)
	if err != nil || !bytes.Equal(got, data) {
		t.Errorf("got %d of %d bytes, %v", len(got), len(data), err)
	}
	to.Close()
}
