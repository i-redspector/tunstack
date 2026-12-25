package tunstack_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/i-redspector/tunstack"
	"github.com/i-redspector/tunstack/internal/netsim"
	"github.com/i-redspector/tunstack/tun"
	"github.com/i-redspector/tunstack/wire"
)

const childEnv = "TUNSTACK_IN_NAMESPACE"

var (
	kernelAddr = netip.MustParseAddr("10.9.0.1")
	stackAddr  = netip.MustParseAddr("10.9.0.2")
)

// inNamespace runs the calling test again in a child process that has its own
// network namespace, so that the interfaces don't touch the host. It returns
// true in the child.
func inNamespace(t testing.TB) bool {
	if os.Getenv(childEnv) != "" {
		return true
	}
	args := []string{"-test.run=^" + t.Name() + "$", "-test.v", "-test.timeout=60s"}
	if tt, ok := t.(*testing.T); ok {
		tt.Parallel()
	} else {
		args = []string{"-test.run=^$", "-test.bench=^" + t.Name() + "$"}
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	if os.Getuid() != 0 {
		cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}}
	}
	out, err := cmd.CombinedOutput()
	if _, ran := errors.AsType[*exec.ExitError](err); err != nil && !ran {
		t.Skip("can't make a network namespace:", err)
	}
	if strings.Contains(string(out), "--- SKIP") {
		t.Skipf("skipped in the namespace:\n%s", out)
	}
	if err != nil {
		t.Errorf("%v\n%s", err, out)
	} else {
		t.Logf("%s", out)
	}
	return false
}

func openTun(t testing.TB) *tun.Device {
	t.Helper()
	dev, err := tun.Open("tun%d", netip.PrefixFrom(kernelAddr, 24), 1500)
	if errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

func newStack(t testing.TB, link tunstack.Link) *tunstack.Stack {
	t.Helper()
	s, err := tunstack.New(link, stackAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// swap sends size bytes each way at once and checks both.
func swap(t *testing.T, a, b net.Conn, size int) {
	t.Helper()
	data := bytes.Repeat([]byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n"), size/63+1)[:size]
	want := sha256.Sum256(data)
	errs := make(chan error)
	for _, c := range []halfCloser{a.(halfCloser), b.(halfCloser)} {
		c.SetDeadline(time.Now().Add(30 * time.Second))
		go func() {
			_, err := c.Write(data)
			if err == nil {
				err = c.CloseWrite()
			}
			errs <- err
		}()
		go func() {
			h := sha256.New()
			n, err := io.Copy(h, c)
			if err == nil && [32]byte(h.Sum(nil)) != want {
				err = fmt.Errorf("%d bytes, wrong hash", n)
			}
			errs <- err
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	a.Close()
	b.Close()
}

// pairs returns a connection that the kernel opened and one that the stack
// opened, each with its other end.
func pairs(t testing.TB, s *tunstack.Stack) (conns [2][2]net.Conn) {
	t.Helper()
	ours, err := s.ListenTCP(80)
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	theirs, err := net.Listen("tcp", "10.9.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	for i, l := range []net.Listener{ours, theirs} {
		dial := new(net.Dialer).DialContext
		if i == 1 {
			dial = s.DialContext
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		conns[i][0], err = dial(ctx, "tcp", l.Addr().String())
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if conns[i][1], err = l.Accept(); err != nil {
			t.Fatal(err)
		}
	}
	return conns
}

func TestKernelTCP(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	s := newStack(t, openTun(t))
	for _, c := range pairs(t, s) {
		swap(t, c[0], c[1], 20<<20)
	}
}

func TestKernelTCPWithLoss(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	s := newStack(t, netsim.Wrap(openTun(t), netsim.Config{
		Delay:     2 * time.Millisecond,
		Jitter:    time.Millisecond,
		Loss:      0.02,
		Duplicate: 0.01,
	}))
	for _, c := range pairs(t, s) {
		swap(t, c[0], c[1], 1<<20)
	}
}

func TestKernelErrors(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	s := newStack(t, openTun(t))
	if _, err := s.DialContext(t.Context(), "tcp", "10.9.0.1:81"); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("stack to closed port: %v", err)
	}
	if _, err := net.Dial("tcp", "10.9.0.2:81"); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("kernel to closed port: %v", err)
	}
	u, err := net.Dial("udp", "10.9.0.2:81")
	if err != nil {
		t.Fatal(err)
	}
	u.Write([]byte("x"))
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := u.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("kernel to closed UDP port: %v", err)
	}

	// Each side closes with unread data, and the other must see a reset.
	for _, c := range pairs(t, s) {
		c[0].Write([]byte("never read"))
		time.Sleep(20 * time.Millisecond)
		c[1].Close()
		c[0].SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c[0].Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("read on %T after reset: %v", c[0], err)
		}
	}
}

// A reader that sleeps makes the window close. It has to open again.
func TestKernelZeroWindow(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	s := newStack(t, openTun(t))
	for _, c := range pairs(t, s) {
		for _, w := range []struct{ from, to net.Conn }{{c[0], c[1]}, {c[1], c[0]}} {
			data := bytes.Repeat([]byte("abcdefg"), 2<<20)
			go w.from.Write(data)
			time.Sleep(300 * time.Millisecond)
			got := make([]byte, len(data))
			w.to.SetReadDeadline(time.Now().Add(20 * time.Second))
			if n, err := io.ReadFull(w.to, got); err != nil || !bytes.Equal(got, data) {
				t.Errorf("%T to %T: %d bytes, %v", w.from, w.to, n, err)
			}
		}
	}
}

func TestKernelUDPAndPing(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	s := newStack(t, openTun(t))
	if _, err := s.Ping(t.Context(), kernelAddr); err != nil {
		t.Errorf("stack pings kernel: %v", err)
	}

	// The other way takes a raw socket. The big one needs fragments.
	raw, err := net.ListenPacket("ip4:icmp", kernelAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	buf := make([]byte, 65535)
	for seq, size := range []int{56, 5000} {
		m := wire.ICMP{Type: wire.ICMPEchoRequest, Rest: 7<<16 | uint32(seq)}
		if _, err := raw.WriteTo(m.Append(nil, make([]byte, size)), &net.IPAddr{IP: stackAddr.AsSlice()}); err != nil {
			t.Fatal(err)
		}
		for {
			raw.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _, err := raw.ReadFrom(buf)
			if err != nil {
				t.Fatalf("kernel pings stack with %d bytes: %v", size, err)
			}
			r, data, err := wire.ParseICMP(buf[:n])
			if err == nil && r.Type == wire.ICMPEchoReply && int(r.EchoSeq()) == seq && len(data) == size {
				break
			}
		}
	}

	echo := func(c net.PacketConn) {
		b := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			c.WriteTo(b[:n], from)
		}
	}
	ours, err := s.ListenUDP(7)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := net.ListenPacket("udp", "10.9.0.1:7")
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	go echo(ours)
	go echo(theirs)
	fromKernel, err := net.Dial("udp", "10.9.0.2:7")
	if err != nil {
		t.Fatal(err)
	}
	fromStack, err := s.DialContext(t.Context(), "udp", "10.9.0.1:7")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []net.Conn{fromKernel, fromStack} {
		for _, size := range []int{1, 1472, 1473, 30000} {
			msg := bytes.Repeat([]byte{byte(size)}, size)
			c.Write(msg)
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if n, err := c.Read(buf); err != nil || !bytes.Equal(buf[:n], msg) {
				t.Errorf("%T: echo of %d bytes gave %d, %v", c, size, n, err)
			}
		}
	}
}

// net/http on the stack, with the kernel on the other side.
func TestKernelHTTP(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	s := newStack(t, openTun(t))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.URL.Path)
	})
	ours, err := s.ListenTCP(80)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := net.Listen("tcp", "10.9.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []net.Listener{ours, theirs} {
		srv := &http.Server{Handler: handler}
		go srv.Serve(l)
		defer srv.Close()
	}
	for _, c := range []struct {
		url string
		tr  *http.Transport
	}{
		{"http://10.9.0.2/kernel", &http.Transport{}},
		{"http://10.9.0.1/stack", &http.Transport{DialContext: s.DialContext}},
	} {
		client := &http.Client{Transport: c.tr, Timeout: 10 * time.Second}
		for range 50 {
			resp, err := client.Get(c.url)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if want := "hello " + resp.Request.URL.Path; err != nil || string(body) != want {
				t.Fatalf("got %q, %v, want %q", body, err, want)
			}
		}
		client.CloseIdleConnections()
	}
}

// BenchmarkKernel measures one connection between the stack and the kernel.
func BenchmarkKernel(b *testing.B) {
	if !inNamespace(b) {
		return
	}
	s := newStack(b, openTun(b))
	buf := make([]byte, 64<<10)
	for i, name := range []string{"receive", "send"} {
		b.Run(name, func(b *testing.B) {
			c := pairs(b, s)[i]
			go io.Copy(io.Discard, c[1])
			b.SetBytes(int64(len(buf)))
			for b.Loop() {
				if _, err := c[0].Write(buf); err != nil {
					b.Fatal(err)
				}
			}
			c[0].Close()
		})
	}
}
