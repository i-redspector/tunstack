# tunstack

A TCP/IP stack in Go that runs in user space. It reads raw IP packets from a
Linux TUN device and does the rest itself: IPv4, ICMP, UDP and TCP. On top it
has `net.Conn` and `net.Listener`, so `net/http` works on it unchanged.

It uses only the standard library. The point is to see how TCP works, so don't
use it in production.

## Try it

You need Linux, Go 1.26 or newer and root (for the TUN device).

    go build ./cmd/tunstack
    sudo ./tunstack serve

Then open http://10.9.0.2/ or, in another terminal:

    curl http://10.9.0.2/
    ping 10.9.0.2

The page shows what the stack knows about your connection. `serve some/dir`
serves files instead. With `-pcap out.pcap` all packets go to a file that
Wireshark can open.

To fetch a page from the internet, the kernel has to forward packets for the
stack:

    sudo sysctl net.ipv4.ip_forward=1
    sudo iptables -t nat -A POSTROUTING -s 10.9.0.0/24 -j MASQUERADE
    sudo ./tunstack get https://go.dev/

In code:

```go
dev, err := tun.Open("tun%d", netip.MustParsePrefix("10.9.0.1/24"), 1500)
s, err := tunstack.New(dev, netip.MustParseAddr("10.9.0.2"))
l, err := s.ListenTCP(80)
http.Serve(l, handler)
```

## What works

- IPv4 with fragmentation and reassembly
- ICMP echo both ways, and unreachable errors
- UDP
- TCP: all states of RFC 9293, window scaling, out-of-order data, delayed
  ACKs, zero window probes, retransmission timer (RFC 6298), NewReno (RFC 5681
  and 6582), SACK (RFC 2018 and 6675), path MTU discovery, and the checks
  against forged segments from RFC 5961

## What doesn't

- IPv6, IP options, routing: there is one address on one link
- TCP timestamps, ECN, keepalive, urgent data, Nagle's algorithm
- SYN cookies: a SYN flood fills the backlog of 128
- a connection from the stack to its own address

## Tests

    go test ./...
    sudo go test ./...

Without root, the tests against the kernel are skipped. There are four kinds:

- Two stacks talk over a simulated network that loses, delays, duplicates and
  reorders packets. Time is virtual (`testing/synctest`), so minutes of
  timeouts take milliseconds.
- The test plays the peer and sends single segments, for the handshake, loss
  recovery, timers and each way to close.
- The stack talks to the Linux kernel, each in both roles, also with 2 % loss.
  This happens in a network namespace of its own.
- Fuzzing: `go test -fuzz FuzzConn .` and `go test -fuzz FuzzParse ./wire`.

## Speed

One connection between the stack and the kernel, 1500 byte MTU, on a 4 core
Xeon at 2.1 GHz with Linux 6.18:

| | MB/s |
|---|---|
| stack sends | 450 to 470 |
| stack receives | 380 to 430 |
| kernel to itself over loopback, for comparison | 2300 to 2450 |

Measure it with `sudo go test -run '^$' -bench Kernel .`; the loopback number
comes from a separate small program. The kernel moves large chunks over
loopback, while the stack makes a system call for every packet.

[DESIGN.md](DESIGN.md) explains how the code is laid out and why.

## License

MIT
