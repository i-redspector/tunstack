# Design

## Path of a packet

`Stack.receive` is one goroutine that reads packets from the `Link` and calls
`Stack.input`. That checks the IP header, puts fragments together and hands the
payload to ICMP, UDP or TCP. For TCP, `Stack.inputTCP` looks up the connection
by local port and remote address and calls `Conn.input`, which ends by calling
`Conn.output`. Replies are written from the same goroutine.

| File | Content |
|---|---|
| `wire/` | headers and checksums, no state |
| `tun/` | opens and configures the TUN device with ioctls |
| `stack.go`, `reassembly.go`, `icmp.go`, `udp.go` | everything below TCP |
| `tcp.go` | demultiplexing, dialing, listening |
| `conn.go` | `Conn` and the calls of the user: Read, Write, Close |
| `tcp_in.go` | segments that arrive |
| `tcp_out.go` | segments that leave, and what the timers do |
| `sack.go`, `congestion.go`, `timers.go` | loss detection, cwnd, RTO |
| `internal/netsim` | the bad network for tests |

A TUN device carries IP packets, not Ethernet frames, so there is no ARP.

## Locks

Each connection has one mutex. The receive goroutine, the timers and the
user's calls all take it and then run plain sequential code. The other way
would be one goroutine per connection with channels. That needs two goroutine
switches for each Read and Write, and closing gets harder.

`Stack.mu` guards the tables of connections and ports. It may be taken with a
connection's lock held, never the other way round. `Stack.Close` therefore
copies the list of connections before it touches them.

Timers use `time.AfterFunc`. A timer can fire just as it is stopped, so
`connTimer.fire` checks under the lock whether it is still due.

## Sending

`sndUna`, `sndNxt` and `sndMax` mark what is acknowledged, what goes out next
and the highest number ever sent. After a timeout, `sndNxt` goes back to
`sndUna` and sending starts over, as in BSD. What the peer has already makes
its next ACK jump ahead, so little is sent twice.

This has a trap. An empty ACK must carry `sndMax`, not `sndNxt`. When both
sides time out at once, `sndNxt` lies below what the peer expects, so the peer
drops the segment as old, together with the ACK in it. Both then wait until
they give up. The 20 % loss test found this.

All sending goes through `sendNext`, which picks one segment: first a lost one,
then new data. It is limited by the peer's window and by cwnd minus what is in
flight.

## Loss

Three things tell that a segment is lost: the timer, three duplicate ACKs, or
the scoreboard, when SACK reports that three segments' worth of data above it
has arrived.

The first version had only NewReno. It repairs one loss per round trip. When
slow start overruns a queue, dozens of segments are lost at once. In
`TestThroughput` (20 Mbit/s, 40 ms round trip, a queue of 40 ms) a 20 MiB
transfer used 59 % of the link. With SACK it is 96 %. NewReno is still there
for peers without SACK.

On a timeout the scoreboard is cleared, because a receiver may throw away data
that it has only reported with SACK.

## Receiving

The window never moves back. It opens in steps of at least one segment, and
Read sends an update once a quarter of the buffer is free. Data after a gap is
kept in a sorted list and may overlap; overlaps are cut when the gap closes.

A segment in the window with RST set only ends the connection if its number is
exactly the next one. Otherwise the peer gets an ACK, and a real peer answers
that with a correct RST (RFC 5961).

## Where it differs from the RFCs

- The smallest RTO is 200 ms, not one second. Linux does the same.
- TIME-WAIT lasts 60 seconds, not four minutes.
- Zero window probes are empty segments with an old number, as in Linux, not
  one byte of new data. The peer has to answer them with an ACK either way.
- Close with unread data sends RST, as RFC 2525 suggests.
- FIN-WAIT-2 ends after 60 seconds if the user has called Close.

## Possible next steps

Timestamps (RFC 7323), which give an RTT sample with every ACK and protect
against old segments at high speed. Then `IFF_VNET_HDR` on the TUN device, so
that one system call carries many segments.
