package wire

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"testing"
)

var (
	src = netip.MustParseAddr("10.0.0.1")
	dst = netip.MustParseAddr("10.0.0.2")
)

// slowSum is the textbook version from RFC 1071.
func slowSum(b []byte, start uint16) uint16 {
	s := uint32(start)
	for i := 0; i < len(b); i += 2 {
		w := uint32(b[i]) << 8
		if i+1 < len(b) {
			w |= uint32(b[i+1])
		}
		s += w
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

func TestSumMatchesSlowVersion(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for n := range 300 {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		if n%3 == 0 {
			for i := range b {
				b[i] = 0xff // force carries
			}
		}
		start := uint16(r.Uint32())
		if got, want := Sum(b, start), slowSum(b, start); got != want {
			t.Fatalf("len %d: got %#x, want %#x", n, got, want)
		}
	}
}

// The example from RFC 1071 section 3.
func TestSumRFC1071(t *testing.T) {
	b := []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}
	if got := Sum(b, 0); got != 0xddf2 {
		t.Fatalf("got %#x, want 0xddf2", got)
	}
}

func TestIPv4RoundTrip(t *testing.T) {
	in := IPv4{TOS: 0x10, ID: 77, MoreFrags: true, FragOffset: 1480, TTL: 64, Proto: ProtoUDP, Src: src, Dst: dst}
	pkt := make([]byte, IPv4HeaderLen, 64)
	in.Put(pkt, 5)
	pkt = append(pkt, "hello, and padding"...)
	out, payload, err := ParseIPv4(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Errorf("got %+v, want %+v", out, in)
	}
	if string(payload) != "hello" {
		t.Errorf("payload %q, trailing bytes should be cut", payload)
	}
	pkt[8]--
	if _, _, err := ParseIPv4(pkt); err != ErrChecksum {
		t.Errorf("changed TTL: got %v, want ErrChecksum", err)
	}
}

func TestIPv4Rejects(t *testing.T) {
	good := make([]byte, IPv4HeaderLen)
	h := IPv4{TTL: 1, Proto: 1, Src: src, Dst: dst}
	h.Put(good, 0)
	for name, f := range map[string]func(b []byte) []byte{
		"short":           func(b []byte) []byte { return b[:19] },
		"version 6":       func(b []byte) []byte { b[0] = 0x65; return b },
		"ihl 4":           func(b []byte) []byte { b[0] = 0x44; return b },
		"ihl past end":    func(b []byte) []byte { b[0] = 0x4f; b[3] = 60; return b },
		"length past end": func(b []byte) []byte { b[3] = 21; return b },
		"length < header": func(b []byte) []byte { b[3] = 19; return b },
	} {
		if _, _, err := ParseIPv4(f(bytes.Clone(good))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTCPRoundTrip(t *testing.T) {
	for _, in := range []TCP{
		{SrcPort: 1, DstPort: 2, Seq: 0xfffffff0, Ack: 9, Flags: ACK | PSH, Window: 500},
		{SrcPort: 1, DstPort: 2, Seq: 5, Flags: SYN, Window: 65535, MSS: 1460},
		{SrcPort: 1, DstPort: 2, Seq: 5, Flags: SYN | ACK, MSS: 1460, HasWScale: true, WndScale: 7, SackOK: true},
		{SrcPort: 1, DstPort: 2, Flags: ACK, Sacks: [4]SackBlock{{5, 9}, {20, 30}, {1, 2}}, NumSacks: 3},
	} {
		seg := make([]byte, in.Len(), 100)
		seg = append(seg, "data"...)
		in.Put(seg, src, dst)
		out, payload, err := ParseTCP(src, dst, seg)
		if err != nil {
			t.Fatal(err)
		}
		if out != in || string(payload) != "data" {
			t.Errorf("got %+v %q, want %+v", out, payload, in)
		}
		seg[len(seg)-1] ^= 1
		if _, _, err := ParseTCP(src, dst, seg); err != ErrChecksum {
			t.Errorf("changed payload: got %v, want ErrChecksum", err)
		}
	}
}

// A SYN as Linux sends it: mss, sackOK, timestamp, nop, wscale.
func TestTCPLinuxOptions(t *testing.T) {
	o, _ := hex.DecodeString("020405b40402080a0102030400000000" + "01030307")
	var h TCP
	h.parseOptions(o)
	if h.MSS != 1460 || !h.HasWScale || h.WndScale != 7 || !h.SackOK {
		t.Errorf("got %+v", h)
	}
}

func TestTCPBadOptions(t *testing.T) {
	for _, s := range []string{"02", "0200", "0201", "0205", "020405", "0303", "00020405b4", "030400ff"} {
		o, _ := hex.DecodeString(s)
		var h TCP
		h.parseOptions(o)
		if h != (TCP{}) {
			t.Errorf("%s: got %+v, want nothing", s, h)
		}
	}
}

func TestUDPAndICMPRoundTrip(t *testing.T) {
	u := UDP{SrcPort: 53, DstPort: 9999}
	b := u.Append(nil, src, dst, []byte("abc"))
	got, payload, err := ParseUDP(src, dst, b)
	if err != nil || got != u || string(payload) != "abc" {
		t.Errorf("udp: %+v %q %v", got, payload, err)
	}
	b[6], b[7] = 0, 0
	if _, _, err := ParseUDP(src, dst, b); err != nil {
		t.Errorf("udp without checksum: %v", err)
	}
	i := ICMP{Type: ICMPEchoRequest, Rest: 0x00070002}
	b = i.Append(nil, []byte("odd"))
	gi, payload, err := ParseICMP(b)
	if err != nil || gi != i || string(payload) != "odd" || gi.EchoID() != 7 || gi.EchoSeq() != 2 {
		t.Errorf("icmp: %+v %q %v", gi, payload, err)
	}
}

func FuzzParse(f *testing.F) {
	tcp := TCP{SrcPort: 1, DstPort: 2, Flags: SYN, MSS: 1460, HasWScale: true, WndScale: 7}
	seg := make([]byte, tcp.Len())
	tcp.Put(seg, src, dst)
	ip := IPv4{TTL: 64, Proto: ProtoTCP, Src: src, Dst: dst}
	pkt := make([]byte, IPv4HeaderLen)
	ip.Put(pkt, len(seg))
	f.Add(append(pkt, seg...))
	f.Fuzz(func(t *testing.T, b []byte) {
		if h, payload, err := ParseIPv4(b); err == nil {
			if len(payload) > len(b)-IPv4HeaderLen {
				t.Fatal("payload longer than packet")
			}
			b = payload
			_ = h
		}
		// Checksums stop nearly all random input, so repair them.
		if len(b) >= TCPHeaderLen {
			c := bytes.Clone(b)
			c[16], c[17] = 0, 0
			s := transportChecksum(src, dst, ProtoTCP, c)
			c[16], c[17] = byte(s>>8), byte(s)
			ParseTCP(src, dst, c)
		}
		if len(b) >= UDPHeaderLen {
			c := bytes.Clone(b)
			c[6], c[7] = 0, 0
			ParseUDP(src, dst, c)
		}
		ParseICMP(b)
	})
}

func BenchmarkChecksum1460(b *testing.B) {
	buf := make([]byte, 1460)
	b.SetBytes(1460)
	for b.Loop() {
		Checksum(buf)
	}
}
