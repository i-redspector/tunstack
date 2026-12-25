package main

import (
	"encoding/binary"
	"io"
	"sync"
	"time"

	"github.com/i-redspector/tunstack"
)

// pcapLink copies every packet to a file that Wireshark and tcpdump can read.
type pcapLink struct {
	tunstack.Link
	mu sync.Mutex
	w  io.Writer
}

func newPcapLink(l tunstack.Link, w io.Writer) *pcapLink {
	h := make([]byte, 0, 24)
	h = binary.LittleEndian.AppendUint32(h, 0xa1b2c3d4)
	h = binary.LittleEndian.AppendUint16(h, 2)
	h = binary.LittleEndian.AppendUint16(h, 4)
	h = append(h, make([]byte, 8)...)
	h = binary.LittleEndian.AppendUint32(h, 65535)
	h = binary.LittleEndian.AppendUint32(h, 101) // LINKTYPE_RAW
	w.Write(h)
	return &pcapLink{Link: l, w: w}
}

func (p *pcapLink) record(pkt []byte) {
	now := time.Now()
	h := make([]byte, 0, 16+len(pkt))
	h = binary.LittleEndian.AppendUint32(h, uint32(now.Unix()))
	h = binary.LittleEndian.AppendUint32(h, uint32(now.Nanosecond()/1000))
	h = binary.LittleEndian.AppendUint32(h, uint32(len(pkt)))
	h = binary.LittleEndian.AppendUint32(h, uint32(len(pkt)))
	p.mu.Lock()
	defer p.mu.Unlock()
	p.w.Write(append(h, pkt...))
}

func (p *pcapLink) ReadPacket(b []byte) (int, error) {
	n, err := p.Link.ReadPacket(b)
	if err == nil {
		p.record(b[:n])
	}
	return n, err
}

func (p *pcapLink) WritePacket(b []byte) error {
	p.record(b)
	return p.Link.WritePacket(b)
}
