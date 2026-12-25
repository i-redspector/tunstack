// Package tun opens Linux TUN devices. It needs CAP_NET_ADMIN.
package tun

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"syscall"
	"unsafe"
)

const (
	tunSetIff = 0x400454ca
	iffTun    = 0x0001
	iffNoPI   = 0x1000
)

// Device is one end of a TUN interface. The kernel is the other end.
type Device struct {
	f    *os.File
	name string
	mtu  int
}

// ifreq is struct ifreq from <linux/if.h>.
type ifreq struct {
	name [syscall.IFNAMSIZ]byte
	data [24]byte
}

func ioctl(fd uintptr, req uint, r *ifreq) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(req), uintptr(unsafe.Pointer(r)))
	if errno != 0 {
		return errno
	}
	return nil
}

// Open creates the interface, gives the kernel side the address in prefix and
// brings it up. The name may hold %d, as in "tun%d".
func Open(name string, prefix netip.Prefix, mtu int) (*Device, error) {
	if !prefix.Addr().Is4() {
		return nil, fmt.Errorf("tun: %v is not an IPv4 prefix", prefix)
	}
	if len(name) >= syscall.IFNAMSIZ {
		return nil, fmt.Errorf("tun: name %q is too long", name)
	}
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open /dev/net/tun: %w", err)
	}
	var r ifreq
	copy(r.name[:], name)
	binary.NativeEndian.PutUint16(r.data[:], iffTun|iffNoPI)
	if err := ioctl(uintptr(fd), tunSetIff, &r); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("tun: create %s: %w", name, err)
	}
	// The poller only accepts the descriptor once it belongs to an interface,
	// so the os.File has to be made after TUNSETIFF.
	d := &Device{f: os.NewFile(uintptr(fd), "/dev/net/tun"), name: string(bytes.TrimRight(r.name[:], "\x00")), mtu: mtu}
	if err := configure(d.name, prefix, mtu); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func configure(name string, prefix netip.Prefix, mtu int) error {
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("tun: %w", err)
	}
	defer syscall.Close(s)

	sockaddr := func(ip [4]byte) (b [24]byte) {
		binary.NativeEndian.PutUint16(b[:], syscall.AF_INET)
		copy(b[4:], ip[:])
		return b
	}
	var mtuData, flags [24]byte
	binary.NativeEndian.PutUint32(mtuData[:], uint32(mtu))
	binary.NativeEndian.PutUint16(flags[:], syscall.IFF_UP|syscall.IFF_RUNNING)
	var mask [4]byte
	binary.BigEndian.PutUint32(mask[:], ^uint32(0)<<(32-prefix.Bits()))

	for _, step := range []struct {
		what string
		req  uint
		data [24]byte
	}{
		{"address", syscall.SIOCSIFADDR, sockaddr(prefix.Addr().As4())},
		{"netmask", syscall.SIOCSIFNETMASK, sockaddr(mask)},
		{"mtu", syscall.SIOCSIFMTU, mtuData},
		{"flags", syscall.SIOCSIFFLAGS, flags},
	} {
		r := ifreq{data: step.data}
		copy(r.name[:], name)
		if err := ioctl(uintptr(s), step.req, &r); err != nil {
			return fmt.Errorf("tun: set %s of %s: %w", step.what, name, err)
		}
	}
	return nil
}

func (d *Device) Name() string { return d.name }
func (d *Device) MTU() int     { return d.mtu }

// ReadPacket reads one IP packet that the kernel sent into the interface.
func (d *Device) ReadPacket(b []byte) (int, error) { return d.f.Read(b) }

// WritePacket hands one IP packet to the kernel.
func (d *Device) WritePacket(b []byte) error {
	_, err := d.f.Write(b)
	return err
}

// Close removes the interface and unblocks ReadPacket.
func (d *Device) Close() error { return d.f.Close() }
