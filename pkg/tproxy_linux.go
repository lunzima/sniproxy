//go:build linux

package sniproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	ipTransparent     = 19
	ipRecvOrigDstAddr = 20
)

var errNoOriginalDestination = errors.New("packet has no original destination")

func controlIPv4Transparent(_ string, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

func controlIPv4TransparentOrigDst(_ string, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1); err != nil {
			sockErr = err
			return
		}
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipRecvOrigDstAddr, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

func listenTransparentTCP(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: controlIPv4Transparent}
	ln, err := lc.Listen(ctx, "tcp4", addr)
	if err != nil {
		return nil, fmt.Errorf("listen transparent tcp %s: %w", addr, err)
	}
	return ln, nil
}

func listenTransparentUDP(ctx context.Context, addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: controlIPv4TransparentOrigDst}
	pc, err := lc.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("listen transparent udp %s: %w", addr, err)
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("transparent udp listener is %T, want *net.UDPConn", pc)
	}
	return uc, nil
}

func udpDatagramTruncated(flags int) bool {
	return flags&unix.MSG_TRUNC != 0
}

// originalTCPDestination returns the TPROXY destination preserved in the accepted socket.
func originalTCPDestination(conn net.Conn) (netip.AddrPort, error) {
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("unexpected local address %T", conn.LocalAddr())
	}
	ap := local.AddrPort()
	if !ap.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("invalid local address %s", local.String())
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

func udpOriginalDestination(oob []byte) (netip.AddrPort, error) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse udp control message: %w", err)
	}
	for _, m := range msgs {
		if m.Header.Level != syscall.SOL_IP || m.Header.Type != ipRecvOrigDstAddr {
			continue
		}
		if len(m.Data) < 8 {
			return netip.AddrPort{}, fmt.Errorf("short IP_ORIGDSTADDR: %d bytes", len(m.Data))
		}
		port := binary.BigEndian.Uint16(m.Data[2:4])
		ip := netip.AddrFrom4([4]byte{m.Data[4], m.Data[5], m.Data[6], m.Data[7]})
		return netip.AddrPortFrom(ip, port), nil
	}
	return netip.AddrPort{}, errNoOriginalDestination
}

// rawUDPReply sends replies with the original IPv4 destination as source.
// A bound transparent socket would steal later datagrams from the TPROXY listener.
type rawUDPReply struct {
	fd int
	id atomic.Uint32
}

func newRawUDPReply() (*rawUDPReply, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw udp socket: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set IP_HDRINCL: %w", err)
	}
	return &rawUDPReply{fd: fd}, nil
}

func (r *rawUDPReply) close() {
	if r != nil && r.fd >= 0 {
		_ = unix.Close(r.fd)
		r.fd = -1
	}
}

const rawPacketPoolCap = 2048

var rawPacketPool = sync.Pool{
	New: func() any {
		b := make([]byte, rawPacketPoolCap)
		return &b
	},
}

func (r *rawUDPReply) send(src, dst netip.AddrPort, payload []byte) error {
	if !src.Addr().Unmap().Is4() || !dst.Addr().Unmap().Is4() {
		return fmt.Errorf("raw udp reply requires IPv4, got %s -> %s", src, dst)
	}
	total := 28 + len(payload)
	if total > 65535 {
		return fmt.Errorf("raw udp payload too large: %d", len(payload))
	}
	var buf []byte
	if total <= rawPacketPoolCap {
		bufPtr := rawPacketPool.Get().(*[]byte)
		buf = *bufPtr
		defer rawPacketPool.Put(bufPtr)
	} else {
		buf = make([]byte, total)
	}
	pkt, err := buildRawUDPReply(buf, uint16(r.id.Add(1)), src, dst, payload)
	if err != nil {
		return err
	}
	n, err := unix.SendmsgN(r.fd, pkt, nil, &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().Unmap().As4()}, 0)
	if err != nil {
		return err
	}
	if n != len(pkt) {
		return fmt.Errorf("raw udp short send: %d of %d", n, len(pkt))
	}
	return nil
}

func buildRawUDPReply(buf []byte, id uint16, src, dst netip.AddrPort, payload []byte) ([]byte, error) {
	src4 := src.Addr().Unmap().As4()
	dst4 := dst.Addr().Unmap().As4()
	total := 20 + 8 + len(payload)
	if len(buf) < total {
		return nil, fmt.Errorf("raw udp buffer too small: %d < %d", len(buf), total)
	}
	pkt := buf[:total]
	// Clear the UDP checksum field; pooled buffers may contain stale bytes.
	clear(pkt[:28])
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	pkt[6] = 0x40
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src4[:])
	copy(pkt[16:20], dst4[:])
	binary.BigEndian.PutUint16(pkt[10:12], checksum16(pkt[:20]))

	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], src.Port())
	binary.BigEndian.PutUint16(udp[2:4], dst.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(udp[8:], payload)
	var pseudo [12]byte
	copy(pseudo[0:4], src4[:])
	copy(pseudo[4:8], dst4[:])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(8+len(payload)))
	csum := checksum16(pseudo[:], udp)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return pkt, nil
}

func checksum16(parts ...[]byte) uint16 {
	var sum uint32
	for _, b := range parts {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
