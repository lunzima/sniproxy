//go:build !linux

package sniproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

var errTransparentUnsupported = errors.New("transparent TPROXY mode requires Linux")

func listenTransparentTCP(context.Context, string) (net.Listener, error) {
	return nil, errTransparentUnsupported
}

func listenTransparentUDP(context.Context, string) (*net.UDPConn, error) {
	return nil, errTransparentUnsupported
}

func udpDatagramTruncated(int) bool {
	return false
}

func originalTCPDestination(net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errTransparentUnsupported
}

func udpOriginalDestination([]byte) (netip.AddrPort, error) {
	return netip.AddrPort{}, errTransparentUnsupported
}

type rawUDPReply struct{}

func newRawUDPReply() (*rawUDPReply, error) {
	return nil, errTransparentUnsupported
}

func (*rawUDPReply) close() {}

func (*rawUDPReply) send(netip.AddrPort, netip.AddrPort, []byte) error {
	return errTransparentUnsupported
}
