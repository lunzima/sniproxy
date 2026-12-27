// Package ecs builds RFC 7871 EDNS0 Client Subnet options for DNS queries.
package ecs

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

// Parse accepts a CIDR prefix or a bare IP address and returns the masked prefix.
func Parse(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, nil
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("IPv4-mapped IPv6 prefixes are not supported")
	}
	return prefix.Masked(), nil
}

// Set replaces any existing ECS option and preserves other EDNS0 options.
func Set(msg *dns.Msg, prefix netip.Prefix) {
	if !prefix.IsValid() {
		return
	}
	opt := msg.IsEdns0()
	if opt == nil {
		msg.SetEdns0(1232, false)
		opt = msg.IsEdns0()
	}
	options := opt.Option[:0]
	for _, option := range opt.Option {
		if option.Option() != dns.EDNS0SUBNET {
			options = append(options, option)
		}
	}
	ecs := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, SourceScope: 0}
	addr := prefix.Addr()
	if addr.Is4() {
		ecs.Family = 1
	} else {
		ecs.Family = 2
	}
	ecs.SourceNetmask = uint8(prefix.Bits())
	ecs.Address = net.IP(addr.AsSlice())
	opt.Option = append(options, ecs)
}

// Apply parses raw and attaches its ECS option to msg; an empty value is a no-op.
func Apply(msg *dns.Msg, raw string) error {
	prefix, err := Parse(raw)
	if err != nil {
		return err
	}
	Set(msg, prefix)
	return nil
}
