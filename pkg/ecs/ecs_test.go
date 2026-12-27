package ecs

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestSetReplacesExistingOption(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.SetEdns0(1300, true)
	opt := msg.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("203.0.113.5").To4(),
	})
	if err := Apply(msg, "203.0.113.10/32"); err != nil {
		t.Fatal(err)
	}
	opt = msg.IsEdns0()
	if opt == nil || !opt.Do() {
		t.Fatal("EDNS0 or DO bit was lost")
	}
	if len(opt.Option) != 1 {
		t.Fatalf("EDNS0 options = %d, want one replaced ECS", len(opt.Option))
	}
	ecs, ok := opt.Option[0].(*dns.EDNS0_SUBNET)
	if !ok || ecs.Code != dns.EDNS0SUBNET {
		t.Fatalf("option type = %T", opt.Option[0])
	}
	if ecs.Family != 1 || ecs.SourceNetmask != 32 || ecs.SourceScope != 0 || !ecs.Address.Equal(net.ParseIP("203.0.113.10")) {
		t.Fatalf("ECS = family %d mask %d scope %d address %v", ecs.Family, ecs.SourceNetmask, ecs.SourceScope, ecs.Address)
	}
}

func TestApplyIPv6BareAddress(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeAAAA)
	if err := Apply(msg, "2001:db8::10"); err != nil {
		t.Fatal(err)
	}
	opt := msg.IsEdns0()
	if opt == nil || len(opt.Option) != 1 {
		t.Fatalf("EDNS0 options = %v", opt)
	}
	sn, ok := opt.Option[0].(*dns.EDNS0_SUBNET)
	if !ok || sn.Family != 2 || sn.SourceNetmask != 128 || !sn.Address.Equal(net.ParseIP("2001:db8::10")) {
		t.Fatalf("ECS = %#v", opt.Option[0])
	}
}

func TestParseMasksAndRejectsInvalid(t *testing.T) {
	prefix, err := Parse("203.0.113.10/24")
	if err != nil {
		t.Fatal(err)
	}
	if prefix != netip.MustParsePrefix("203.0.113.0/24") {
		t.Fatalf("prefix = %v, want masked 203.0.113.0/24", prefix)
	}
	if _, err := Parse("not-an-ip"); err == nil {
		t.Fatal("invalid ECS subnet was accepted")
	}
}
