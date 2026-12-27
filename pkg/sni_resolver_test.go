package sniproxy

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

func startTestDNS(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestResolveDomainAddrs(t *testing.T) {
	addr := startTestDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		add := func(s string) {
			rr, err := dns.NewRR(s)
			if err != nil {
				t.Fatalf("NewRR(%q): %v", s, err)
			}
			m.Answer = append(m.Answer, rr)
		}
		switch q.Name {
		case "dual.example.":
			if q.Qtype == dns.TypeA {
				add("dual.example. 60 IN A 192.0.2.1")
			} else if q.Qtype == dns.TypeAAAA {
				add("dual.example. 60 IN AAAA 2001:db8::1")
			}
		case "only6.example.":
			if q.Qtype == dns.TypeAAAA {
				add("only6.example. 300 IN CNAME target.example.")
				add("target.example. 300 IN AAAA 2001:db8::6")
			}
		case "only4.example.":
			if q.Qtype == dns.TypeA {
				add("only4.example. 60 IN A 192.0.2.4")
			}
		}
		_ = w.WriteMsg(m)
	})
	dc, err := NewDNSClient(&Config{}, "udp://"+addr, false, "")
	if err != nil {
		t.Fatal(err)
	}

	dual, err := dc.resolveDomainAddrs("dual.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(dual.A) != 1 || dual.A[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("dual A = %v", dual.A)
	}
	if len(dual.AAAA) != 1 || dual.AAAA[0] != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("dual AAAA = %v", dual.AAAA)
	}
	if got, err := chooseUpstreams(dual, "ipv6"); err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}) {
		t.Fatalf("chooseUpstreams dual ipv6 = %v, %v", got, err)
	}
	if got, err := chooseUpstreams(dual, "ipv4"); err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}) {
		t.Fatalf("chooseUpstreams dual ipv4 = %v, %v", got, err)
	}

	only6, err := dc.resolveDomainAddrs("only6.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(only6.A) != 0 || len(only6.AAAA) != 1 || only6.AAAA[0] != netip.MustParseAddr("2001:db8::6") {
		t.Fatalf("only6 = %+v", only6)
	}
	if got, err := chooseUpstreams(only6, "ipv6"); err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("2001:db8::6")}) {
		t.Fatalf("chooseUpstreams only6 ipv6 = %v, %v", got, err)
	}
	if _, err := chooseUpstreams(only6, "ipv4only"); err == nil {
		t.Fatal("chooseUpstreams only6 ipv4only should fail")
	}

	only4, err := dc.resolveDomainAddrs("only4.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(only4.AAAA) != 0 || len(only4.A) != 1 || only4.A[0] != netip.MustParseAddr("192.0.2.4") {
		t.Fatalf("only4 = %+v", only4)
	}
	if got, err := chooseUpstreams(only4, "ipv6"); err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.4")}) {
		t.Fatalf("chooseUpstreams only4 ipv6 fallback = %v, %v", got, err)
	}
	if _, err := chooseUpstreams(only4, "ipv6only"); err == nil {
		t.Fatal("chooseUpstreams only4 ipv6only should fail")
	}
}

func TestChooseUpstreamsRetainsSecondFamilyWhenPreferredFamilyIsLarge(t *testing.T) {
	var aaaa []netip.Addr
	for i := 1; i <= 8; i++ {
		aaaa = append(aaaa, netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", i)))
	}
	addrs := domainAddrs{
		AAAA: aaaa,
		A:    []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")},
	}
	got, err := chooseUpstreams(addrs, "ipv6")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != upstreamMaxCandidates {
		t.Fatalf("candidate count = %d, want %d", len(got), upstreamMaxCandidates)
	}
	if got[0] != netip.MustParseAddr("2001:db8::1") || got[1] != netip.MustParseAddr("192.0.2.1") || got[3] != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("families were not interleaved with IPv6 first: %v", got)
	}
	if !slices.Contains(got, netip.MustParseAddr("192.0.2.1")) || !slices.Contains(got, netip.MustParseAddr("192.0.2.2")) {
		t.Fatalf("IPv4 fallback candidates were dropped: %v", got)
	}
}
