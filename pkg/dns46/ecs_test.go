package dns46

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestQueryAAAAUpstreamCarriesECS(t *testing.T) {
	gotCh := make(chan *dns.Msg, 1)
	upstreamAddr := startDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		gotCh <- r.Copy()
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		m.Answer = append(m.Answer, mustRR(t, "ecs.example. 300 IN AAAA 2001:db8::1"))
		_ = w.WriteMsg(m)
	})
	srv, err := New(Config{
		Upstreams: []string{upstreamAddr},
		Timeout:   time.Second,
		ECSSubnet: "203.0.113.10/32",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.queryAAAA("ecs.example.")
	if err != nil || resp == nil {
		t.Fatalf("queryAAAA error = %v resp = %v", err, resp)
	}
	got := <-gotCh
	opt := got.IsEdns0()
	if opt == nil || len(opt.Option) != 1 {
		t.Fatalf("upstream query EDNS0 options = %v", opt)
	}
	ecs, ok := opt.Option[0].(*dns.EDNS0_SUBNET)
	if !ok || ecs.Family != 1 || ecs.SourceNetmask != 32 || !ecs.Address.Equal(net.ParseIP("203.0.113.10")) {
		t.Fatalf("upstream ECS = %#v", opt.Option[0])
	}
	if _, err := New(Config{ECSSubnet: "not-an-ip"}); err == nil {
		t.Fatal("invalid ECS subnet was accepted")
	}
}
