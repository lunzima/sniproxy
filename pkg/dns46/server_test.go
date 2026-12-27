package dns46

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func startDNSServer(t *testing.T, handler dns.HandlerFunc) string {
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

type captureWriter struct {
	msg *dns.Msg
}

func (w *captureWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}
}
func (w *captureWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}
func (w *captureWriter) WriteMsg(m *dns.Msg) error {
	w.msg = m.Copy()
	return nil
}
func (w *captureWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *captureWriter) Close() error                { return nil }
func (w *captureWriter) TsigStatus() error           { return nil }
func (w *captureWriter) TsigTimersOnly(bool)         {}
func (w *captureWriter) Hijack()                     {}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func TestServeDNSSynthesis(t *testing.T) {
	var upstreamQueries atomic.Int32
	primaryAddr := startDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		q := r.Question[0]
		switch {
		case q.Qtype == dns.TypeA && q.Name == "dual.example.":
			m.Answer = append(m.Answer, mustRR(t, "dual.example. 60 IN A 192.0.2.1"))
		case q.Qtype == dns.TypeA && q.Name == "nx.example.":
			m.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeAAAA && q.Name == "only6.example.":
			m.Answer = append(m.Answer, mustRR(t, "only6.example. 280 IN CNAME target.example."))
		}
		_ = w.WriteMsg(m)
	})
	upstreamAddr := startDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		upstreamQueries.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		q := r.Question[0]
		if q.Qtype == dns.TypeAAAA {
			switch q.Name {
			case "only6.example.":
				m.Answer = append(m.Answer, mustRR(t, "only6.example. 300 IN CNAME target.example."))
				m.Answer = append(m.Answer, mustRR(t, "target.example. 300 IN AAAA 2001:db8::6"))
			case "pure.example.":
				m.Answer = append(m.Answer, mustRR(t, "pure.example. 300 IN AAAA 2001:db8::1"))
				m.Answer = append(m.Answer, mustRR(t, "pure.example. 300 IN AAAA 2001:db8::2"))
			case "shortttl.example.":
				m.Answer = append(m.Answer, mustRR(t, "shortttl.example. 10 IN AAAA 2001:db8::3"))
			}
		}
		_ = w.WriteMsg(m)
	})

	srv, err := New(Config{
		Primary:      primaryAddr,
		Upstreams:    []string{upstreamAddr},
		Synthetic:    netip.MustParseAddr("198.19.0.1"),
		SyntheticTTL: 30 * time.Second,
		Timeout:      time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	query := func(name string, qtype uint16) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), qtype)
		req.RecursionDesired = true
		w := &captureWriter{}
		srv.ServeDNS(w, req)
		if w.msg == nil {
			t.Fatal("no response written")
		}
		if w.msg.Id != req.Id || !w.msg.Response {
			t.Fatalf("response does not match request: %v", w.msg)
		}
		return w.msg
	}

	resp := query("only6.example", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 2 {
		t.Fatalf("only6 A response = rcode %d answers %v", resp.Rcode, resp.Answer)
	}
	if _, ok := resp.Answer[0].(*dns.CNAME); !ok {
		t.Fatalf("first answer is %T, want CNAME", resp.Answer[0])
	}
	a, ok := resp.Answer[1].(*dns.A)
	if !ok || !a.A.Equal(net.IPv4(198, 19, 0, 1)) || a.Hdr.Ttl != 30 || a.Hdr.Rrtype != dns.TypeA {
		t.Fatalf("synthesized answer = %#v", resp.Answer[1])
	}
	if resp.AuthenticatedData {
		t.Fatal("synthetic response must not set AD")
	}

	cachedBefore := upstreamQueries.Load()
	resp = query("only6.example", dns.TypeA)
	if upstreamQueries.Load() != cachedBefore {
		t.Fatal("repeated A query for an AAAA-only domain should use the AAAA cache")
	}
	if len(resp.Answer) != 2 {
		t.Fatalf("cached only6 A response = %v", resp.Answer)
	}
	if a, ok := resp.Answer[1].(*dns.A); !ok || a.Hdr.Ttl == 0 || a.Hdr.Ttl > 30 {
		t.Fatalf("cached synthesized A TTL = %#v", resp.Answer[1])
	}

	before := upstreamQueries.Load()
	resp = query("dual.example", dns.TypeA)
	if upstreamQueries.Load() != before {
		t.Fatal("domain with A record should not query upstream AAAA")
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("dual A answer = %v", resp.Answer)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || !a.A.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("dual A = %v", resp.Answer)
	}

	resp = query("nx.example", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
		t.Fatalf("nx response = rcode %d answers %v", resp.Rcode, resp.Answer)
	}

	resp = query("aaaaaaaa.example", dns.TypeAAAA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("AAAA passthrough = rcode %d answers %v", resp.Rcode, resp.Answer)
	}

	resp = query("pure.example", dns.TypeA)
	if len(resp.Answer) != 1 {
		t.Fatalf("pure A answers = %v, want one synthesized A", resp.Answer)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || !a.A.Equal(net.IPv4(198, 19, 0, 1)) || a.Hdr.Ttl != 30 {
		t.Fatalf("pure synthesized A = %#v", resp.Answer[0])
	}

	resp = query("shortttl.example", dns.TypeA)
	if len(resp.Answer) != 1 {
		t.Fatalf("shortttl answers = %v", resp.Answer)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.Hdr.Ttl != 10 {
		t.Fatalf("shortttl A = %#v, want TTL 10", resp.Answer[0])
	}

	resp = query("missing.example", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("missing response = rcode %d answers %v", resp.Rcode, resp.Answer)
	}
	negativeBefore := upstreamQueries.Load()
	resp = query("missing.example", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 || upstreamQueries.Load() != negativeBefore {
		t.Fatal("repeated negative A response should use the short negative cache")
	}

	multi := new(dns.Msg)
	multi.SetQuestion("dual.example.", dns.TypeA)
	multi.Question = append(multi.Question, dns.Question{Name: "only6.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	w := &captureWriter{}
	srv.ServeDNS(w, multi)
	if w.msg == nil || w.msg.Rcode != dns.RcodeFormatError {
		t.Fatalf("multi-question response = %v", w.msg)
	}
}

func TestAAAACacheTTLAndExpiry(t *testing.T) {
	var upstreamQueries atomic.Int32
	primaryAddr := startDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		_ = w.WriteMsg(m)
	})
	upstreamAddr := startDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		upstreamQueries.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		m.Answer = append(m.Answer, mustRR(t, "short.example. 300 IN AAAA 2001:db8::9"))
		_ = w.WriteMsg(m)
	})
	srv, err := New(Config{
		Primary:      primaryAddr,
		Upstreams:    []string{upstreamAddr},
		Synthetic:    netip.MustParseAddr("198.19.0.1"),
		SyntheticTTL: 30 * time.Second,
		Timeout:      time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return now }
	query := func() *dns.A {
		t.Helper()
		req := new(dns.Msg)
		req.SetQuestion("short.example.", dns.TypeA)
		req.RecursionDesired = true
		w := &captureWriter{}
		srv.ServeDNS(w, req)
		if w.msg == nil || len(w.msg.Answer) != 1 {
			t.Fatalf("response = %v", w.msg)
		}
		a, ok := w.msg.Answer[0].(*dns.A)
		if !ok {
			t.Fatalf("answer type = %T", w.msg.Answer[0])
		}
		return a
	}

	if a := query(); a.Hdr.Ttl != 30 || upstreamQueries.Load() != 1 {
		t.Fatalf("first answer TTL=%d upstream=%d", a.Hdr.Ttl, upstreamQueries.Load())
	}
	now = now.Add(5 * time.Second)
	if a := query(); a.Hdr.Ttl != 25 || upstreamQueries.Load() != 1 {
		t.Fatalf("cached answer TTL=%d upstream=%d, want TTL 25 without a second query", a.Hdr.Ttl, upstreamQueries.Load())
	}
	now = now.Add(24*time.Second + 500*time.Millisecond)
	if a := query(); a.Hdr.Ttl != 1 || upstreamQueries.Load() != 1 {
		t.Fatalf("near-expiry answer TTL=%d upstream=%d, want TTL 1 from cache", a.Hdr.Ttl, upstreamQueries.Load())
	}
	now = now.Add(600 * time.Millisecond)
	if a := query(); a.Hdr.Ttl != 30 || upstreamQueries.Load() != 2 {
		t.Fatalf("expired answer TTL=%d upstream=%d, want fresh TTL 30", a.Hdr.Ttl, upstreamQueries.Load())
	}
}

func TestConfigDefaults(t *testing.T) {
	srv, err := New(Config{})
	if err != nil {
		t.Fatalf("default config rejected: %v", err)
	}
	cfg := srv.cfg
	if len(cfg.Listen) != 1 || cfg.Listen[0] != "127.0.0.1:5354" {
		t.Fatalf("default listen = %v", cfg.Listen)
	}
	if cfg.Primary != "127.0.0.1:53" {
		t.Fatalf("default primary = %q", cfg.Primary)
	}
	if len(cfg.Upstreams) != 2 || cfg.Upstreams[0] != "1.1.1.1:53" || cfg.Upstreams[1] != "8.8.8.8:53" {
		t.Fatalf("default upstreams = %v", cfg.Upstreams)
	}
	if cfg.Synthetic.String() != "198.19.0.1" || cfg.SyntheticTTL != 30*time.Second || cfg.Timeout != 5*time.Second || cfg.ECSSubnet != "" {
		t.Fatalf("unexpected remaining defaults: %+v", cfg)
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := New(Config{Synthetic: netip.MustParseAddr("2001:db8::1")}); err == nil {
		t.Fatal("IPv6 synthetic address should be rejected")
	}
	if _, err := New(Config{Synthetic: netip.MustParseAddr("198.19.0.1"), Upstreams: []string{"8.8.8.8:53"}, Primary: "127.0.0.1:5353", SyntheticTTL: time.Second}); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}
