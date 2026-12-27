package dns46

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/lunzima/sniproxy/v2/pkg/ecs"
)

const (
	dns46CacheMaxEntries  = 4096
	dns46NegativeCacheTTL = 5 * time.Second
)

type aaaaCacheEntry struct {
	resp    *dns.Msg
	fetched time.Time
	ttl     time.Duration
}

type aaaaCall struct {
	done chan struct{}
	resp *dns.Msg
	err  error
}

// Config describes the DNS46 A-record synthesizer that sits in front of a primary DNS resolver.
type Config struct {
	Listen       []string
	Primary      string
	Upstreams    []string
	Synthetic    netip.Addr
	SyntheticTTL time.Duration
	Timeout      time.Duration
	ECSSubnet    string
}

func (c *Config) applyDefaults() error {
	if len(c.Listen) == 0 {
		c.Listen = []string{"127.0.0.1:5354"}
	}
	if c.Primary == "" {
		c.Primary = "127.0.0.1:53"
	}
	if len(c.Upstreams) == 0 {
		c.Upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if !c.Synthetic.IsValid() {
		c.Synthetic = netip.MustParseAddr("198.19.0.1")
	}
	c.Synthetic = c.Synthetic.Unmap()
	if !c.Synthetic.Is4() {
		return fmt.Errorf("synthetic address must be IPv4, got %s", c.Synthetic)
	}
	if c.Synthetic.IsUnspecified() || c.Synthetic.IsLoopback() || c.Synthetic.IsMulticast() {
		return fmt.Errorf("synthetic address %s is not a usable unicast IPv4 address", c.Synthetic)
	}
	if c.SyntheticTTL <= 0 {
		c.SyntheticTTL = 30 * time.Second
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if _, err := ecs.Parse(c.ECSSubnet); err != nil {
		return fmt.Errorf("invalid ecs_subnet %q: %w", c.ECSSubnet, err)
	}
	return nil
}

// Server synthesizes A records from upstream AAAA answers.
type Server struct {
	cfg Config
	now func() time.Time

	mu       sync.Mutex
	cache    map[string]aaaaCacheEntry
	inflight map[string]*aaaaCall
}

// New validates cfg, applies defaults, and returns a ready server.
func New(cfg Config) (*Server, error) {
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, now: time.Now, cache: make(map[string]aaaaCacheEntry), inflight: make(map[string]*aaaaCall)}, nil
}

// ServeDNS answers a DNS request, synthesizing an A record for AAAA-only names.
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) != 1 {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeFormatError)
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]

	network := "udp"
	if w.RemoteAddr() != nil && w.RemoteAddr().Network() == "tcp" {
		network = "tcp"
	}
	resp, err := s.exchange(network, r.Copy(), s.cfg.Primary)
	if err != nil || resp == nil {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}

	if q.Qtype != dns.TypeA || resp.Rcode != dns.RcodeSuccess || hasType(resp.Answer, dns.TypeA) {
		_ = w.WriteMsg(resp)
		return
	}

	upstream, err := s.queryAAAA(q.Name)
	if err != nil || upstream == nil || !hasType(upstream.Answer, dns.TypeAAAA) {
		_ = w.WriteMsg(resp)
		return
	}
	synth, ok := s.synthesize(r, resp, upstream)
	if !ok {
		_ = w.WriteMsg(resp)
		return
	}
	_ = w.WriteMsg(synth)
}

func (s *Server) exchange(network string, req *dns.Msg, addr string) (*dns.Msg, error) {
	c := &dns.Client{Net: network, Timeout: s.cfg.Timeout}
	resp, _, err := c.Exchange(req, addr)
	if err == nil && resp != nil && resp.Truncated && network == "udp" {
		c.Net = "tcp"
		resp, _, err = c.Exchange(req, addr)
	}
	return resp, err
}

func (s *Server) queryAAAA(name string) (*dns.Msg, error) {
	key := strings.ToLower(dns.Fqdn(name))
	if resp := s.cachedAAAA(key); resp != nil {
		return resp, nil
	}
	s.mu.Lock()
	if call := s.inflight[key]; call != nil {
		s.mu.Unlock()
		<-call.done
		return call.resp, call.err
	}
	call := &aaaaCall{done: make(chan struct{})}
	s.inflight[key] = call
	s.mu.Unlock()

	resp, err := s.queryAAAAUpstream(key)
	if err == nil && resp != nil {
		s.storeAAAA(key, resp)
	}
	s.mu.Lock()
	call.resp = resp
	call.err = err
	delete(s.inflight, key)
	close(call.done)
	s.mu.Unlock()
	return resp, err
}

func (s *Server) cachedAAAA(key string) *dns.Msg {
	s.mu.Lock()
	entry, ok := s.cache[key]
	s.mu.Unlock()
	if !ok {
		return nil
	}
	elapsed := s.now().Sub(entry.fetched)
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed >= entry.ttl {
		return nil
	}
	resp := entry.resp.Copy()
	remaining := entry.ttl - elapsed
	remainingSeconds := uint32((remaining + time.Second - 1) / time.Second)
	for _, rr := range resp.Answer {
		rr.Header().Ttl = remainingSeconds
	}
	return resp
}

func (s *Server) storeAAAA(key string, resp *dns.Msg) {
	ttl := time.Duration(0)
	if resp.Rcode == dns.RcodeSuccess {
		if hasType(resp.Answer, dns.TypeAAAA) {
			var minTTL uint32
			found := false
			for _, rr := range resp.Answer {
				switch rr.(type) {
				case *dns.CNAME, *dns.AAAA:
					if h := rr.Header(); !found || h.Ttl < minTTL {
						minTTL = h.Ttl
						found = true
					}
				}
			}
			ttl = time.Duration(minTTL) * time.Second
		} else {
			ttl = dns46NegativeCacheTTL
		}
		if ttl > s.cfg.SyntheticTTL {
			ttl = s.cfg.SyntheticTTL
		}
	}
	if ttl <= 0 {
		return
	}
	now := s.now()
	s.mu.Lock()
	for k, old := range s.cache {
		if !now.Before(old.fetched.Add(old.ttl)) {
			delete(s.cache, k)
		}
	}
	if len(s.cache) >= dns46CacheMaxEntries {
		for k := range s.cache {
			delete(s.cache, k)
			break
		}
	}
	s.cache[key] = aaaaCacheEntry{resp: resp.Copy(), fetched: now, ttl: ttl}
	s.mu.Unlock()
}

func (s *Server) queryAAAAUpstream(name string) (*dns.Msg, error) {
	var lastErr error
	var lastResp *dns.Msg
	for _, upstream := range s.cfg.Upstreams {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), dns.TypeAAAA)
		q.RecursionDesired = true
		q.SetEdns0(1232, false)
		if err := ecs.Apply(q, s.cfg.ECSSubnet); err != nil {
			return nil, err
		}
		resp, err := s.exchange("udp", q, upstream)
		if err != nil {
			lastErr = err
			continue
		}
		if resp == nil {
			continue
		}
		lastResp = resp
		if resp.Rcode == dns.RcodeSuccess && hasType(resp.Answer, dns.TypeAAAA) {
			return resp, nil
		}
	}
	if lastResp != nil {
		return lastResp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream dns server answered")
	}
	return nil, lastErr
}

func (s *Server) synthesize(req *dns.Msg, primaryResp *dns.Msg, upstream *dns.Msg) (*dns.Msg, bool) {
	maxTTL := uint32(s.cfg.SyntheticTTL / time.Second)
	if maxTTL == 0 {
		maxTTL = 1
	}
	answer := make([]dns.RR, 0, len(upstream.Answer))
	seenA := make(map[string]struct{})
	for _, rr := range upstream.Answer {
		switch v := rr.(type) {
		case *dns.CNAME:
			answer = append(answer, dns.Copy(v))
		case *dns.AAAA:
			key := strings.ToLower(v.Hdr.Name)
			if _, ok := seenA[key]; ok {
				continue
			}
			seenA[key] = struct{}{}
			ttl := v.Hdr.Ttl
			if ttl > maxTTL {
				ttl = maxTTL
			}
			answer = append(answer, &dns.A{
				Hdr: dns.RR_Header{Name: v.Hdr.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   s.cfg.Synthetic.AsSlice(),
			})
		}
	}
	if !hasType(answer, dns.TypeA) {
		return nil, false
	}
	m := new(dns.Msg)
	m.SetReply(req)
	m.Rcode = dns.RcodeSuccess
	m.RecursionAvailable = primaryResp.RecursionAvailable || upstream.RecursionAvailable
	m.AuthenticatedData = false
	m.Answer = answer
	m.Extra = primaryResp.Extra
	return m, true
}

func hasType(rrs []dns.RR, qtype uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == qtype {
			return true
		}
	}
	return false
}

// Run binds every configured UDP/TCP address and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	var servers []*dns.Server
	cleanup := func() {
		for _, srv := range servers {
			_ = srv.Shutdown()
		}
	}
	errCh := make(chan error, len(s.cfg.Listen)*2)
	for _, addr := range s.cfg.Listen {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			cleanup()
			return fmt.Errorf("dns46 listen udp %s: %w", addr, err)
		}
		srvUDP := &dns.Server{PacketConn: pc, Handler: s}
		servers = append(servers, srvUDP)
		go func() { errCh <- srvUDP.ActivateAndServe() }()

		ln, err := net.Listen("tcp", addr)
		if err != nil {
			cleanup()
			return fmt.Errorf("dns46 listen tcp %s: %w", addr, err)
		}
		srvTCP := &dns.Server{Listener: ln, Handler: s}
		servers = append(servers, srvTCP)
		go func() { errCh <- srvTCP.ActivateAndServe() }()
	}
	log.Printf("dns46 listening on %v (primary=%s upstreams=%v synthetic=%s ttl=%s)", s.cfg.Listen, s.cfg.Primary, s.cfg.Upstreams, s.cfg.Synthetic, s.cfg.SyntheticTTL)

	select {
	case <-ctx.Done():
		cleanup()
		return nil
	case err := <-errCh:
		cleanup()
		if err != nil {
			return err
		}
		return errors.New("dns46 server stopped unexpectedly")
	}
}
