package dns46

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestQueryAAAAUpstreamCoalescesConcurrentLookups(t *testing.T) {
	var upstreamQueries atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	upstreamAddr := startDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		upstreamQueries.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		m.Answer = append(m.Answer, mustRR(t, "slow.example. 300 IN AAAA 2001:db8::8"))
		_ = w.WriteMsg(m)
	})
	srv, err := New(Config{Upstreams: []string{upstreamAddr}, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	const callers = 8
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			resp, err := srv.queryAAAA("slow.example.")
			if err != nil || resp == nil || len(resp.Answer) != 1 {
				t.Errorf("queryAAAA = %v, %v", resp, err)
			}
		}()
	}
	<-started
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if got := upstreamQueries.Load(); got != 1 {
		t.Fatalf("upstream queries = %d, want 1 coalesced lookup", got)
	}
}
