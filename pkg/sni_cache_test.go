package sniproxy

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type countingResolver struct {
	mu    sync.Mutex
	calls int
	addrs domainAddrs
	err   error
}

func (r *countingResolver) resolveDomainAddrs(domain string) (domainAddrs, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.err != nil {
		return domainAddrs{}, r.err
	}
	return r.addrs, nil
}

func (r *countingResolver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func newTestDNSCache(resolver addressResolver, now *time.Time) *dnsAnswerCache {
	cache := newDNSAnswerCache(resolver)
	cache.now = func() time.Time { return *now }
	return cache
}

func TestDNSCacheSuccessPromotesToTwoMinutes(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	res := &countingResolver{addrs: domainAddrs{A: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}}
	cache := newTestDNSCache(res, &now)

	addrs, first, err := cache.resolve("Example.COM.")
	if err != nil || len(addrs.A) != 1 || first == nil {
		t.Fatalf("first resolve = %v, %v", addrs, err)
	}
	now = now.Add(999 * time.Millisecond)
	if _, entry, _ := cache.resolve("example.com"); entry != first {
		t.Fatal("short-TTL entry was not reused before one second")
	}
	if res.count() != 1 {
		t.Fatalf("resolver calls = %d, want 1", res.count())
	}

	now = now.Add(2 * time.Millisecond)
	_, refreshed, _ := cache.resolve("example.com")
	if refreshed == first || res.count() != 2 {
		t.Fatalf("expired short-TTL entry was not refreshed: calls=%d", res.count())
	}
	cache.markSuccess(refreshed)

	now = now.Add(120*time.Second - time.Millisecond)
	if _, entry, _ := cache.resolve("EXAMPLE.com"); entry != refreshed || res.count() != 2 {
		t.Fatalf("success entry expired before two minutes: calls=%d", res.count())
	}
	now = now.Add(time.Millisecond)
	if _, entry, _ := cache.resolve("example.com"); entry == refreshed || res.count() != 3 {
		t.Fatalf("success entry outlived two minutes: calls=%d", res.count())
	}
}

func TestDNSCacheFailureExpiresAfterOneSecond(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	res := &countingResolver{addrs: domainAddrs{A: []netip.Addr{netip.MustParseAddr("192.0.2.2")}}}
	cache := newTestDNSCache(res, &now)

	_, entry, err := cache.resolve("fail.example")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(999 * time.Millisecond)
	if _, got, _ := cache.resolve("fail.example"); got != entry || res.count() != 1 {
		t.Fatal("failed entry was not reused for about one second")
	}
	now = now.Add(2 * time.Millisecond)
	if _, got, _ := cache.resolve("fail.example"); got == entry || res.count() != 2 {
		t.Fatal("failed entry did not expire after about one second")
	}
}

func TestDNSCacheFailureDoesNotShortenConfirmedEntry(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	res := &countingResolver{addrs: domainAddrs{A: []netip.Addr{netip.MustParseAddr("192.0.2.3")}}}
	cache := newTestDNSCache(res, &now)

	_, entry, _ := cache.resolve("confirmed.example")
	cache.markSuccess(entry)
	now = now.Add(30 * time.Second)
	cache.markFailure(entry)
	now = now.Add(89*time.Second + 999*time.Millisecond)
	if _, got, _ := cache.resolve("confirmed.example"); got != entry || res.count() != 1 {
		t.Fatal("confirmed entry was shortened by a later failed connection")
	}
	now = now.Add(2 * time.Millisecond)
	if _, got, _ := cache.resolve("confirmed.example"); got == entry || res.count() != 2 {
		t.Fatal("confirmed entry did not expire at its success TTL")
	}
}

func TestDNSCacheFailureNeverExtendsShortEntry(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	res := &countingResolver{addrs: domainAddrs{A: []netip.Addr{netip.MustParseAddr("192.0.2.4")}}}
	cache := newTestDNSCache(res, &now)

	_, entry, _ := cache.resolve("short.example")
	now = now.Add(800 * time.Millisecond)
	cache.markFailure(entry)
	now = now.Add(199 * time.Millisecond)
	if _, got, _ := cache.resolve("short.example"); got != entry || res.count() != 1 {
		t.Fatal("short entry did not survive to the end of its original one-second window")
	}
	now = now.Add(2 * time.Millisecond)
	if _, got, _ := cache.resolve("short.example"); got == entry || res.count() != 2 {
		t.Fatal("failed connection extended the short entry beyond its original one-second window")
	}

	_, late, _ := cache.resolve("late.example")
	now = now.Add(1500 * time.Millisecond)
	cache.markFailure(late)
	if _, got, _ := cache.resolve("late.example"); got == late || res.count() != 4 {
		t.Fatal("a late failure revived an expired entry")
	}
}

func TestDNSCacheStaleCompletionDoesNotPromoteReplacement(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	res := &countingResolver{addrs: domainAddrs{A: []netip.Addr{netip.MustParseAddr("192.0.2.4")}}}
	cache := newTestDNSCache(res, &now)

	_, oldEntry, _ := cache.resolve("stale.example")
	now = now.Add(1001 * time.Millisecond)
	_, newEntry, _ := cache.resolve("stale.example")
	if oldEntry == newEntry || res.count() != 2 {
		t.Fatal("expected replacement entry")
	}
	cache.markSuccess(oldEntry)
	now = now.Add(1001 * time.Millisecond)
	if _, got, _ := cache.resolve("stale.example"); got == newEntry || res.count() != 3 {
		t.Fatal("stale success promoted the replacement entry")
	}
}

func TestDNSCacheCachesResolutionErrorsBriefly(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	res := &countingResolver{err: errors.New("dns failure")}
	cache := newTestDNSCache(res, &now)

	if _, _, err := cache.resolve("broken.example"); err == nil {
		t.Fatal("expected resolver error")
	}
	now = now.Add(500 * time.Millisecond)
	if _, _, err := cache.resolve("broken.example"); err == nil || res.count() != 1 {
		t.Fatalf("negative entry was not reused: calls=%d err=%v", res.count(), err)
	}
	now = now.Add(600 * time.Millisecond)
	if _, _, err := cache.resolve("broken.example"); err == nil || res.count() != 2 {
		t.Fatalf("negative entry did not expire: calls=%d err=%v", res.count(), err)
	}
}

type blockingResolver struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
	addrs   domainAddrs
}

func (r *blockingResolver) resolveDomainAddrs(domain string) (domainAddrs, error) {
	r.calls.Add(1)
	close(r.started)
	<-r.release
	return r.addrs, nil
}

func TestDNSCacheCoalescesConcurrentResolutions(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	res := &blockingResolver{
		started: make(chan struct{}),
		release: make(chan struct{}),
		addrs:   domainAddrs{A: []netip.Addr{netip.MustParseAddr("192.0.2.5")}},
	}
	cache := newTestDNSCache(res, &now)

	const waiters = 8
	type result struct {
		entry *dnsCacheEntry
		err   error
	}
	results := make(chan result, waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			_, entry, err := cache.resolve("burst.example")
			results <- result{entry, err}
		}()
	}
	<-res.started
	time.Sleep(10 * time.Millisecond)
	close(res.release)

	first := <-results
	if first.err != nil || first.entry == nil {
		t.Fatalf("first result = %v", first.err)
	}
	for i := 1; i < waiters; i++ {
		if got := <-results; got.err != nil || got.entry != first.entry {
			t.Fatalf("waiter %d got a different entry or error: %v", i, got.err)
		}
	}
	if res.calls.Load() != 1 {
		t.Fatalf("resolver calls = %d, want 1", res.calls.Load())
	}
}

func TestDNSCacheKeepsEntryPromotedDuringRefresh(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	res := &blockingResolver{
		started: make(chan struct{}),
		release: make(chan struct{}),
		addrs:   domainAddrs{A: []netip.Addr{netip.MustParseAddr("192.0.2.6")}},
	}
	cache := newTestDNSCache(res, &now)
	// Seed the cache through a normal synchronous resolve first.
	syncRes := &countingResolver{addrs: domainAddrs{A: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}}
	cache.resolver = syncRes
	_, oldEntry, _ := cache.resolve("refresh.example")
	now = now.Add(1001 * time.Millisecond)
	cache.resolver = res

	done := make(chan *dnsCacheEntry, 1)
	go func() {
		_, entry, _ := cache.resolve("refresh.example")
		done <- entry
	}()
	<-res.started
	cache.markSuccess(oldEntry)
	close(res.release)
	if got := <-done; got != oldEntry {
		t.Fatal("refresh discarded the entry promoted while its query was in flight")
	}
	now = now.Add(119 * time.Second)
	if _, entry, _ := cache.resolve("refresh.example"); entry != oldEntry {
		t.Fatal("promoted entry did not survive the refresh result")
	}
}
