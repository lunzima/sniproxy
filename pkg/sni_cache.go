package sniproxy

import (
	"strings"
	"sync"
	"time"
)

const (
	dnsCacheSuccessTTL = 120 * time.Second
	dnsCacheFailureTTL = time.Second
	dnsCacheMaxEntries = 4096
)

type dnsCacheEntry struct {
	key       string
	addrs     domainAddrs
	err       error
	expires   time.Time
	confirmed bool
}

type dnsCacheCall struct {
	done  chan struct{}
	addrs domainAddrs
	entry *dnsCacheEntry
	err   error
}

// dnsAnswerCache caches A/AAAA answers per name; confirmed entries live for 120s,
// unconfirmed and failed entries for 1s.
type dnsAnswerCache struct {
	resolver addressResolver
	now      func() time.Time

	mu       sync.Mutex
	entries  map[string]*dnsCacheEntry
	inflight map[string]*dnsCacheCall
}

func newDNSAnswerCache(resolver addressResolver) *dnsAnswerCache {
	return &dnsAnswerCache{
		resolver: resolver,
		now:      time.Now,
		entries:  make(map[string]*dnsCacheEntry),
		inflight: make(map[string]*dnsCacheCall),
	}
}

func dnsCacheKey(domain string) string {
	return strings.ToLower(strings.TrimSuffix(domain, "."))
}

func (c *dnsAnswerCache) resolve(domain string) (domainAddrs, *dnsCacheEntry, error) {
	key := dnsCacheKey(domain)
	now := c.now()
	c.mu.Lock()
	if entry := c.entries[key]; entry != nil && now.Before(entry.expires) {
		c.mu.Unlock()
		return entry.addrs, entry, entry.err
	}
	if call := c.inflight[key]; call != nil {
		c.mu.Unlock()
		<-call.done
		return call.addrs, call.entry, call.err
	}
	call := &dnsCacheCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	addrs, err := c.resolver.resolveDomainAddrs(domain)
	now = c.now()
	entry := &dnsCacheEntry{key: key, addrs: addrs, err: err, expires: now.Add(dnsCacheFailureTTL)}

	c.mu.Lock()
	result := entry
	// Keep an entry confirmed by a handshake while this refresh was in flight.
	if current := c.entries[key]; current != nil && current.confirmed && now.Before(current.expires) {
		result = current
	} else {
		for k, old := range c.entries {
			if !now.Before(old.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= dnsCacheMaxEntries {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
		c.entries[key] = entry
	}
	delete(c.inflight, key)
	call.addrs = result.addrs
	call.entry = result
	call.err = result.err
	close(call.done)
	c.mu.Unlock()
	return result.addrs, result, result.err
}

func (c *dnsAnswerCache) markSuccess(entry *dnsCacheEntry) {
	if entry == nil {
		return
	}
	c.mu.Lock()
	if c.entries[entry.key] == entry {
		entry.confirmed = true
		entry.expires = c.now().Add(dnsCacheSuccessTTL)
	}
	c.mu.Unlock()
}

// markFailure shortens an unconfirmed entry; confirmed entries are never demoted.
func (c *dnsAnswerCache) markFailure(entry *dnsCacheEntry) {
	if entry == nil {
		return
	}
	c.mu.Lock()
	if c.entries[entry.key] == entry && !entry.confirmed {
		if expires := c.now().Add(dnsCacheFailureTTL); expires.Before(entry.expires) {
			entry.expires = expires
		}
	}
	c.mu.Unlock()
}
