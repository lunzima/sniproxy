package sniproxy

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/miekg/dns"
)

type domainAddrs struct {
	A    []netip.Addr
	AAAA []netip.Addr
}

func (dnsc *DNSClient) lookupAddresses(domain string, qtype uint16) ([]netip.Addr, error) {
	name := dns.Fqdn(domain)
	for depth := 0; depth <= maxCNAMEDepth; depth++ {
		answers, err := dnsc.PerformExternalAQuery(name, qtype)
		if err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		var next string
		for _, rr := range answers {
			switch v := rr.(type) {
			case *dns.A:
				if qtype != dns.TypeA || v.A == nil {
					continue
				}
				if v4 := v.A.To4(); v4 != nil {
					addrs = append(addrs, netip.AddrFrom4([4]byte(v4)))
				}
			case *dns.AAAA:
				if qtype != dns.TypeAAAA {
					continue
				}
				if v6 := v.AAAA.To16(); v6 != nil {
					addrs = append(addrs, netip.AddrFrom16([16]byte(v6)))
				}
			case *dns.CNAME:
				if next == "" {
					next = v.Target
				}
			}
		}
		if len(addrs) > 0 {
			return dedupeAddrs(addrs), nil
		}
		if next == "" {
			return nil, nil
		}
		name = dns.Fqdn(next)
	}
	return nil, fmt.Errorf("CNAME recursion limit exceeded for %s", domain)
}

func dedupeAddrs(in []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(in))
	out := make([]netip.Addr, 0, len(in))
	for _, a := range in {
		a = a.Unmap()
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}

// resolveDomainAddrs queries the unfiltered upstream for A and AAAA records.
// The primary resolver filters AAAA and must not be used here.
func (dnsc *DNSClient) resolveDomainAddrs(domain string) (domainAddrs, error) {
	var out domainAddrs
	var aaaaErr, aErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		out.AAAA, aaaaErr = dnsc.lookupAddresses(domain, dns.TypeAAAA)
	}()
	go func() {
		defer wg.Done()
		out.A, aErr = dnsc.lookupAddresses(domain, dns.TypeA)
	}()
	wg.Wait()
	if len(out.A) == 0 && len(out.AAAA) == 0 {
		if aaaaErr != nil || aErr != nil {
			return out, errors.Join(aaaaErr, aErr)
		}
		return out, fmt.Errorf("no A or AAAA records for %s", domain)
	}
	return out, nil
}

// upstreamMaxCandidates bounds dial attempts per lookup.
const upstreamMaxCandidates = 8

// chooseUpstreams orders candidates by preference. Both families exist:
// preferred first address, other family first address, then alternate.
func chooseUpstreams(addrs domainAddrs, preferred string) ([]netip.Addr, error) {
	var first, second []netip.Addr
	switch ParseIPVersion(preferred) {
	case IPVersionIPv4Only:
		first = addrs.A
	case IPVersionIPv6Only:
		first = addrs.AAAA
	case IPVersionIPv4Preferred:
		first, second = addrs.A, addrs.AAAA
	default:
		first, second = addrs.AAAA, addrs.A
	}

	if len(first) == 0 && len(second) == 0 {
		return nil, fmt.Errorf("no usable upstream address")
	}
	out := make([]netip.Addr, 0, upstreamMaxCandidates)
	for i := 0; len(out) < upstreamMaxCandidates && (i < len(first) || i < len(second)); i++ {
		if i < len(first) {
			out = append(out, first[i].Unmap())
		}
		if i < len(second) && len(out) < upstreamMaxCandidates {
			out = append(out, second[i].Unmap())
		}
	}
	return out, nil
}
