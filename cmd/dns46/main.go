package main

import (
	"context"
	"flag"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lunzima/sniproxy/v2/pkg/dns46"
)

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func main() {
	listen := flag.String("listen", "127.0.0.1:5354", "comma-separated UDP/TCP listen addresses")
	primary := flag.String("primary", "127.0.0.1:53", "primary recursive DNS server that filters AAAA (for example dnsmasq)")
	upstreams := flag.String("upstreams", "1.1.1.1:53,8.8.8.8:53", "unfiltered upstream DNS servers for AAAA")
	synthetic := flag.String("synthetic", "198.19.0.1", "synthetic IPv4 address returned for AAAA-only names")
	ttl := flag.Duration("synthetic-ttl", 30*time.Second, "maximum TTL for synthesized A records")
	timeout := flag.Duration("timeout", 5*time.Second, "per-query DNS timeout")
	ecsSubnet := flag.String("ecs-subnet", "", "EDNS0 Client Subnet prefix for AAAA upstream queries, e.g. 203.0.113.10/32")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		println("dns46 v1")
		return
	}
	synth, err := netip.ParseAddr(*synthetic)
	if err != nil {
		log.Fatalf("invalid -synthetic: %v", err)
	}
	srv, err := dns46.New(dns46.Config{
		Listen:       splitList(*listen),
		Primary:      *primary,
		Upstreams:    splitList(*upstreams),
		Synthetic:    synth,
		SyntheticTTL: *ttl,
		Timeout:      *timeout,
		ECSSubnet:    *ecsSubnet,
	})
	if err != nil {
		log.Fatalf("dns46 config: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx); err != nil {
		log.Fatalf("dns46: %v", err)
	}
}
