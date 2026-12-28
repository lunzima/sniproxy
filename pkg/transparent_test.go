package sniproxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/rs/zerolog"
)

type fakeResolver map[string]domainAddrs

func (f fakeResolver) resolveDomainAddrs(domain string) (domainAddrs, error) {
	if a, ok := f[domain]; ok {
		return a, nil
	}
	return domainAddrs{}, errors.New("not found")
}

func newResolverTargetTestServer(r addressResolver, cfg Config) *transparentServer {
	if cfg.PreferredVersion == "" {
		cfg.PreferredVersion = "ipv6"
	}
	return &transparentServer{
		c:        &cfg,
		log:      zerolog.Nop(),
		cache:    newDNSAnswerCache(r),
		repaired: metrics.NewCounter(),
		rejected: metrics.NewCounter(),
	}
}

func TestResolveTargetRepairsDestination(t *testing.T) {
	res := fakeResolver{
		"dual.example":  {A: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, AAAA: []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
		"only4.example": {A: []netip.Addr{netip.MustParseAddr("192.0.2.4")}},
	}
	s := newResolverTargetTestServer(res, Config{})
	orig := netip.MustParseAddrPort("198.19.0.1:443")

	targets, _, err := s.resolveTargets("dual.example", orig, "tcp")
	if err != nil || len(targets) != 2 || targets[0] != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("dual targets = %v, %v", targets, err)
	}
	if s.repaired.Count() != 1 {
		t.Fatalf("repaired counter = %d, want 1", s.repaired.Count())
	}

	targets, _, err = s.resolveTargets("only4.example", orig, "quic")
	if err != nil || len(targets) != 1 || targets[0] != netip.MustParseAddr("192.0.2.4") {
		t.Fatalf("only4 targets = %v, %v", targets, err)
	}
	if s.repaired.Count() != 2 {
		t.Fatalf("repaired counter = %d, want 2", s.repaired.Count())
	}

	if _, _, err := s.resolveTargets("missing.example", orig, "tcp"); err == nil {
		t.Fatal("missing domain should fail")
	}
}

func TestResolveTargetVersionRules(t *testing.T) {
	res := fakeResolver{
		"only6.example": {AAAA: []netip.Addr{netip.MustParseAddr("2001:db8::6")}},
	}
	orig := netip.MustParseAddrPort("198.19.0.1:443")

	s := newResolverTargetTestServer(res, Config{PreferredVersion: "ipv6only"})
	if targets, _, err := s.resolveTargets("only6.example", orig, "tcp"); err != nil || len(targets) != 1 || targets[0] != netip.MustParseAddr("2001:db8::6") {
		t.Fatalf("ipv6only targets = %v, %v", targets, err)
	}

	s = newResolverTargetTestServer(res, Config{PreferredVersion: "ipv4only"})
	if _, _, err := s.resolveTargets("only6.example", orig, "tcp"); err == nil {
		t.Fatal("ipv4only without A should fail")
	}
}

func TestResolveTargetRejectsSelfWhenDisallowed(t *testing.T) {
	res := fakeResolver{
		"self.example": {A: []netip.Addr{netip.MustParseAddr("203.0.113.9")}},
	}
	orig := netip.MustParseAddrPort("198.19.0.1:443")
	s := newResolverTargetTestServer(res, Config{PreferredVersion: "ipv4only", PublicIPv4: "203.0.113.9"})
	if _, _, err := s.resolveTargets("self.example", orig, "tcp"); err == nil {
		t.Fatal("resolved public self IP should be rejected")
	}
	s.c.AllowConnToLocal = true
	if targets, _, err := s.resolveTargets("self.example", orig, "tcp"); err != nil || len(targets) != 1 || targets[0] != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("allow_conn_to_local targets = %v, %v", targets, err)
	}
}

func TestResolveTargetUsesSNIDNSAlias(t *testing.T) {
	res := fakeResolver{
		"real.example": {A: []netip.Addr{netip.MustParseAddr("192.0.2.50")}},
	}
	cfg := Config{PreferredVersion: "ipv4only"}
	if err := cfg.SetSNIDNSAliases(map[string]string{"alias.example": "real.example"}); err != nil {
		t.Fatal(err)
	}
	s := newResolverTargetTestServer(res, cfg)
	targets, _, err := s.resolveTargets("ALIAS.example", netip.MustParseAddrPort("198.19.0.1:443"), "tcp")
	if err != nil || len(targets) != 1 || targets[0] != netip.MustParseAddr("192.0.2.50") {
		t.Fatalf("aliased targets = %v, %v", targets, err)
	}
}

func TestDialUpstreamTCPFallsBackToNextAddress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port

	s := newResolverTargetTestServer(fakeResolver{}, Config{})
	conn, target, err := s.dialUpstreamTCP([]netip.Addr{
		netip.MustParseAddr("127.0.0.2"),
		netip.MustParseAddr("127.0.0.1"),
	}, uint16(port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if target != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("fallback target = %v, want 127.0.0.1", target)
	}
}

func TestServeTCPRejectsWhenConnectionLimitReached(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Transparent: TransparentConfig{Enabled: true, TCPMaxConnections: 1}}
	s := newTransparentServer(&cfg, zerolog.Nop())
	rejectedBefore := s.rejected.Count()
	s.tcpListener = ln
	s.tcpSlots <- struct{}{}

	done := make(chan struct{})
	go func() {
		_ = s.serveTCP()
		close(done)
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("connection above the limit was not rejected")
	}
	_ = conn.Close()
	if got := s.rejected.Count() - rejectedBefore; got != 1 {
		t.Fatalf("rejected delta = %d, want 1", got)
	}
	_ = ln.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serveTCP did not stop after listener close")
	}
}

type originalDstConn struct {
	net.Conn
	local net.Addr
}

func (c *originalDstConn) LocalAddr() net.Addr { return c.local }

type recordedTCPDial struct {
	targets []netip.Addr
	port    uint16
}

func TestHandleTCPPassthroughsNonTLS(t *testing.T) {
	origDst := netip.MustParseAddrPort("203.0.113.10:443")
	tests := []struct {
		name   string
		prefix []byte
	}{
		{name: "not tls", prefix: []byte("HELLO")},
		{name: "wrong handshake type", prefix: []byte{0x16, 0x03, 0x01, 0x00, 0x02, 0x02, 0x00}},
		{name: "malformed client hello", prefix: []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, proxySide := net.Pipe()
			defer func() { _ = client.Close() }()
			conn := &originalDstConn{Conn: proxySide, local: net.TCPAddrFromAddrPort(origDst)}

			dialConn, upstreamPeer := net.Pipe()
			defer func() { _ = upstreamPeer.Close() }()
			calls := make(chan recordedTCPDial, 1)
			dial := func(targets []netip.Addr, port uint16) (net.Conn, netip.Addr, error) {
				calls <- recordedTCPDial{targets: append([]netip.Addr(nil), targets...), port: port}
				return dialConn, targets[0], nil
			}

			s := newTransparentServer(&Config{}, zerolog.Nop())
			proxiedBefore, rejectedBefore := s.proxiedTCP.Count(), s.rejected.Count()
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.handleTCPWithDialer(conn, dial)
			}()
			go func() { _, _ = client.Write(tc.prefix) }()

			got := make([]byte, len(tc.prefix))
			if _, err := io.ReadFull(upstreamPeer, got); err != nil {
				t.Fatalf("upstream did not receive original prefix: %v", err)
			}
			if !bytes.Equal(got, tc.prefix) {
				t.Fatalf("upstream got %x, want %x", got, tc.prefix)
			}

			reply := []byte("raw-response")
			go func() { _, _ = upstreamPeer.Write(reply) }()
			gotReply := make([]byte, len(reply))
			if _, err := io.ReadFull(client, gotReply); err != nil {
				t.Fatalf("client did not receive raw response: %v", err)
			}
			if !bytes.Equal(gotReply, reply) {
				t.Fatalf("client got %q, want %q", gotReply, reply)
			}

			select {
			case call := <-calls:
				if len(call.targets) != 1 || call.targets[0] != origDst.Addr() || call.port != origDst.Port() {
					t.Fatalf("dialed %v:%d, want original destination %v", call.targets, call.port, origDst)
				}
			default:
				t.Fatal("passthrough dial was not called")
			}
			_ = client.Close()
			_ = upstreamPeer.Close()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("handleTCP did not finish after closing passthrough peers")
			}
			if got := s.proxiedTCP.Count() - proxiedBefore; got != 1 {
				t.Fatalf("proxied delta = %d, want 1", got)
			}
			if got := s.rejected.Count() - rejectedBefore; got != 0 {
				t.Fatalf("rejected delta = %d, want 0", got)
			}
		})
	}
}

func boolPtr(v bool) *bool { return &v }

func TestTransparentPassthroughSwitches(t *testing.T) {
	var cfg TransparentConfig
	if !cfg.tcpPassthroughEnabled() || !cfg.udpPassthroughEnabled() {
		t.Fatal("passthrough must default to enabled when switches are unset")
	}
	cfg.TCPPassthrough = boolPtr(false)
	cfg.UDPPassthrough = boolPtr(false)
	if cfg.tcpPassthroughEnabled() || cfg.udpPassthroughEnabled() {
		t.Fatal("explicit false must disable passthrough")
	}
	cfg.TCPPassthrough = boolPtr(true)
	cfg.UDPPassthrough = boolPtr(true)
	if !cfg.tcpPassthroughEnabled() || !cfg.udpPassthroughEnabled() {
		t.Fatal("explicit true must enable passthrough")
	}
}

func TestHandleTCPPassthroughCanBeDisabled(t *testing.T) {
	origDst := netip.MustParseAddrPort("203.0.113.10:443")
	client, proxySide := net.Pipe()
	defer func() { _ = client.Close() }()
	conn := &originalDstConn{Conn: proxySide, local: net.TCPAddrFromAddrPort(origDst)}

	calls := make(chan recordedTCPDial, 1)
	dial := func(targets []netip.Addr, port uint16) (net.Conn, netip.Addr, error) {
		calls <- recordedTCPDial{targets: append([]netip.Addr(nil), targets...), port: port}
		return nil, netip.Addr{}, errors.New("unexpected dial")
	}
	cfg := Config{Transparent: TransparentConfig{TCPPassthrough: boolPtr(false)}}
	s := newTransparentServer(&cfg, zerolog.Nop())
	proxiedBefore, rejectedBefore := s.proxiedTCP.Count(), s.rejected.Count()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleTCPWithDialer(conn, dial)
	}()
	go func() { _, _ = client.Write([]byte("HELLO")) }()
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("disabled tcp passthrough was not rejected")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleTCP did not reject disabled tcp passthrough")
	}
	select {
	case call := <-calls:
		t.Fatalf("disabled tcp passthrough dialed %v:%d, want no dial", call.targets, call.port)
	default:
	}
	if got := s.proxiedTCP.Count() - proxiedBefore; got != 0 {
		t.Fatalf("proxied delta = %d, want 0", got)
	}
	if got := s.rejected.Count() - rejectedBefore; got != 1 {
		t.Fatalf("rejected delta = %d, want 1", got)
	}
}

func TestHandleTCPPassthroughRejectsLocalDestinationByDefault(t *testing.T) {
	origDst := netip.MustParseAddrPort("192.168.1.10:443")
	client, proxySide := net.Pipe()
	defer func() { _ = client.Close() }()
	conn := &originalDstConn{Conn: proxySide, local: net.TCPAddrFromAddrPort(origDst)}

	calls := make(chan recordedTCPDial, 1)
	dial := func(targets []netip.Addr, port uint16) (net.Conn, netip.Addr, error) {
		calls <- recordedTCPDial{targets: append([]netip.Addr(nil), targets...), port: port}
		return nil, netip.Addr{}, errors.New("unexpected dial")
	}
	s := newTransparentServer(&Config{}, zerolog.Nop())
	proxiedBefore, rejectedBefore := s.proxiedTCP.Count(), s.rejected.Count()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleTCPWithDialer(conn, dial)
	}()
	go func() { _, _ = client.Write([]byte("HELLO")) }()
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("local passthrough destination was not rejected")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleTCP did not reject local passthrough destination")
	}
	select {
	case call := <-calls:
		t.Fatalf("local passthrough dialed %v:%d, want no dial", call.targets, call.port)
	default:
	}
	if got := s.proxiedTCP.Count() - proxiedBefore; got != 0 {
		t.Fatalf("proxied delta = %d, want 0", got)
	}
	if got := s.rejected.Count() - rejectedBefore; got != 1 {
		t.Fatalf("rejected delta = %d, want 1", got)
	}
}

func TestHandleTCPServerFirstPassesThrough(t *testing.T) {
	origDst := netip.MustParseAddrPort("203.0.113.10:443")
	client, proxySide := net.Pipe()
	defer func() { _ = client.Close() }()
	conn := &originalDstConn{Conn: proxySide, local: net.TCPAddrFromAddrPort(origDst)}

	dialConn, upstreamPeer := net.Pipe()
	defer func() { _ = upstreamPeer.Close() }()
	calls := make(chan recordedTCPDial, 1)
	dial := func(targets []netip.Addr, port uint16) (net.Conn, netip.Addr, error) {
		calls <- recordedTCPDial{targets: append([]netip.Addr(nil), targets...), port: port}
		return dialConn, targets[0], nil
	}
	s := newTransparentServer(&Config{}, zerolog.Nop())
	proxiedBefore, rejectedBefore := s.proxiedTCP.Count(), s.rejected.Count()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleTCPWithDialer(conn, dial)
	}()
	// The client sends nothing, like SSH on a non-standard port. The upstream
	// server speaks first and its banner must reach the client.
	banner := []byte("SSH-2.0-TEST\r\n")
	go func() { _, _ = upstreamPeer.Write(banner) }()
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len(banner))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("client did not receive server-first banner: %v", err)
	}
	if !bytes.Equal(got, banner) {
		t.Fatalf("banner = %q, want %q", got, banner)
	}
	select {
	case call := <-calls:
		if len(call.targets) != 1 || call.targets[0] != origDst.Addr() || call.port != origDst.Port() {
			t.Fatalf("dialed %v:%d, want original destination %v", call.targets, call.port, origDst)
		}
	default:
		t.Fatal("server-first passthrough dial was not called")
	}
	_ = client.Close()
	_ = upstreamPeer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleTCP did not finish after closing server-first peers")
	}
	if got := s.proxiedTCP.Count() - proxiedBefore; got != 1 {
		t.Fatalf("proxied delta = %d, want 1", got)
	}
	if got := s.rejected.Count() - rejectedBefore; got != 0 {
		t.Fatalf("rejected delta = %d, want 0", got)
	}
}

func TestHandleTCPStillProxiesValidSNI(t *testing.T) {
	origDst := netip.MustParseAddrPort("203.0.113.10:443")
	resolved := netip.MustParseAddr("203.0.113.20")
	hello := buildClientHello("example.com")

	client, proxySide := net.Pipe()
	defer func() { _ = client.Close() }()
	conn := &originalDstConn{Conn: proxySide, local: net.TCPAddrFromAddrPort(origDst)}
	dialConn, upstreamPeer := net.Pipe()
	defer func() { _ = upstreamPeer.Close() }()

	calls := make(chan recordedTCPDial, 1)
	dial := func(targets []netip.Addr, port uint16) (net.Conn, netip.Addr, error) {
		calls <- recordedTCPDial{targets: append([]netip.Addr(nil), targets...), port: port}
		return dialConn, targets[0], nil
	}
	cfg := Config{PreferredVersion: "ipv4only"}
	s := newTransparentServer(&cfg, zerolog.Nop())
	s.cache = newDNSAnswerCache(fakeResolver{"example.com": {A: []netip.Addr{resolved}}})
	proxiedBefore, rejectedBefore := s.proxiedTCP.Count(), s.rejected.Count()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleTCPWithDialer(conn, dial)
	}()
	go func() { _, _ = client.Write(hello) }()

	got := make([]byte, len(hello))
	if _, err := io.ReadFull(upstreamPeer, got); err != nil {
		t.Fatalf("resolved upstream did not receive client hello: %v", err)
	}
	if !bytes.Equal(got, hello) {
		t.Fatal("client hello bytes changed on SNI proxy path")
	}
	select {
	case call := <-calls:
		if len(call.targets) != 1 || call.targets[0] != resolved || call.port != 443 {
			t.Fatalf("dialed %v:%d, want %v:443", call.targets, call.port, resolved)
		}
	case <-time.After(time.Second):
		t.Fatal("SNI proxy dial was not called")
	}
	_ = client.Close()
	_ = upstreamPeer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleTCP did not finish after closing SNI path peers")
	}
	if got := s.proxiedTCP.Count() - proxiedBefore; got != 1 {
		t.Fatalf("proxied delta = %d, want 1", got)
	}
	if got := s.rejected.Count() - rejectedBefore; got != 0 {
		t.Fatalf("rejected delta = %d, want 0", got)
	}
}

func TestTLSHandshakeWatcherRequiresClientAndServerCompletion(t *testing.T) {
	var fired atomic.Int32
	w := newTLSHandshakeWatcher(func() { fired.Add(1) })
	serverHello := []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}
	w.observeServer(serverHello[:3])
	w.observeServer(serverHello[3:])
	w.observeServer([]byte{0x17, 0x03, 0x03, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd})
	if fired.Load() != 0 {
		t.Fatal("server data without a client response must not complete the handshake")
	}

	w.observeClient([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01})
	if fired.Load() != 0 {
		t.Fatal("client response alone must not complete the handshake")
	}
	w.observeClient([]byte{0x17, 0x03, 0x03, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44})
	if fired.Load() != 0 {
		t.Fatal("client Finished alone must not complete the handshake")
	}
	w.observeServer([]byte{0x17, 0x03, 0x03, 0x00, 0x04, 0x55, 0x66, 0x77, 0x88})
	if fired.Load() != 1 {
		t.Fatalf("completed handshake callbacks = %d, want 1", fired.Load())
	}
	w.observeServer([]byte{0x17, 0x03, 0x03, 0x00, 0x04, 0x99, 0xaa, 0xbb, 0xcc})
	if fired.Load() != 1 {
		t.Fatalf("callback fired more than once: %d", fired.Load())
	}
}

func TestTLSHandshakeWatcherRejectsAlertAndPlaintext(t *testing.T) {
	var fired atomic.Int32
	w := newTLSHandshakeWatcher(func() { fired.Add(1) })
	w.observeServer([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00})
	w.observeClient([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
	w.observeServer([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
	if fired.Load() != 0 {
		t.Fatal("TLS alert must not count as a completed handshake")
	}

	plain := newTLSHandshakeWatcher(func() { fired.Add(1) })
	plain.observeServer([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	plain.observeClient([]byte{0x17, 0x03, 0x03, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44})
	plain.observeServer([]byte("hello"))
	if fired.Load() != 0 {
		t.Fatal("plaintext upstream must not count as TLS")
	}

	postAlert := newTLSHandshakeWatcher(func() { fired.Add(1) })
	postAlert.observeServer([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00})
	postAlert.observeClient([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x0b, 0x00, 0x00, 0x00})
	postAlert.observeServer([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
	if fired.Load() != 0 {
		t.Fatal("server alert after the client reply must not count as success")
	}
}

func TestTLSHandshakeWatcherSkipsPostReplyCCS(t *testing.T) {
	var fired atomic.Int32
	w := newTLSHandshakeWatcher(func() { fired.Add(1) })
	w.observeServer([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00})
	w.observeClient([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x16, 0x03, 0x03, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd})
	w.observeServer([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01})
	if fired.Load() != 0 {
		t.Fatal("ChangeCipherSpec alone must not complete the handshake")
	}
	w.observeServer([]byte{0x17, 0x03, 0x03, 0x00, 0x04, 0x55, 0x66, 0x77, 0x88})
	if fired.Load() != 1 {
		t.Fatalf("handshake completion callbacks = %d, want 1", fired.Load())
	}
}

func TestIsQUICServerResponse(t *testing.T) {
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"v1 long header", []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00}, true},
		{"v2 long header", []byte{0xd0, 0x6b, 0x33, 0x43, 0xcf, 0x00}, true},
		{"version negotiation", []byte{0x80, 0x00, 0x00, 0x00, 0x00, 0x00}, false},
		{"short header", []byte{0x40, 0x01, 0x02, 0x03, 0x04}, false},
		{"unknown version", []byte{0xc0, 0x00, 0x00, 0x00, 0x09, 0x00}, false},
		{"too short", []byte{0xc0, 0x00}, false},
	}
	for _, tc := range cases {
		if got := isQUICServerResponse(tc.pkt); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
