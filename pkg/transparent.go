package sniproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/lunzima/sniproxy/v2/pkg/acl"
	"github.com/rcrowley/go-metrics"
	"github.com/rs/zerolog"
)

// TransparentConfig controls the TPROXY listeners.
type TransparentConfig struct {
	Enabled           bool          `yaml:"enabled"`
	TCPListen         string        `yaml:"tcp_listen"`
	UDPListen         string        `yaml:"udp_listen"`
	UDPIdleTimeout    time.Duration `yaml:"udp_idle_timeout"`
	UDPMaxSessions    int           `yaml:"udp_max_sessions"`
	TCPMaxConnections int           `yaml:"tcp_max_connections"`
	TCPPassthrough    *bool         `yaml:"tcp_passthrough"`
	UDPPassthrough    *bool         `yaml:"udp_passthrough"`
}

const (
	defaultTCPListen              = "0.0.0.0:8443"
	defaultUDPListen              = "0.0.0.0:8443"
	defaultUDPIdleTimeout         = 90 * time.Second
	defaultUDPMaxSessions         = 4096
	defaultTCPMaxConnections      = 4096
	transparentDialAttemptTimeout = 3 * time.Second
	transparentDialBudget         = 10 * time.Second
	transparentHandshakeTimeout   = 15 * time.Second
	transparentFirstByteTimeout   = time.Second
	tcpCloseDrainTimeout          = 5 * time.Second
)

func (t *TransparentConfig) applyDefaults() {
	if t.TCPListen == "" {
		t.TCPListen = defaultTCPListen
	}
	if t.UDPListen == "" {
		t.UDPListen = defaultUDPListen
	}
	if t.UDPIdleTimeout <= 0 {
		t.UDPIdleTimeout = defaultUDPIdleTimeout
	}
	if t.UDPMaxSessions <= 0 {
		t.UDPMaxSessions = defaultUDPMaxSessions
	}
	if t.TCPMaxConnections <= 0 {
		t.TCPMaxConnections = defaultTCPMaxConnections
	}
}

func (t *TransparentConfig) tcpPassthroughEnabled() bool {
	return t.TCPPassthrough == nil || *t.TCPPassthrough
}

func (t *TransparentConfig) udpPassthroughEnabled() bool {
	return t.UDPPassthrough == nil || *t.UDPPassthrough
}

func (t *TransparentConfig) validate() error {
	if !t.Enabled {
		return nil
	}
	t.applyDefaults()
	if _, _, err := net.SplitHostPort(t.TCPListen); err != nil {
		return fmt.Errorf("transparent.tcp_listen: %w", err)
	}
	if _, _, err := net.SplitHostPort(t.UDPListen); err != nil {
		return fmt.Errorf("transparent.udp_listen: %w", err)
	}
	return nil
}

type addressResolver interface {
	resolveDomainAddrs(domain string) (domainAddrs, error)
}

type tcpDialFunc func(targets []netip.Addr, port uint16) (net.Conn, netip.Addr, error)

type transparentServer struct {
	c     *Config
	log   zerolog.Logger
	cache *dnsAnswerCache

	tcpListener net.Listener
	udpConn     *net.UDPConn
	udpRelay    *udpRelay
	tcpSlots    chan struct{}

	closeOnce sync.Once

	receivedTCP metrics.Counter
	proxiedTCP  metrics.Counter
	repaired    metrics.Counter
	rejected    metrics.Counter
	quicCreated metrics.Counter
}

func newTransparentServer(c *Config, logger zerolog.Logger) *transparentServer {
	maxConns := c.Transparent.TCPMaxConnections
	if maxConns <= 0 {
		maxConns = defaultTCPMaxConnections
	}
	return &transparentServer{
		c:           c,
		log:         logger.With().Str("service", "transparent").Logger(),
		cache:       newDNSAnswerCache(&c.DNSClient),
		tcpSlots:    make(chan struct{}, maxConns),
		receivedTCP: metrics.GetOrRegisterCounter("transparent.tcp.received", metrics.DefaultRegistry),
		proxiedTCP:  metrics.GetOrRegisterCounter("transparent.tcp.proxied", metrics.DefaultRegistry),
		repaired:    metrics.GetOrRegisterCounter("transparent.destination.repaired", metrics.DefaultRegistry),
		rejected:    metrics.GetOrRegisterCounter("transparent.rejected", metrics.DefaultRegistry),
		quicCreated: metrics.GetOrRegisterCounter("transparent.quic.sessions.created", metrics.DefaultRegistry),
	}
}

// RunTransparent serves TPROXY TCP and UDP 443 until SIGINT/SIGTERM or a fatal listener error.
func RunTransparent(c *Config, logger zerolog.Logger) error {
	if c.UpstreamSOCKS5 != "" {
		return errors.New("transparent mode does not support upstream_socks5")
	}
	if v, ok := parsePreferredVersionStrict(c.PreferredVersion); ok {
		c.PreferredVersion = v.String()
	}
	c.Transparent.applyDefaults()
	if err := c.Transparent.validate(); err != nil {
		return err
	}
	s := newTransparentServer(c, logger)
	if err := s.start(); err != nil {
		return err
	}
	defer s.close()

	errCh := make(chan error, 2)
	go func() { errCh <- s.serveTCP() }()
	go func() { errCh <- s.serveUDP() }()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case sig := <-sigCh:
		logger.Info().Str("signal", sig.String()).Msg("shutting down transparent proxy")
		return nil
	case err := <-errCh:
		return err
	}
}

func (s *transparentServer) start() error {
	ln, err := listenTransparentTCP(context.Background(), s.c.Transparent.TCPListen)
	if err != nil {
		return err
	}
	uc, err := listenTransparentUDP(context.Background(), s.c.Transparent.UDPListen)
	if err != nil {
		_ = ln.Close()
		return err
	}
	relay, err := newUDPRelay(s, uc)
	if err != nil {
		_ = uc.Close()
		_ = ln.Close()
		return err
	}
	s.tcpListener = ln
	s.udpConn = uc
	s.udpRelay = relay
	s.log.Info().Str("tcp_listen", s.c.Transparent.TCPListen).Str("udp_listen", s.c.Transparent.UDPListen).Msg("transparent sni proxy listening")
	return nil
}

func (s *transparentServer) close() {
	s.closeOnce.Do(func() {
		if s.udpRelay != nil {
			s.udpRelay.close()
		} else if s.udpConn != nil {
			_ = s.udpConn.Close()
		}
		if s.tcpListener != nil {
			_ = s.tcpListener.Close()
		}
	})
}

func (s *transparentServer) serveTCP() error {
	for {
		conn, err := s.tcpListener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("transparent tcp accept: %w", err)
		}
		select {
		case s.tcpSlots <- struct{}{}:
			go func(conn net.Conn) {
				defer func() { <-s.tcpSlots }()
				s.handleTCP(conn)
			}(conn)
		default:
			s.rejected.Inc(1)
			s.log.Warn().Str("client", conn.RemoteAddr().String()).Int("limit", cap(s.tcpSlots)).Msg("tcp connection limit reached")
			_ = conn.Close()
		}
	}
}

func (s *transparentServer) serveUDP() error {
	return s.udpRelay.serve()
}

func (s *transparentServer) handleTCP(conn net.Conn) {
	s.handleTCPWithDialer(conn, s.dialUpstreamTCP)
}

func (s *transparentServer) handleTCPWithDialer(conn net.Conn, dial tcpDialFunc) {
	defer func() { _ = conn.Close() }()
	s.receivedTCP.Inc(1)

	origDst, err := originalTCPDestination(conn)
	if err != nil || origDst.Port() != 443 {
		s.rejected.Inc(1)
		s.log.Debug().Err(err).Str("original_destination", origDst.String()).Msg("reject direct or non-443 tcp connection")
		return
	}

	bufPtr := tlsBufferPool.Get().(*[]byte)
	incoming := *bufPtr
	defer tlsBufferPool.Put(bufPtr)

	if err := conn.SetReadDeadline(time.Now().Add(transparentFirstByteTimeout)); err != nil {
		s.log.Debug().Err(err).Msg("failed to set client hello deadline")
		return
	}
	// TLS clients speak first; a silent client is likely a server-first
	// protocol on port 443, so only wait briefly for its first byte.
	n, readErr := readClientHelloWithFirstByteHook(conn, incoming, func() error {
		return conn.SetReadDeadline(time.Now().Add(tlsReadTimeout))
	})
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		s.log.Debug().Err(err).Msg("failed to clear client hello deadline")
		return
	}

	// Only a recognized ClientHello with a usable SNI is eligible for target
	// rewriting. Everything else goes to the original destination unchanged.
	sni, sniErr := "", readErr
	if readErr == nil {
		sni, sniErr = GetHostname(incoming[:n])
		if sniErr == nil && !isValidFQDN(sni) {
			sniErr = errors.New("invalid sni fqdn")
		}
	}
	if sniErr != nil {
		if !s.c.Transparent.tcpPassthroughEnabled() {
			s.rejected.Inc(1)
			s.log.Debug().Err(sniErr).Str("client", conn.RemoteAddr().String()).Msg("non-tls tcp passthrough is disabled")
			return
		}
		s.proxyOriginalTCP(conn, incoming[:n], origDst, dial, sniErr)
		return
	}

	connInfo := acl.ConnInfo{SrcIP: conn.RemoteAddr(), Domain: sni}
	if err := acl.MakeDecision(&connInfo, s.c.ACL); err != nil {
		s.rejected.Inc(1)
		s.log.Debug().Err(err).Str("sni", sni).Msg("acl decision failed")
		return
	}
	if connInfo.Decision == acl.Reject || connInfo.Decision == acl.OriginIP {
		s.rejected.Inc(1)
		s.log.Info().Str("event", "acl_rejected").Str("sni", sni).Str("client", conn.RemoteAddr().String()).Msg("connection rejected by acl")
		return
	}

	targets, targetPort, cacheEntry, err := s.tcpTargets(&connInfo, sni, origDst)
	if err != nil {
		s.cache.markFailure(cacheEntry)
		s.rejected.Inc(1)
		s.log.Info().Err(err).Str("sni", sni).Str("original_destination", origDst.String()).Msg("failed to resolve sni target")
		return
	}

	upstream, target, err := dial(targets, targetPort)
	if err != nil {
		s.cache.markFailure(cacheEntry)
		s.rejected.Inc(1)
		s.log.Info().Err(err).Str("sni", sni).Msg("failed to connect upstream")
		return
	}
	defer func() { _ = upstream.Close() }()

	if target != targets[0] {
		s.log.Debug().Str("sni", sni).Str("fallback_target", target.String()).Str("first_target", targets[0].String()).Msg("upstream fallback succeeded")
	}

	if _, err := upstream.Write(incoming[:n]); err != nil {
		s.cache.markFailure(cacheEntry)
		s.rejected.Inc(1)
		s.log.Debug().Err(err).Str("sni", sni).Msg("failed to replay client hello")
		return
	}

	if err := upstream.SetReadDeadline(time.Now().Add(transparentHandshakeTimeout)); err != nil {
		s.log.Debug().Err(err).Str("sni", sni).Msg("failed to set upstream handshake deadline")
	}

	var tlsConnected atomic.Bool
	watcher := newTLSHandshakeWatcher(func() {
		tlsConnected.Store(true)
		if err := upstream.SetReadDeadline(time.Time{}); err != nil {
			s.log.Debug().Err(err).Str("sni", sni).Msg("failed to clear upstream handshake deadline")
		}
		s.cache.markSuccess(cacheEntry)
	})
	s.proxiedTCP.Inc(1)
	s.log.Debug().Str("event", "tcp_proxied").Str("sni", sni).Str("original_destination", origDst.String()).Str("upstream", target.String()).Msg("proxying tcp")
	relayTCP(conn, upstream, watcher)
	if !tlsConnected.Load() {
		s.cache.markFailure(cacheEntry)
	}
}

func (s *transparentServer) proxyOriginalTCP(conn net.Conn, prefix []byte, origDst netip.AddrPort, dial tcpDialFunc, reason error) {
	if isSelf(s.c, origDst.Addr()) && !s.c.AllowConnToLocal {
		s.rejected.Inc(1)
		s.log.Debug().Str("original_destination", origDst.String()).Msg("tcp passthrough to local destination is disabled")
		return
	}
	upstream, _, err := dial([]netip.Addr{origDst.Addr()}, origDst.Port())
	if err != nil {
		s.rejected.Inc(1)
		s.log.Debug().Err(err).Str("original_destination", origDst.String()).Msg("failed to connect original destination for tcp passthrough")
		return
	}
	defer func() { _ = upstream.Close() }()
	if len(prefix) > 0 {
		if _, err := upstream.Write(prefix); err != nil {
			s.rejected.Inc(1)
			s.log.Debug().Err(err).Str("original_destination", origDst.String()).Msg("failed to send initial bytes to original destination")
			return
		}
	}
	s.proxiedTCP.Inc(1)
	s.log.Debug().Str("event", "tcp_passthrough").Str("original_destination", origDst.String()).Err(reason).Msg("forwarding tcp to original destination")
	relayTCP(conn, upstream, nil)
}

func (s *transparentServer) tcpTargets(connInfo *acl.ConnInfo, sni string, origDst netip.AddrPort) ([]netip.Addr, uint16, *dnsCacheEntry, error) {
	if connInfo.Decision != acl.Override {
		targets, entry, err := s.resolveTargets(sni, origDst, "tcp")
		return targets, 443, entry, err
	}
	ip, ok := netip.AddrFromSlice(connInfo.DstIP.IP)
	if !ok || connInfo.DstIP.Port <= 0 || connInfo.DstIP.Port > 65535 {
		return nil, 0, nil, errors.New("acl override has invalid destination")
	}
	return []netip.Addr{ip.Unmap()}, uint16(connInfo.DstIP.Port), nil, nil
}

func singleFamilyVersion(target netip.Addr) string {
	if target.Is6() {
		return "ipv6only"
	}
	return "ipv4only"
}

func (s *transparentServer) dialUpstreamTCP(targets []netip.Addr, port uint16) (net.Conn, netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), transparentDialBudget)
	defer cancel()
	var lastErr error
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			if lastErr == nil {
				lastErr = err
			}
			break
		}
		dialer := net.Dialer{Timeout: transparentDialAttemptTimeout}
		if srcIP := s.c.pickSrcAddr(singleFamilyVersion(target)); srcIP != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: srcIP}
		}
		conn, err := dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(target, port).String())
		if err == nil {
			return conn, target, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream address to dial")
	}
	return nil, netip.Addr{}, lastErr
}

func (s *transparentServer) resolveTargets(sni string, origDst netip.AddrPort, protocol string) ([]netip.Addr, *dnsCacheEntry, error) {
	addrs, entry, err := s.cache.resolve(s.c.sniLookupName(sni))
	if err != nil {
		return nil, entry, err
	}
	candidates, err := chooseUpstreams(addrs, s.c.PreferredVersion)
	if err != nil {
		return nil, entry, err
	}
	targets := make([]netip.Addr, 0, len(candidates))
	for _, target := range candidates {
		if isSelf(s.c, target) && !s.c.AllowConnToLocal {
			continue
		}
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		return nil, entry, fmt.Errorf("resolved upstream addresses are local or disallowed")
	}
	if targets[0].Unmap() != origDst.Addr().Unmap() {
		s.repaired.Inc(1)
		s.log.Debug().Str("event", "destination_repaired").Str("protocol", protocol).Str("sni", sni).Str("original_destination", origDst.String()).Str("upstream", targets[0].String()).Msg("repaired destination from sni")
	}
	return targets, entry, nil
}

type observeWriter struct {
	observe func([]byte)
}

func (w observeWriter) Write(p []byte) (int, error) {
	w.observe(p)
	return len(p), nil
}

func relayTCP(client net.Conn, upstream net.Conn, watcher *tlsHandshakeWatcher) {
	errCh := make(chan error, 2)
	copyDir := func(dst, src net.Conn, r io.Reader, fromServer bool) {
		_, err := io.Copy(dst, r)
		if err != nil {
			_ = client.Close()
			_ = upstream.Close()
		} else {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			if fromServer {
				// Bound how long the client may keep writing after the server closes.
				_ = client.SetReadDeadline(time.Now().Add(tcpCloseDrainTimeout))
			}
		}
		errCh <- err
	}
	var clientReader io.Reader = client
	var serverReader io.Reader = upstream
	if watcher != nil {
		clientReader = io.TeeReader(client, observeWriter{observe: watcher.observeClient})
		serverReader = io.TeeReader(upstream, observeWriter{observe: watcher.observeServer})
	}
	go copyDir(upstream, client, clientReader, false)
	go copyDir(client, upstream, serverReader, true)
	<-errCh
	<-errCh
}

// tlsHandshakeWatcher confirms a TLS handshake without decrypting it:
// ServerHello, a client record, then an encrypted server handshake/application record.
type tlsHandshakeWatcher struct {
	onSuccess func()
	done      atomic.Bool

	mu            sync.Mutex
	serverProbe   []byte
	serverDone    bool
	serverHello   bool
	clientProbe   []byte
	clientDone    bool
	clientReplied bool
	postHeader    []byte
	postSkip      int
	succeeded     bool
}

func newTLSHandshakeWatcher(onSuccess func()) *tlsHandshakeWatcher {
	return &tlsHandshakeWatcher{onSuccess: onSuccess}
}

func (w *tlsHandshakeWatcher) observeServer(p []byte) {
	if len(p) == 0 || w.done.Load() {
		return
	}
	fire := false
	w.mu.Lock()
	if !w.succeeded && !w.serverDone {
		if !w.serverHello {
			n := 6 - len(w.serverProbe)
			if n > len(p) {
				n = len(p)
			}
			w.serverProbe = append(w.serverProbe, p[:n]...)
			switch {
			case len(w.serverProbe) >= 2 && (w.serverProbe[0] != 0x16 || w.serverProbe[1] != 0x03):
				w.serverDone = true
			case len(w.serverProbe) >= 5 && binary.BigEndian.Uint16(w.serverProbe[3:5]) == 0:
				w.serverDone = true
			case len(w.serverProbe) >= 6:
				if w.serverProbe[5] == 0x02 {
					w.serverHello = true
				} else {
					w.serverDone = true
				}
			}
			if w.serverDone {
				w.done.Store(true)
			}
		} else if w.clientReplied {
			if w.observePostReplyRecord(p) {
				fire = true
			}
		}
	}
	w.mu.Unlock()
	if fire && w.onSuccess != nil {
		w.onSuccess()
	}
}

// observePostReplyRecord accepts only encrypted handshake or application data
// from the server after the client's post-ServerHello record.
func (w *tlsHandshakeWatcher) observePostReplyRecord(p []byte) bool {
	for len(p) > 0 {
		if w.postSkip > 0 {
			n := w.postSkip
			if n > len(p) {
				n = len(p)
			}
			w.postSkip -= n
			p = p[n:]
			continue
		}
		n := 5 - len(w.postHeader)
		if n > len(p) {
			n = len(p)
		}
		w.postHeader = append(w.postHeader, p[:n]...)
		p = p[n:]
		if len(w.postHeader) < 5 {
			return false
		}
		recordType := w.postHeader[0]
		if w.postHeader[1] != 0x03 {
			w.serverDone = true
			w.done.Store(true)
			return false
		}
		recordLen := int(binary.BigEndian.Uint16(w.postHeader[3:5]))
		w.postHeader = w.postHeader[:0]
		switch recordType {
		case 0x14:
			w.postSkip = recordLen
		case 0x16, 0x17:
			w.succeeded = true
			w.done.Store(true)
			return true
		default:
			w.serverDone = true
			w.done.Store(true)
			return false
		}
	}
	return false
}

func (w *tlsHandshakeWatcher) observeClient(p []byte) {
	if len(p) == 0 || w.done.Load() {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.succeeded || w.clientDone || !w.serverHello || w.clientReplied {
		return
	}
	n := 5 - len(w.clientProbe)
	if n > len(p) {
		n = len(p)
	}
	w.clientProbe = append(w.clientProbe, p[:n]...)
	if len(w.clientProbe) < 5 {
		return
	}
	if w.clientProbe[1] != 0x03 || (w.clientProbe[0] != 0x14 && w.clientProbe[0] != 0x16 && w.clientProbe[0] != 0x17) {
		w.clientDone = true
		w.done.Store(true)
		return
	}
	w.clientReplied = true
}
