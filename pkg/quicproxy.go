package sniproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lunzima/sniproxy/v2/pkg/acl"
	"github.com/rs/zerolog"
)

const (
	udpReadBufferSize       = 4096
	udpMaxDatagramSize      = 65535
	udpControlBufSize       = 256
	udpAttemptTimeout       = 2 * time.Second
	udpFallbackBudget       = 8 * time.Second
	udpProbeTimeout         = 400 * time.Millisecond
	quicSNIWaitTimeout      = 30 * time.Millisecond
	udpPendingMaxPackets    = 16
	udpPendingMaxBytes      = 2 * udpMaxDatagramSize
	udpPendingTotalMaxBytes = 8 * 1024 * 1024
)

var errUDPRelayClosed = errors.New("udp relay closed")

type udpReplySender interface {
	send(src, dst netip.AddrPort, payload []byte) error
	close()
}

type udpFlowKey struct {
	client   netip.AddrPort
	original netip.AddrPort
}

type udpSession struct {
	key         udpFlowKey
	upstream    *net.UDPConn
	cacheEntry  *dnsCacheEntry
	passthrough bool

	targets       []netip.Addr
	nextTarget    int
	initial       [][]byte
	retryDeadline time.Time

	writeMu  sync.Mutex
	lastSeen atomic.Int64
	once     sync.Once
}

type udpPending struct {
	first   []byte
	packets [][]byte
	bytes   int
	notify  chan struct{}
}

var udpReadBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpReadBufferSize)
		return &b
	},
}

var udpLargeReadBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpMaxDatagramSize)
		return &b
	},
}

func copyDatagram(data []byte) []byte {
	return append([]byte(nil), data...)
}

func (s *udpSession) write(pkt []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.writeLocked(pkt)
}

func (s *udpSession) writeLocked(pkt []byte) error {
	_, err := s.upstream.Write(pkt)
	return err
}

func (s *udpSession) currentUpstream() *net.UDPConn {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.upstream
}

func (s *udpSession) touch() {
	s.lastSeen.Store(time.Now().UnixNano())
}

func (s *udpSession) idleFor(now time.Time) time.Duration {
	last := s.lastSeen.Load()
	if last == 0 {
		return 0
	}
	return now.Sub(time.Unix(0, last))
}

func (s *udpSession) close() {
	s.once.Do(func() {
		conn := s.currentUpstream()
		if conn != nil {
			_ = conn.Close()
		}
	})
}

type udpRelay struct {
	s    *transparentServer
	conn *net.UDPConn
	raw  udpReplySender
	log  zerolog.Logger

	mu           sync.Mutex
	sessions     map[udpFlowKey]*udpSession
	pending      map[udpFlowKey]*udpPending
	pendingBytes int
	closed       bool

	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

func newUDPRelay(s *transparentServer, conn *net.UDPConn) (*udpRelay, error) {
	raw, err := newRawUDPReply()
	if err != nil {
		return nil, err
	}
	r := &udpRelay{
		s:        s,
		conn:     conn,
		raw:      raw,
		log:      s.log.With().Str("protocol", "quic").Logger(),
		sessions: make(map[udpFlowKey]*udpSession),
		pending:  make(map[udpFlowKey]*udpPending),
		done:     make(chan struct{}),
	}
	r.wg.Add(1)
	go r.reapLoop()
	return r, nil
}

func (r *udpRelay) serve() error {
	bufPtr := udpLargeReadBufferPool.Get().(*[]byte)
	defer udpLargeReadBufferPool.Put(bufPtr)
	buf := *bufPtr
	oob := make([]byte, udpControlBufSize)
	for {
		n, oobn, flags, src, err := r.conn.ReadMsgUDP(buf, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("transparent udp read: %w", err)
		}
		if udpDatagramTruncated(flags) {
			r.s.rejected.Inc(1)
			r.log.Warn().Msg("drop client udp datagram larger than read buffer")
			continue
		}
		origDst, err := udpOriginalDestination(oob[:oobn])
		if err != nil || origDst.Port() != 443 {
			r.s.rejected.Inc(1)
			r.log.Debug().Err(err).Str("original_destination", origDst.String()).Msg("drop direct or non-443 udp datagram")
			continue
		}
		client, ok := udpAddrToAddrPort(src)
		if !ok {
			r.s.rejected.Inc(1)
			continue
		}
		r.handlePacket(udpFlowKey{client: client, original: origDst}, buf[:n])
	}
}

func udpAddrToAddrPort(addr *net.UDPAddr) (netip.AddrPort, bool) {
	if addr == nil || addr.IP == nil {
		return netip.AddrPort{}, false
	}
	ap := addr.AddrPort()
	if !ap.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func (r *udpRelay) handlePacket(key udpFlowKey, data []byte) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if sess := r.sessions[key]; sess != nil {
		r.mu.Unlock()
		sess.touch()
		// data is the loop's reusable read buffer; Write copies it before
		// handlePacket returns, so established sessions need no allocation.
		if err := sess.write(data); err != nil {
			r.removeSession(key, sess)
		}
		return
	}
	if pending := r.pending[key]; pending != nil {
		if len(pending.packets) < udpPendingMaxPackets && pending.bytes+len(data) <= udpPendingMaxBytes &&
			r.pendingBytes+len(data) <= udpPendingTotalMaxBytes {
			pkt := copyDatagram(data)
			pending.packets = append(pending.packets, pkt)
			pending.bytes += len(pkt)
			r.pendingBytes += len(pkt)
			select {
			case pending.notify <- struct{}{}:
			default:
			}
		}
		r.mu.Unlock()
		return
	}
	if len(r.sessions)+len(r.pending) >= r.s.c.Transparent.UDPMaxSessions {
		r.mu.Unlock()
		r.s.rejected.Inc(1)
		r.log.Warn().Msg("udp session limit reached")
		return
	}
	if r.pendingBytes+len(data) > udpPendingTotalMaxBytes {
		r.mu.Unlock()
		r.s.rejected.Inc(1)
		r.log.Warn().Msg("udp pending byte limit reached")
		return
	}
	first := copyDatagram(data)
	pending := &udpPending{first: first, packets: [][]byte{first}, bytes: len(first), notify: make(chan struct{}, 1)}
	r.pending[key] = pending
	r.pendingBytes += len(first)
	// Add under r.mu: close() sets closed and waits only after no new work can
	// be registered, so WaitGroup.Add never races with Wait.
	r.wg.Add(1)
	r.mu.Unlock()

	go func() {
		defer r.wg.Done()
		r.openSession(key, pending)
	}()
}

func (r *udpRelay) dropPending(key udpFlowKey, pending *udpPending) {
	r.mu.Lock()
	if r.pending[key] == pending {
		delete(r.pending, key)
		r.pendingBytes -= pending.bytes
	}
	r.mu.Unlock()
}

func (r *udpRelay) waitForQUICSNI(pending *udpPending) (string, error) {
	timer := time.NewTimer(quicSNIWaitTimeout)
	defer timer.Stop()
	var lastErr error
	for {
		r.mu.Lock()
		pkts := append([][]byte(nil), pending.packets...)
		r.mu.Unlock()
		sni, err := quicClientHelloSNIFromPackets(pkts)
		if err == nil {
			if !isValidFQDN(sni) {
				return "", fmt.Errorf("invalid quic sni %q", sni)
			}
			return sni, nil
		}
		lastErr = err
		select {
		case <-pending.notify:
		case <-timer.C:
			return "", lastErr
		case <-r.done:
			return "", errUDPRelayClosed
		}
	}
}

func (r *udpRelay) dialUDPTarget(target netip.AddrPort) (*net.UDPConn, error) {
	d := net.Dialer{Timeout: udpAttemptTimeout}
	if srcIP := r.s.c.pickSrcAddr(singleFamilyVersion(target.Addr())); srcIP != nil {
		d.LocalAddr = &net.UDPAddr{IP: srcIP}
	}
	conn, err := d.Dial("udp", target.String())
	if err != nil {
		return nil, err
	}
	upstream, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected udp socket type %T", conn)
	}
	return upstream, nil
}

func (r *udpRelay) dialUpstreamUDP(targets []netip.Addr) (*net.UDPConn, netip.Addr, int, error) {
	deadline := time.Now().Add(udpFallbackBudget)
	var lastErr error
	for i, target := range targets {
		if time.Now().After(deadline) {
			break
		}
		upstream, err := r.dialUDPTarget(netip.AddrPortFrom(target, 443))
		if err == nil {
			return upstream, target, i, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no quic upstream address to dial")
	}
	return nil, netip.Addr{}, 0, lastErr
}

func (r *udpRelay) switchUpstream(sess *udpSession, target netip.Addr) error {
	upstream, err := r.dialUDPTarget(netip.AddrPortFrom(target, 443))
	if err != nil {
		return err
	}
	sess.writeMu.Lock()
	for _, pkt := range sess.initial {
		if _, err := upstream.Write(pkt); err != nil {
			sess.writeMu.Unlock()
			_ = upstream.Close()
			return err
		}
	}
	old := sess.upstream
	sess.upstream = upstream
	sess.writeMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return upstream.SetReadDeadline(time.Now().Add(udpProbeTimeout))
}

func (r *udpRelay) openSession(key udpFlowKey, pending *udpPending) {
	pendingOwned := true
	defer func() {
		if pendingOwned {
			r.dropPending(key, pending)
		}
	}()

	firstPkt := pending.first
	hdr, isInitial, err := parseQUICInitial(firstPkt)
	if err != nil || !isInitial {
		if !r.s.c.Transparent.udpPassthroughEnabled() {
			r.s.rejected.Inc(1)
			r.log.Debug().Err(err).Str("client", key.client.String()).Msg("udp passthrough is disabled, drop non-initial datagram without session")
			return
		}
		if r.openPassthroughSession(key, pending) {
			pendingOwned = false
		}
		return
	}

	sni, err := r.waitForQUICSNI(pending)
	if err != nil {
		if errors.Is(err, errUDPRelayClosed) {
			return
		}
		r.log.Debug().Err(err).Str("sni", sni).Msg("quic initial without usable sni, asking client to use tcp")
		r.sendVersionNegotiation(key, hdr)
		return
	}

	connInfo := acl.ConnInfo{
		SrcIP:  net.UDPAddrFromAddrPort(key.client),
		DstIP:  net.TCPAddr{IP: key.original.Addr().AsSlice(), Port: int(key.original.Port())},
		Domain: sni,
	}
	if err := acl.MakeDecision(&connInfo, r.s.c.ACL); err != nil {
		r.s.rejected.Inc(1)
		r.log.Debug().Err(err).Str("sni", sni).Msg("acl decision failed for quic")
		return
	}
	if connInfo.Decision == acl.Reject || connInfo.Decision == acl.OriginIP {
		r.s.rejected.Inc(1)
		r.log.Info().Str("event", "acl_rejected").Str("sni", sni).Str("client", key.client.String()).Msg("quic connection rejected by acl")
		return
	}

	if connInfo.Decision == acl.Override {
		// The override ACL points at its TCP-only proxy port; UDP cannot use
		// it. Ask the QUIC client to fall back to TCP, which honors DstIP.
		r.log.Debug().Str("sni", sni).Str("override", connInfo.DstIP.String()).Msg("quic override delegates to tcp")
		r.sendVersionNegotiation(key, hdr)
		return
	}
	targets, cacheEntry, err := r.s.resolveTargets(sni, key.original, "quic")
	if err != nil {
		r.s.cache.markFailure(cacheEntry)
		r.s.rejected.Inc(1)
		r.log.Info().Err(err).Str("sni", sni).Str("original_destination", key.original.String()).Msg("failed to resolve quic sni target")
		return
	}

	upstream, target, targetIndex, err := r.dialUpstreamUDP(targets)
	if err != nil {
		r.s.cache.markFailure(cacheEntry)
		r.s.rejected.Inc(1)
		r.log.Info().Err(err).Str("sni", sni).Str("original_destination", key.original.String()).Msg("failed to open quic upstream socket")
		return
	}

	r.mu.Lock()
	initial := append([][]byte(nil), pending.packets...)
	r.mu.Unlock()
	sess := &udpSession{
		key:           key,
		upstream:      upstream,
		cacheEntry:    cacheEntry,
		targets:       targets,
		nextTarget:    targetIndex + 1,
		initial:       initial,
		retryDeadline: time.Now().Add(udpFallbackBudget),
	}
	sess.touch()
	sess.writeMu.Lock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		sess.writeMu.Unlock()
		sess.close()
		return
	}
	// A flow has only one pending owner, so no other goroutine can install a
	// session for this key while pending exists; handlePacket routes later
	// datagrams to pending until this registration removes it.
	if len(r.sessions) >= r.s.c.Transparent.UDPMaxSessions {
		r.mu.Unlock()
		sess.writeMu.Unlock()
		sess.close()
		r.s.rejected.Inc(1)
		return
	}
	r.sessions[key] = sess
	if r.pending[key] == pending {
		delete(r.pending, key)
		r.pendingBytes -= pending.bytes
	}
	pendingOwned = false
	r.mu.Unlock()

	var flushErr error
	for _, p := range pending.packets {
		if flushErr = sess.writeLocked(p); flushErr != nil {
			break
		}
	}
	sess.writeMu.Unlock()
	if flushErr != nil {
		r.log.Debug().Err(flushErr).Str("sni", sni).Msg("failed to send initial quic datagrams, trying fallback upstream")
		if !r.retryUpstream(sess) {
			r.s.cache.markFailure(cacheEntry)
			r.removeSession(key, sess)
			return
		}
	} else if err := upstream.SetReadDeadline(time.Now().Add(udpProbeTimeout)); err != nil {
		r.log.Debug().Err(err).Str("sni", sni).Msg("failed to set quic probe deadline")
	}

	r.s.quicCreated.Inc(1)
	r.log.Debug().Str("event", "quic_session_opened").Str("sni", sni).Str("client", key.client.String()).Str("original_destination", key.original.String()).Str("upstream", target.String()).Msg("opened quic session")

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.relayUpstream(key, sess)
	}()
}

// openPassthroughSession forwards a UDP flow that is not a recognized QUIC
// v1/v2 Initial to its original destination without touching the DNS cache.
func (r *udpRelay) openPassthroughSession(key udpFlowKey, pending *udpPending) bool {
	if isSelf(r.s.c, key.original.Addr()) && !r.s.c.AllowConnToLocal {
		r.s.rejected.Inc(1)
		r.log.Debug().Str("client", key.client.String()).Str("original_destination", key.original.String()).Msg("udp passthrough to local destination is disabled")
		return false
	}
	upstream, err := r.dialUDPTarget(key.original)
	if err != nil {
		r.s.rejected.Inc(1)
		r.log.Debug().Err(err).Str("client", key.client.String()).Str("original_destination", key.original.String()).Msg("failed to connect original destination for udp passthrough")
		return false
	}
	sess := &udpSession{key: key, upstream: upstream, passthrough: true}
	sess.touch()
	sess.writeMu.Lock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		sess.writeMu.Unlock()
		sess.close()
		return false
	}
	if len(r.sessions) >= r.s.c.Transparent.UDPMaxSessions {
		r.mu.Unlock()
		sess.writeMu.Unlock()
		sess.close()
		r.s.rejected.Inc(1)
		r.log.Warn().Msg("udp session limit reached")
		return false
	}
	r.sessions[key] = sess
	if r.pending[key] == pending {
		delete(r.pending, key)
		r.pendingBytes -= pending.bytes
	}
	r.mu.Unlock()

	var flushErr error
	for _, p := range pending.packets {
		if flushErr = sess.writeLocked(p); flushErr != nil {
			break
		}
	}
	sess.writeMu.Unlock()
	if flushErr != nil {
		r.log.Debug().Err(flushErr).Str("client", key.client.String()).Msg("failed to send udp datagrams to original destination")
		r.removeSession(key, sess)
		return true
	}
	r.log.Debug().Str("event", "udp_passthrough_opened").Str("client", key.client.String()).Str("original_destination", key.original.String()).Msg("forwarding udp to original destination")
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.relayUpstream(key, sess)
	}()
	return true
}

func (r *udpRelay) retryUpstream(sess *udpSession) bool {
	for sess.nextTarget < len(sess.targets) {
		select {
		case <-r.done:
			return false
		default:
		}
		if time.Now().After(sess.retryDeadline) {
			return false
		}
		target := sess.targets[sess.nextTarget]
		sess.nextTarget++
		if err := r.switchUpstream(sess, target); err != nil {
			r.log.Debug().Err(err).Str("client", sess.key.client.String()).Str("upstream", target.String()).Msg("quic fallback dial failed")
			continue
		}
		r.log.Debug().Str("event", "quic_upstream_fallback").Str("client", sess.key.client.String()).Str("upstream", target.String()).Msg("quic upstream fallback succeeded")
		return true
	}
	return false
}

func isQUICServerResponse(pkt []byte) bool {
	if len(pkt) < 5 || pkt[0]&0x80 == 0 {
		return false
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	return version == quicVersion1 || version == quicVersion2
}

func (r *udpRelay) relayUpstream(key udpFlowKey, sess *udpSession) {
	var bufPtr *[]byte
	if sess.passthrough {
		bufPtr = udpLargeReadBufferPool.Get().(*[]byte)
		defer udpLargeReadBufferPool.Put(bufPtr)
	} else {
		bufPtr = udpReadBufferPool.Get().(*[]byte)
		defer udpReadBufferPool.Put(bufPtr)
	}
	buf := *bufPtr
	confirmed := false
	responded := false
	for {
		upstream := sess.currentUpstream()
		n, _, flags, _, err := upstream.ReadMsgUDP(buf, nil)
		if err != nil {
			if !confirmed {
				if !responded && r.retryUpstream(sess) {
					continue
				}
				var nerr net.Error
				if !responded && errors.As(err, &nerr) && nerr.Timeout() {
					// All candidates were probed; keep waiting on the last one.
					_ = upstream.SetReadDeadline(time.Time{})
					continue
				}
				r.s.cache.markFailure(sess.cacheEntry)
			}
			r.log.Debug().Err(err).Str("client", key.client.String()).Msg("udp upstream read ended")
			r.removeSession(key, sess)
			return
		}
		if udpDatagramTruncated(flags) {
			r.log.Debug().Str("client", key.client.String()).Msg("drop oversized udp upstream datagram")
			continue
		}
		if !responded {
			responded = true
			_ = upstream.SetReadDeadline(time.Time{})
		}
		sess.touch()
		if !confirmed && isQUICServerResponse(buf[:n]) {
			confirmed = true
			r.s.cache.markSuccess(sess.cacheEntry)
		}
		if err := r.raw.send(key.original, key.client, buf[:n]); err != nil {
			if !confirmed {
				r.s.cache.markFailure(sess.cacheEntry)
			}
			r.log.Debug().Err(err).Str("client", key.client.String()).Msg("udp raw reply send failed")
			r.removeSession(key, sess)
			return
		}
	}
}

func (r *udpRelay) removeSession(key udpFlowKey, sess *udpSession) {
	r.mu.Lock()
	if r.sessions[key] == sess {
		delete(r.sessions, key)
	}
	r.mu.Unlock()
	sess.close()
}

func (r *udpRelay) reapLoop() {
	defer r.wg.Done()
	interval := r.s.c.Transparent.UDPIdleTimeout / 2
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case now := <-ticker.C:
			r.reap(now)
		}
	}
}

func (r *udpRelay) reap(now time.Time) {
	idle := r.s.c.Transparent.UDPIdleTimeout
	var expired []*udpSession
	r.mu.Lock()
	for key, sess := range r.sessions {
		if sess.idleFor(now) > idle {
			delete(r.sessions, key)
			expired = append(expired, sess)
		}
	}
	r.mu.Unlock()
	for _, sess := range expired {
		sess.close()
	}
}

func (r *udpRelay) close() {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		close(r.done)
		if r.conn != nil {
			_ = r.conn.Close()
		}

		r.mu.Lock()
		sessions := make([]*udpSession, 0, len(r.sessions))
		for key, sess := range r.sessions {
			delete(r.sessions, key)
			sessions = append(sessions, sess)
		}
		r.mu.Unlock()
		for _, sess := range sessions {
			sess.close()
		}
		r.wg.Wait()
		if r.raw != nil {
			r.raw.close()
		}
	})
}

func (r *udpRelay) sendVersionNegotiation(key udpFlowKey, hdr quicLongHeader) {
	if err := r.raw.send(key.original, key.client, buildVersionNegotiation(hdr)); err != nil {
		r.log.Debug().Err(err).Msg("failed to send quic version negotiation")
	}
}
