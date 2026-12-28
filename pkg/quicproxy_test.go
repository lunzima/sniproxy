package sniproxy

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type capturedUDPPacket struct {
	src     netip.AddrPort
	dst     netip.AddrPort
	payload []byte
}

type fakeUDPReplySender struct {
	sent chan capturedUDPPacket
}

func (f *fakeUDPReplySender) send(src, dst netip.AddrPort, payload []byte) error {
	f.sent <- capturedUDPPacket{src: src, dst: dst, payload: append([]byte(nil), payload...)}
	return nil
}

func (*fakeUDPReplySender) close() {}

func waitCapturedUDP(t *testing.T, ch <-chan capturedUDPPacket) capturedUDPPacket {
	t.Helper()
	select {
	case pkt := <-ch:
		return pkt
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for udp reply")
		return capturedUDPPacket{}
	}
}

func TestUDPRelayPassthroughsNonQUIC(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()

	go func() {
		buf := make([]byte, udpMaxDatagramSize)
		for {
			n, addr, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reply := append([]byte("echo:"), buf[:n]...)
			_, _ = server.WriteToUDP(reply, addr)
		}
	}()

	cfg := Config{AllowConnToLocal: true, Transparent: TransparentConfig{UDPMaxSessions: 8}}
	s := newTransparentServer(&cfg, zerolog.Nop())
	rejectedBefore := s.rejected.Count()
	raw := &fakeUDPReplySender{sent: make(chan capturedUDPPacket, 4)}
	r := &udpRelay{
		s:        s,
		raw:      raw,
		log:      zerolog.Nop(),
		sessions: make(map[udpFlowKey]*udpSession),
		pending:  make(map[udpFlowKey]*udpPending),
		done:     make(chan struct{}),
	}
	defer r.close()

	original := server.LocalAddr().(*net.UDPAddr).AddrPort()
	client := netip.MustParseAddrPort("192.0.2.10:53000")
	key := udpFlowKey{client: client, original: original}

	r.handlePacket(key, []byte("one"))
	first := waitCapturedUDP(t, raw.sent)
	if first.src != original || first.dst != client || !bytes.Equal(first.payload, []byte("echo:one")) {
		t.Fatalf("first reply = %v -> %v %q, want %v -> %v %q", first.src, first.dst, first.payload, original, client, "echo:one")
	}

	large := bytes.Repeat([]byte("x"), 60000) // large datagrams on an established passthrough session
	r.handlePacket(key, large)
	r.handlePacket(key, large)
	wantLarge := append([]byte("echo:"), large...)
	for i := 0; i < 2; i++ {
		reply := waitCapturedUDP(t, raw.sent)
		if reply.src != original || reply.dst != client || !bytes.Equal(reply.payload, wantLarge) {
			t.Fatalf("large reply %d len=%d from %v to %v, want len=%d from %v to %v", i, len(reply.payload), reply.src, reply.dst, len(wantLarge), original, client)
		}
	}
	if got := s.rejected.Count() - rejectedBefore; got != 0 || s.quicCreated.Count() != 0 {
		t.Fatalf("metrics rejected delta=%d quic_sessions=%d, want 0 and 0", got, s.quicCreated.Count())
	}
}

func TestUDPRelayPassthroughCanBeDisabled(t *testing.T) {
	cfg := Config{Transparent: TransparentConfig{UDPMaxSessions: 8, UDPPassthrough: boolPtr(false)}}
	s := newTransparentServer(&cfg, zerolog.Nop())
	raw := &fakeUDPReplySender{sent: make(chan capturedUDPPacket, 4)}
	r := &udpRelay{
		s:        s,
		raw:      raw,
		log:      zerolog.Nop(),
		sessions: make(map[udpFlowKey]*udpSession),
		pending:  make(map[udpFlowKey]*udpPending),
		done:     make(chan struct{}),
	}
	defer r.close()

	key := udpFlowKey{
		client:   netip.MustParseAddrPort("192.0.2.10:53000"),
		original: netip.MustParseAddrPort("203.0.113.10:443"),
	}
	rejectedBefore := s.rejected.Count()
	r.handlePacket(key, []byte("one"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		r.mu.Lock()
		pendingCount, pendingBytes, sessionCount := len(r.pending), r.pendingBytes, len(r.sessions)
		r.mu.Unlock()
		if s.rejected.Count() > rejectedBefore && pendingCount == 0 {
			if pendingBytes != 0 || sessionCount != 0 {
				t.Fatalf("after disabled passthrough: pendingBytes=%d sessions=%d, want 0 and 0", pendingBytes, sessionCount)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("disabled passthrough did not clear pending: rejected=%d pending=%d pendingBytes=%d", s.rejected.Count()-rejectedBefore, pendingCount, pendingBytes)
		}
		time.Sleep(time.Millisecond)
	}
	if got := s.rejected.Count() - rejectedBefore; got != 1 {
		t.Fatalf("rejected delta = %d, want 1", got)
	}
	select {
	case pkt := <-raw.sent:
		t.Fatalf("disabled udp passthrough sent reply %v", pkt)
	default:
	}
}

func TestUDPPassthroughPendingHoldsTwoMaxDatagrams(t *testing.T) {
	cfg := Config{AllowConnToLocal: true, Transparent: TransparentConfig{UDPMaxSessions: 8}}
	s := newTransparentServer(&cfg, zerolog.Nop())
	r := &udpRelay{
		s:        s,
		raw:      &fakeUDPReplySender{sent: make(chan capturedUDPPacket, 1)},
		log:      zerolog.Nop(),
		sessions: make(map[udpFlowKey]*udpSession),
		pending:  make(map[udpFlowKey]*udpPending),
		done:     make(chan struct{}),
	}
	defer r.close()

	key := udpFlowKey{
		client:   netip.MustParseAddrPort("192.0.2.10:53000"),
		original: netip.MustParseAddrPort("203.0.113.10:443"),
	}
	first := bytes.Repeat([]byte("a"), udpMaxDatagramSize)
	pending := &udpPending{
		first:   first,
		packets: [][]byte{first},
		bytes:   len(first),
		notify:  make(chan struct{}, 1),
	}
	r.pending[key] = pending
	r.pendingBytes = len(first)

	r.handlePacket(key, bytes.Repeat([]byte("b"), udpMaxDatagramSize))
	if len(pending.packets) != 2 || pending.bytes != 2*udpMaxDatagramSize {
		t.Fatalf("after second max datagram: packets=%d bytes=%d, want 2 and %d", len(pending.packets), pending.bytes, 2*udpMaxDatagramSize)
	}
	r.handlePacket(key, []byte("c"))
	if len(pending.packets) != 2 || pending.bytes != 2*udpMaxDatagramSize {
		t.Fatalf("after overflow datagram: packets=%d bytes=%d, want 2 and %d", len(pending.packets), pending.bytes, 2*udpMaxDatagramSize)
	}
}
