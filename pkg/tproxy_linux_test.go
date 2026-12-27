package sniproxy

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestBuildRawUDPReplyWithDirtyReusedBuffer(t *testing.T) {
	src := netip.MustParseAddrPort("198.19.0.1:443")
	dst := netip.MustParseAddrPort("192.0.2.10:54321")
	payload := bytes.Repeat([]byte{0xab, 0xcd, 0xef}, 400)
	buf := bytes.Repeat([]byte{0xff}, 65535)

	for round, id := range []uint16{7, 8} {
		pkt, err := buildRawUDPReply(buf, id, src, dst, payload)
		if err != nil {
			t.Fatal(err)
		}
		if len(pkt) != 28+len(payload) || binary.BigEndian.Uint16(pkt[4:6]) != id {
			t.Fatalf("round %d: header length=%d id=%d", round, len(pkt), binary.BigEndian.Uint16(pkt[4:6]))
		}
		if checksum16(pkt[:20]) != 0 {
			t.Fatalf("round %d: invalid IPv4 header checksum", round)
		}
		udp := pkt[20:]
		if binary.BigEndian.Uint16(udp[0:2]) != 443 || binary.BigEndian.Uint16(udp[2:4]) != 54321 || binary.BigEndian.Uint16(udp[4:6]) != uint16(8+len(payload)) {
			t.Fatalf("round %d: bad UDP header", round)
		}
		if !bytes.Equal(udp[8:], payload) {
			t.Fatalf("round %d: payload mismatch", round)
		}
		var pseudo [12]byte
		copy(pseudo[0:4], pkt[12:16])
		copy(pseudo[4:8], pkt[16:20])
		pseudo[9] = 17
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udp)))
		if checksum16(pseudo[:], udp) != 0 {
			t.Fatalf("round %d: invalid UDP checksum over reused dirty buffer", round)
		}
		// Dirty the header area again to model a stale pooled buffer.
		for i := range buf[:28] {
			buf[i] = 0xee
		}
	}
}
