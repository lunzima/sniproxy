package sniproxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/hkdf"
)

func TestCurlInitialSNI(t *testing.T) {
	raw, err := os.ReadFile("testdata/curl_initial.hex")
	if err != nil {
		t.Fatal(err)
	}
	pkt, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	hdr, isInitial, err := parseQUICInitial(pkt)
	if err != nil || !isInitial {
		t.Fatalf("parseQUICInitial = %+v, %v, %v", hdr, isInitial, err)
	}
	if hdr.version != quicVersion1 || len(hdr.dcid) != 8 || len(hdr.scid) != 0 || hdr.pnOffset != 18 || hdr.packetEnd != len(pkt) {
		t.Fatalf("unexpected header %+v", hdr)
	}
	sni, err := quicClientHelloSNI(pkt)
	if err != nil {
		t.Fatalf("quicClientHelloSNI: %v", err)
	}
	if sni != "www.cloudflare.com" {
		t.Fatalf("sni = %q", sni)
	}
	vn := buildVersionNegotiation(hdr)
	if len(vn) != 1+4+1+len(hdr.scid)+1+len(hdr.dcid) || vn[0] != 0xc0 {
		t.Fatalf("unexpected version negotiation %x", vn)
	}
	if binary.BigEndian.Uint32(vn[1:5]) != 0 {
		t.Fatalf("version negotiation version is not zero: %x", vn)
	}
	if len(vn) < 1+4+1 || vn[1+4+1+len(hdr.scid)] != byte(len(hdr.dcid)) {
		t.Fatalf("version negotiation CID lengths wrong: %x", vn)
	}
}

func TestParseQUICInitialVersions(t *testing.T) {
	build := func(first byte, version uint32) []byte {
		pkt := []byte{first}
		pkt = binary.BigEndian.AppendUint32(pkt, version)
		pkt = append(pkt, 8, 1, 2, 3, 4, 5, 6, 7, 8)
		pkt = append(pkt, 4, 9, 10, 11, 12)
		pkt = append(pkt, 0)
		pkt = quicvarint.Append(pkt, 32)
		pkt = append(pkt, make([]byte, 32)...)
		return pkt
	}
	v2pkt := build(0xd3, quicVersion2)
	hdr, ok, err := parseQUICInitial(v2pkt)
	if err != nil || !ok || hdr.version != quicVersion2 || hdr.pnOffset != 21 || hdr.packetEnd != len(v2pkt) {
		t.Fatalf("v2 parse = %+v, %v, %v", hdr, ok, err)
	}
	v1Handshake := build(0xe3, quicVersion1)
	if _, ok, err := parseQUICInitial(v1Handshake); err != nil || ok {
		t.Fatalf("v1 handshake should not be Initial: ok=%v err=%v", ok, err)
	}
}

func TestParseClientHelloSNI(t *testing.T) {
	name := "truncated.example"
	extData := make([]byte, 0, 5+len(name))
	extData = append(extData, 0, byte(5+len(name)))
	extData = append(extData, 0)
	extData = binary.BigEndian.AppendUint16(extData, uint16(len(name)))
	extData = append(extData, name...)
	ext := make([]byte, 0, 4+len(extData))
	ext = binary.BigEndian.AppendUint16(ext, 0)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(extData)))
	ext = append(ext, extData...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = append(body, 0, 2, 0x13, 0x01)
	body = append(body, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	hello := []byte{0x01}
	hello = append(hello, byte((len(body)+4096)>>16), byte((len(body)+4096)>>8), byte(len(body)+4096))
	hello = append(hello, body...)

	got, err := parseClientHelloSNI(hello)
	if err != nil || got != name {
		t.Fatalf("parseClientHelloSNI = %q, %v", got, err)
	}

	noSNI := make([]byte, 0, 4+len(ext))
	noSNI = append(noSNI, 0, 0x2b, 0, 2, 0x03, 0x04)
	body2 := []byte{0x03, 0x03}
	body2 = append(body2, make([]byte, 32)...)
	body2 = append(body2, 0, 0, 2, 0x13, 0x01, 1, 0)
	body2 = binary.BigEndian.AppendUint16(body2, uint16(len(noSNI)))
	body2 = append(body2, noSNI...)
	hello2 := append([]byte{0x01, 0, 0, byte(len(body2))}, body2...)
	if _, err := parseClientHelloSNI(hello2); err == nil {
		t.Fatal("ClientHello without SNI should fail")
	}
}

func TestCollectCryptoData(t *testing.T) {
	var payload []byte
	payload = append(payload, 0x00, 0x00, 0x01)
	payload = quicvarint.Append(payload, quicFrameAck)
	for _, v := range []uint64{5, 0, 1, 2, 1, 3} {
		payload = quicvarint.Append(payload, v)
	}
	payload = quicvarint.Append(payload, quicFrameCrypto)
	payload = quicvarint.Append(payload, 0)
	payload = quicvarint.Append(payload, 3)
	payload = append(payload, "abc"...)
	payload = append(payload, 0x00)
	payload = quicvarint.Append(payload, quicFrameCrypto)
	payload = quicvarint.Append(payload, 3)
	payload = quicvarint.Append(payload, 3)
	payload = append(payload, "def"...)
	got, err := collectCryptoData(payload)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "abcdef" {
		t.Fatalf("crypto data = %q", got)
	}

	var oversized []byte
	oversized = quicvarint.Append(oversized, quicFrameCrypto)
	oversized = quicvarint.Append(oversized, 1<<20)
	oversized = quicvarint.Append(oversized, 1)
	oversized = append(oversized, 'x')
	if _, err := collectCryptoData(oversized); err == nil {
		t.Fatal("crypto fragment with an oversized offset should fail")
	}
}

func TestAssembleCryptoDataAcrossPackets(t *testing.T) {
	part1 := quicvarint.Append(nil, quicFrameCrypto)
	part1 = quicvarint.Append(part1, 0)
	part1 = quicvarint.Append(part1, 5)
	part1 = append(part1, "hello"...)
	part1 = append(part1, 0x00) // PADDING

	part2 := quicvarint.Append(nil, quicFrameCrypto)
	part2 = quicvarint.Append(part2, 4) // overlaps the tail "o" of packet one
	part2 = quicvarint.Append(part2, 7)
	part2 = append(part2, "oworld!"...)

	var fragments []quicCryptoFragment
	for _, payload := range [][]byte{part1, part2} {
		got, err := parseCryptoFragments(payload)
		if err != nil {
			t.Fatal(err)
		}
		fragments = append(fragments, got...)
	}
	stream, err := assembleCryptoData(fragments)
	if err != nil {
		t.Fatal(err)
	}
	if string(stream) != "helloworld!" {
		t.Fatalf("reassembled stream = %q, want helloworld!", stream)
	}
	if _, err := quicClientHelloSNIFromPackets(nil); err == nil {
		t.Fatal("no Initial packets should fail")
	}
}

func buildTestClientHello(serverName string) []byte {
	sniData := []byte{0, byte(3 + len(serverName))}
	sniData = append(sniData, 0)
	sniData = binary.BigEndian.AppendUint16(sniData, uint16(len(serverName)))
	sniData = append(sniData, serverName...)
	sniExt := binary.BigEndian.AppendUint16(nil, 0)
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sniData)))
	sniExt = append(sniExt, sniData...)
	paddingExt := binary.BigEndian.AppendUint16(nil, 0x0015)
	paddingExt = binary.BigEndian.AppendUint16(paddingExt, 300)
	paddingExt = append(paddingExt, make([]byte, 300)...)
	ext := append(paddingExt, sniExt...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	hello := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hello = append(hello, body...)
	return hello
}

func buildTestInitial(t *testing.T, dcid []byte, packetNumber byte, cryptoOffset uint64, cryptoData []byte) []byte {
	t.Helper()
	plain := quicvarint.Append(nil, quicFrameCrypto)
	plain = quicvarint.Append(plain, cryptoOffset)
	plain = quicvarint.Append(plain, uint64(len(cryptoData)))
	plain = append(plain, cryptoData...)
	if len(plain) < 20 {
		plain = append(plain, make([]byte, 20-len(plain))...)
	}
	header := []byte{0xc0}
	header = binary.BigEndian.AppendUint32(header, quicVersion1)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0) // SCID length
	header = append(header, 0) // token length
	header = quicvarint.Append(header, uint64(1+len(plain)+16))
	header = append(header, packetNumber)

	initialSecret := hkdf.Extract(sha256.New, dcid, quicSaltV1)
	clientSecret := hkdfExpandLabel(sha256.New, initialSecret, "client in", nil, sha256.Size)
	key := hkdfExpandLabel(sha256.New, clientSecret, "quic key", nil, 16)
	iv := hkdfExpandLabel(sha256.New, clientSecret, "quic iv", nil, 12)
	hpKey := hkdfExpandLabel(sha256.New, clientSecret, "quic hp", nil, 16)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := append([]byte(nil), iv...)
	nonce[len(nonce)-1] ^= packetNumber
	ciphertext := aead.Seal(nil, nonce, plain, header)
	pkt := append(append([]byte(nil), header...), ciphertext...)

	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatal(err)
	}
	pnOffset := len(header) - 1
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, pkt[pnOffset+4:pnOffset+4+16])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	return pkt
}

func TestClientHelloSNISplitAcrossInitialPackets(t *testing.T) {
	const serverName = "split.example"
	hello := buildTestClientHello(serverName)
	sniOffset := strings.Index(string(hello), serverName)
	if sniOffset < 100 {
		t.Fatalf("unexpected SNI offset %d", sniOffset)
	}
	split := sniOffset - 8
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	first := buildTestInitial(t, dcid, 0, 0, hello[:split])
	second := buildTestInitial(t, dcid, 1, uint64(split), hello[split:])

	if _, err := quicClientHelloSNI(first); err == nil {
		t.Fatal("first datagram alone should not contain the SNI")
	}
	if _, err := quicClientHelloSNI(second); err == nil {
		t.Fatal("second datagram alone should not start at CRYPTO offset zero")
	}
	for _, packets := range [][][]byte{{first, second}, {second, first}} {
		got, err := quicClientHelloSNIFromPackets(packets)
		if err != nil {
			t.Fatalf("reassembly across Initial datagrams: %v", err)
		}
		if got != serverName {
			t.Fatalf("SNI = %q, want %q", got, serverName)
		}
	}
}
