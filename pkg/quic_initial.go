package sniproxy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/hkdf"
)

const (
	quicVersion1 uint32 = 0x00000001
	quicVersion2 uint32 = 0x6b3343cf

	quicFramePadding = 0x00
	quicFramePing    = 0x01
	quicFrameAck     = 0x02
	quicFrameAckECN  = 0x03
	quicFrameCrypto  = 0x06
)

var (
	quicSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicSaltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

type quicLongHeader struct {
	version   uint32
	dcid      []byte
	scid      []byte
	pnOffset  int
	packetEnd int
}

// parseQUICInitial validates a long header and returns the bounds needed to decrypt it.
func parseQUICInitial(pkt []byte) (quicLongHeader, bool, error) {
	if len(pkt) < 7 {
		return quicLongHeader{}, false, errors.New("quic packet too short")
	}
	if pkt[0]&0x80 == 0 {
		return quicLongHeader{}, false, errors.New("not a quic long header")
	}
	if pkt[0]&0x40 == 0 {
		return quicLongHeader{}, false, errors.New("quic fixed bit is zero")
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	if version == 0 {
		return quicLongHeader{}, false, errors.New("quic version negotiation packet")
	}
	initialType := byte(0)
	switch version {
	case quicVersion1:
	case quicVersion2:
		initialType = 1
	default:
		return quicLongHeader{}, false, fmt.Errorf("unsupported quic version %#x", version)
	}
	if (pkt[0]>>4)&0x03 != initialType {
		return quicLongHeader{}, false, nil
	}

	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen >= len(pkt) {
		return quicLongHeader{}, false, errors.New("invalid quic dcid length")
	}
	dcid := append([]byte(nil), pkt[pos:pos+dcidLen]...)
	pos += dcidLen
	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(pkt) {
		return quicLongHeader{}, false, errors.New("invalid quic scid length")
	}
	scid := append([]byte(nil), pkt[pos:pos+scidLen]...)
	pos += scidLen

	br := bytes.NewReader(pkt[pos:])
	tokenLen, err := quicvarint.Read(br)
	if err != nil {
		return quicLongHeader{}, false, fmt.Errorf("read quic token length: %w", err)
	}
	if tokenLen > uint64(br.Len()) {
		return quicLongHeader{}, false, errors.New("quic token exceeds packet")
	}
	if _, err := br.Seek(int64(tokenLen), 1); err != nil {
		return quicLongHeader{}, false, fmt.Errorf("skip quic token: %w", err)
	}
	payloadLen, err := quicvarint.Read(br)
	if err != nil {
		return quicLongHeader{}, false, fmt.Errorf("read quic payload length: %w", err)
	}
	pnOffset := len(pkt) - br.Len()
	packetEnd := pnOffset + int(payloadLen)
	if payloadLen > uint64(len(pkt)) || packetEnd > len(pkt) {
		return quicLongHeader{}, false, errors.New("quic initial payload exceeds packet")
	}
	return quicLongHeader{
		version:   version,
		dcid:      dcid,
		scid:      scid,
		pnOffset:  pnOffset,
		packetEnd: packetEnd,
	}, true, nil
}

func buildVersionNegotiation(h quicLongHeader) []byte {
	pkt := make([]byte, 0, 1+4+1+len(h.scid)+1+len(h.dcid))
	pkt = append(pkt, 0xC0)
	pkt = append(pkt, 0, 0, 0, 0)
	pkt = append(pkt, byte(len(h.scid)))
	pkt = append(pkt, h.scid...)
	pkt = append(pkt, byte(len(h.dcid)))
	pkt = append(pkt, h.dcid...)
	return pkt
}

// quicClientHelloSNI extracts SNI from one client Initial packet.
func quicClientHelloSNI(pkt []byte) (string, error) {
	return quicClientHelloSNIFromPackets([][]byte{pkt})
}

// quicClientHelloSNIFromPackets reassembles CRYPTO fragments across Initial datagrams;
// post-quantum ClientHellos can carry server_name beyond the first datagram.
func quicClientHelloSNIFromPackets(pkts [][]byte) (string, error) {
	var fragments []quicCryptoFragment
	var lastErr error
	for _, pkt := range pkts {
		payload, err := decryptInitialPayload(pkt)
		if err != nil {
			lastErr = err
			continue
		}
		part, err := parseCryptoFragments(payload)
		if err != nil {
			lastErr = err
			continue
		}
		fragments = append(fragments, part...)
	}
	if len(fragments) == 0 {
		if lastErr != nil {
			return "", lastErr
		}
		return "", errors.New("quic initial has no crypto frame")
	}
	cryptoData, err := assembleCryptoData(fragments)
	if err != nil {
		return "", err
	}
	return parseClientHelloSNI(cryptoData)
}

func decryptInitialPayload(pkt []byte) ([]byte, error) {
	hdr, isInitial, err := parseQUICInitial(pkt)
	if err != nil {
		return nil, err
	}
	if !isInitial {
		return nil, errors.New("not a quic initial packet")
	}
	pnOffset := hdr.pnOffset
	packetEnd := hdr.packetEnd
	if pnOffset+4+16 > packetEnd {
		return nil, errors.New("quic initial packet too small for header protection sample")
	}

	salt := quicSaltV1
	keyLabel, ivLabel, hpLabel := "quic key", "quic iv", "quic hp"
	if hdr.version == quicVersion2 {
		salt = quicSaltV2
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	}
	initialSecret := hkdf.Extract(sha256.New, hdr.dcid, salt)
	clientSecret := hkdfExpandLabel(sha256.New, initialSecret, "client in", nil, sha256.Size)
	key := hkdfExpandLabel(sha256.New, clientSecret, keyLabel, nil, 16)
	iv := hkdfExpandLabel(sha256.New, clientSecret, ivLabel, nil, 12)
	hpKey := hkdfExpandLabel(sha256.New, clientSecret, hpLabel, nil, 16)

	buf := append([]byte(nil), pkt[:packetEnd]...)
	sample := buf[pnOffset+4 : pnOffset+4+16]
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, sample)
	buf[0] ^= mask[0] & 0x0f
	pnLen := int(buf[0]&0x03) + 1
	if pnOffset+pnLen > packetEnd {
		return nil, errors.New("quic packet number exceeds packet")
	}
	for i := 0; i < pnLen; i++ {
		buf[pnOffset+i] ^= mask[1+i]
	}
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pn = pn<<8 | uint64(buf[pnOffset+i])
	}
	nonce := make([]byte, len(iv))
	copy(nonce, iv)
	var pnBytes [8]byte
	binary.BigEndian.PutUint64(pnBytes[:], pn)
	for i := 0; i < len(pnBytes); i++ {
		nonce[len(nonce)-len(pnBytes)+i] ^= pnBytes[i]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := buf[:pnOffset+pnLen]
	ciphertext := buf[pnOffset+pnLen : packetEnd]
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt quic initial: %w", err)
	}
	return plain, nil
}

const maxCryptoBytes = 64 * 1024

type quicCryptoFragment struct {
	offset int
	data   []byte
}

func parseCryptoFragments(payload []byte) ([]quicCryptoFragment, error) {
	br := bytes.NewReader(payload)
	var fragments []quicCryptoFragment
	for br.Len() > 0 {
		frameType, err := quicvarint.Read(br)
		if err != nil {
			return nil, fmt.Errorf("read quic frame type: %w", err)
		}
		switch frameType {
		case quicFramePadding, quicFramePing:
		case quicFrameCrypto:
			offset, err := quicvarint.Read(br)
			if err != nil {
				return nil, fmt.Errorf("read quic crypto offset: %w", err)
			}
			length, err := quicvarint.Read(br)
			if err != nil {
				return nil, fmt.Errorf("read quic crypto length: %w", err)
			}
			if length > uint64(br.Len()) {
				return nil, errors.New("quic crypto frame exceeds payload")
			}
			if offset > maxCryptoBytes || length > maxCryptoBytes-offset {
				return nil, errors.New("quic crypto stream is too large")
			}
			data := make([]byte, int(length))
			if _, err := io.ReadFull(br, data); err != nil {
				return nil, fmt.Errorf("read quic crypto data: %w", err)
			}
			fragments = append(fragments, quicCryptoFragment{offset: int(offset), data: data})
		case quicFrameAck, quicFrameAckECN:
			if err := skipAckFrame(br, frameType == quicFrameAckECN); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported quic frame type %#x in initial", frameType)
		}
	}
	return fragments, nil
}

func assembleCryptoData(fragments []quicCryptoFragment) ([]byte, error) {
	maxEnd := 0
	for _, f := range fragments {
		if end := f.offset + len(f.data); end > maxEnd {
			maxEnd = end
		}
	}
	if maxEnd == 0 {
		return nil, errors.New("quic initial has no crypto frame")
	}
	out := make([]byte, maxEnd)
	covered := make([]bool, maxEnd)
	for _, f := range fragments {
		copy(out[f.offset:], f.data)
		for i := f.offset; i < f.offset+len(f.data); i++ {
			covered[i] = true
		}
	}
	contiguous := 0
	for contiguous < len(covered) && covered[contiguous] {
		contiguous++
	}
	if contiguous == 0 {
		return nil, errors.New("quic crypto stream does not start at offset zero")
	}
	return out[:contiguous], nil
}

func collectCryptoData(payload []byte) ([]byte, error) {
	fragments, err := parseCryptoFragments(payload)
	if err != nil {
		return nil, err
	}
	if len(fragments) == 0 {
		return nil, errors.New("quic initial has no crypto frame")
	}
	return assembleCryptoData(fragments)
}

func skipAckFrame(br *bytes.Reader, withECN bool) error {
	// largest_acknowledged, ack_delay, ack_range_count, first_ack_range
	if _, err := quicvarint.Read(br); err != nil {
		return fmt.Errorf("read quic ack field: %w", err)
	}
	if _, err := quicvarint.Read(br); err != nil {
		return fmt.Errorf("read quic ack delay: %w", err)
	}
	rangeCount, err := quicvarint.Read(br)
	if err != nil {
		return fmt.Errorf("read quic ack range count: %w", err)
	}
	if _, err := quicvarint.Read(br); err != nil {
		return fmt.Errorf("read quic first ack range: %w", err)
	}
	if rangeCount > uint64(br.Len()) {
		return errors.New("quic ack range count exceeds frame")
	}
	for i := uint64(0); i < rangeCount; i++ {
		for j := 0; j < 2; j++ {
			if _, err := quicvarint.Read(br); err != nil {
				return fmt.Errorf("read quic ack range: %w", err)
			}
		}
	}
	if withECN {
		for i := 0; i < 3; i++ {
			if _, err := quicvarint.Read(br); err != nil {
				return fmt.Errorf("read quic ack ecn field: %w", err)
			}
		}
	}
	return nil
}

// parseClientHelloSNI parses SNI from a complete or truncated TLS ClientHello.
func parseClientHelloSNI(data []byte) (string, error) {
	if len(data) < 4 {
		return "", errors.New("tls client hello header incomplete")
	}
	if data[0] != 0x01 {
		return "", fmt.Errorf("tls handshake type %#x is not client hello", data[0])
	}
	// The handshake length is not enforced: ClientHello may span CRYPTO frames or packets.
	pos := 4
	// legacy_version + random
	if pos+2+32 > len(data) {
		return "", errors.New("tls client hello truncated before session id")
	}
	pos += 2 + 32
	if pos >= len(data) {
		return "", errors.New("tls client hello missing session id length")
	}
	sessionIDLen := int(data[pos])
	pos++
	if pos+sessionIDLen > len(data) {
		return "", errors.New("tls client hello truncated in session id")
	}
	pos += sessionIDLen
	if pos+2 > len(data) {
		return "", errors.New("tls client hello missing cipher suites length")
	}
	cipherLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if pos+cipherLen > len(data) {
		return "", errors.New("tls client hello truncated in cipher suites")
	}
	pos += cipherLen
	if pos >= len(data) {
		return "", errors.New("tls client hello missing compression length")
	}
	compLen := int(data[pos])
	pos++
	if pos+compLen > len(data) {
		return "", errors.New("tls client hello truncated in compression methods")
	}
	pos += compLen
	if pos+2 > len(data) {
		return "", errors.New("tls client hello missing extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extLen
	if extEnd > len(data) {
		extEnd = len(data)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		length := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+length > extEnd {
			if extType != 0x0000 {
				break
			}
			length = extEnd - pos
		}
		if extType == 0x0000 {
			return parseServerNameExtension(data[pos : pos+length])
		}
		pos += length
	}
	return "", errors.New("tls client hello has no server_name extension in available bytes")
}

func parseServerNameExtension(ext []byte) (string, error) {
	if len(ext) < 2 {
		return "", errors.New("tls server_name extension incomplete")
	}
	listLen := int(binary.BigEndian.Uint16(ext[:2]))
	pos := 2
	end := pos + listLen
	if end > len(ext) {
		end = len(ext)
	}
	for pos+3 <= end {
		nameType := ext[pos]
		nameLen := int(binary.BigEndian.Uint16(ext[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return "", errors.New("tls server_name entry incomplete")
		}
		if nameType == 0 {
			name := strings.TrimRight(string(ext[pos:pos+nameLen]), ".")
			if name == "" {
				return "", errors.New("tls server_name is empty")
			}
			return name, nil
		}
		pos += nameLen
	}
	return "", errors.New("tls server_name has no host_name entry in available bytes")
}

func hkdfExpandLabel(hashFunc func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	var hkdfLabel cryptobyte.Builder
	hkdfLabel.AddUint16(uint16(length))
	hkdfLabel.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes([]byte("tls13 "))
		b.AddBytes([]byte(label))
	})
	hkdfLabel.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(context)
	})
	out := make([]byte, length)
	if _, err := io.ReadFull(hkdf.Expand(hashFunc, secret, hkdfLabel.BytesOrPanic()), out); err != nil {
		panic(fmt.Sprintf("hkdf expand label %q: %v", label, err))
	}
	return out
}
