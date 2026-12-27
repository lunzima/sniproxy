package sniproxy

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func FuzzParseQUIC(f *testing.F) {
	if raw, err := os.ReadFile("testdata/curl_initial.hex"); err == nil {
		if seed, err := hex.DecodeString(strings.TrimSpace(string(raw))); err == nil {
			f.Add(seed)
		}
	}
	f.Add([]byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{0xc1, 0x6b, 0x33, 0x43, 0xcf, 0x04, 0xde, 0xad, 0xbe, 0xef})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		hdr, isInitial, err := parseQUICInitial(data)
		if err == nil && isInitial {
			_ = buildVersionNegotiation(hdr)
		}
		_, _ = parseCryptoFragments(data)
		_, _ = parseClientHelloSNI(data)
		_, _ = parseServerNameExtension(data)
	})
}
