/* {{{ Copyright 2017 Paul Tagliamonte
 * Modifications Copyright 2026 by Lunzima.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License. }}} */

package sniproxy

import (
	"fmt"
	"regexp"
)

var tlsHeaderLength = 5

// fqdnRegex is compiled once at package level for performance
var fqdnRegex = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,})$`)

// GetHostname extracts the SNI hostname from a TLS ClientHello.
func GetHostname(data []byte) (string, error) {
	if len(data) == 0 || data[0] != 0x16 {
		return "", fmt.Errorf("doesn't look like a TLS Client Hello")
	}

	extensions, err := getExtensionBlock(data)
	if err != nil {
		return "", err
	}
	sn, err := getSNBlock(extensions)
	if err != nil {
		return "", err
	}
	sni, err := getSNIBlock(sn)
	if err != nil {
		return "", err
	}
	return string(sni), nil
}

// lengthFromData reads a big-endian uint16 at index.
func lengthFromData(data []byte, index int) int {
	return int(data[index])<<8 | int(data[index+1])
}

// getSNIBlock extracts the raw SNI payload from the Server Name list.
func getSNIBlock(data []byte) ([]byte, error) {
	for index := 0; index+2 < len(data); {
		length := lengthFromData(data, index)
		endIndex := index + 2 + length
		if endIndex > len(data) {
			break
		}
		if data[index+2] == 0x00 { /* SNI */
			sni := data[index+3:]
			if len(sni) < 2 {
				return nil, fmt.Errorf("SNI block too short")
			}
			sniLength := lengthFromData(sni, 0)
			if sniLength > len(sni)-2 {
				return nil, fmt.Errorf("SNI length %d exceeds available data %d", sniLength, len(sni)-2)
			}
			return sni[2 : 2+sniLength], nil
		}
		index = endIndex
	}
	return nil, fmt.Errorf("finished parsing the SN block without finding an SNI")
}

// getSNBlock returns the Server Name (type 0) extension payload.
func getSNBlock(data []byte) ([]byte, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("not enough bytes to be an SN block")
	}
	extensionLength := lengthFromData(data, 0)
	if extensionLength != len(data)-2 {
		return nil, fmt.Errorf("extension block length %d does not match %d available bytes", extensionLength, len(data)-2)
	}
	data = data[2:]
	for index := 0; index+4 <= len(data); {
		length := lengthFromData(data, index+2)
		endIndex := index + 4 + length
		if endIndex > len(data) {
			return nil, fmt.Errorf("SN extension length %d exceeds available data %d", length, len(data)-index-4)
		}
		if data[index] == 0x00 && data[index+1] == 0x00 {
			return data[index+4 : endIndex], nil
		}
		index = endIndex
	}
	return nil, fmt.Errorf("finished parsing the extension block without finding an SN block")
}

// getExtensionBlock returns the extensions section of a TLS ClientHello.
func getExtensionBlock(data []byte) ([]byte, error) {
	// TLS record (5 bytes), handshake header (4), version and random (34).
	index := tlsHeaderLength + 38
	if len(data) <= index+1 {
		return nil, fmt.Errorf("not enough bits to be a Client Hello")
	}

	if next := index + 1 + int(data[index]); next+2 < len(data) {
		index = next
	} else {
		return nil, fmt.Errorf("not enough bytes for the SessionID")
	}
	if next := index + 2 + lengthFromData(data, index); next+1 < len(data) {
		index = next
	} else {
		return nil, fmt.Errorf("not enough bytes for the cipher list")
	}
	if next := index + 1 + int(data[index]); next < len(data) {
		index = next
	} else {
		return nil, fmt.Errorf("not enough bytes for the compression length")
	}
	if index >= len(data) {
		return nil, fmt.Errorf("no extensions")
	}
	return data[index:], nil
}

// isValidFQDN validates if the given hostname is a valid FQDN.
func isValidFQDN(hostname string) bool {
	return fqdnRegex.MatchString(hostname)
}

// vim: foldmethod=marker
