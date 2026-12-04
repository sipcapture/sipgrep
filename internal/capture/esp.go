// sipgrep - SIP messages flow viewer
//
// (C) Homer Project 2014-2026 (http://www.sipcapture.org)
// Copyright (C) 2013-2026 Ivan Alonso (Kaian), Irontec S.L. (sngrep, original C code)
//
// This program is a Go port of sngrep (https://github.com/irontec/sngrep).
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package capture

import (
	"encoding/binary"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// ESPHeaderLen is the ESP header length (SPI + sequence)
const ESPHeaderLen = 8

var espICVLengths = []int{12, 16, 24, 32, 0}

// ESPNullParse parses an ESP packet using NULL encryption, guessing the
// ICV length. Returns inner protocol, ports, payload offset and length
// (offset relative to the ESP header start).
func ESPNullParse(esp []byte) (proto uint8, sport, dport uint16, poff, plen int, ok bool) {
	if len(esp) < ESPHeaderLen+8 {
		return
	}
	inner := esp[ESPHeaderLen:]
	n := len(inner)
	for _, icv := range espICVLengths {
		if n < icv+2 {
			continue
		}
		next := inner[n-icv-1]
		pad := int(inner[n-icv-2])
		if next != packet.ProtoUDP && next != packet.ProtoTCP {
			continue
		}
		if 2+pad+icv > n {
			continue
		}
		tlen := n - icv - 2 - pad
		valid := true
		for i := 0; i < pad; i++ {
			if inner[tlen+i] != byte(i+1) {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		if next == packet.ProtoTCP {
			if tlen < 20 {
				continue
			}
			off := int(inner[12]>>4) * 4
			if off < 20 || off > tlen {
				continue
			}
			return packet.ProtoTCP, binary.BigEndian.Uint16(inner), binary.BigEndian.Uint16(inner[2:]),
				ESPHeaderLen + off, tlen - off, true
		}
		if tlen < 8 {
			continue
		}
		if int(binary.BigEndian.Uint16(inner[4:])) != tlen {
			continue
		}
		return packet.ProtoUDP, binary.BigEndian.Uint16(inner), binary.BigEndian.Uint16(inner[2:]),
			ESPHeaderLen + 8, tlen - 8, true
	}
	return
}
