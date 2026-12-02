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
	"math"
	"strings"

	"github.com/google/gopacket"
	"github.com/sipcapture/sipgrep/internal/pcapfilter"
)

const (
	// defaultBufferBytes is the libpcap default buffer size on Linux
	defaultBufferBytes = 2 * 1024 * 1024
	// minBufferBytes is the smallest buffer tried when memory is short
	minBufferBytes = 128 * 1024
)

// isNoMemory tells if a capture can't be activated for lack of memory
// for its buffer
func isNoMemory(err error) bool {
	if err == nil {
		return false
	}
	e := strings.ToLower(err.Error())
	return strings.Contains(e, "cannot allocate memory") || strings.Contains(e, "out of memory") ||
		strings.Contains(e, "rx ring") || strings.Contains(e, "enomem")
}

// bufferBytes converts a buffer size in MB to the byte count passed to
// libpcap, which takes a C int: bigger values are capped instead of
// overflowing into a negative size that libpcap silently ignores.
func bufferBytes(bufferMB int) int {
	b := int64(bufferMB) * 1024 * 1024
	if b > math.MaxInt32 {
		b = math.MaxInt32
	}
	return int(b)
}

// goMatcher runs a filter compiled without libpcap on packets in user space
type goMatcher struct{ m *pcapfilter.Matcher }

func (g goMatcher) Matches(_ gopacket.CaptureInfo, data []byte) bool { return g.m.Match(data) }

// compileGoBPF compiles a capture filter for packets of a datalink type
// without libpcap
func compileGoBPF(link int, expr string) (bpfMatcher, error) {
	l, err := pcapfilter.ForDLT(link, DatalinkSize(link))
	if err != nil {
		return nil, err
	}
	m, err := pcapfilter.NewMatcher(expr, l)
	if err != nil {
		return nil, err
	}
	return goMatcher{m}, nil
}

// cookedFrame turns a frame of a datalink type into a Linux cooked one.
// Returns nil for frames that aren't IP or ARP.
func cookedFrame(link int, data []byte, wire int) ([]byte, int) {
	var (
		hl     int
		proto  uint16
		hatype uint16 = 0xffff
		addr   []byte
	)
	switch link {
	case dltEN10MB:
		if len(data) < 14 {
			return nil, 0
		}
		hatype, addr = 1, data[6:12]
		hl, proto = 14, binary.BigEndian.Uint16(data[12:])
		for (proto == 0x8100 || proto == 0x88a8 || proto == 0x9100) && len(data) >= hl+4 {
			proto = binary.BigEndian.Uint16(data[hl+2:])
			hl += 4
		}
	default:
		hl = DatalinkSize(link)
		if link == dltNull || link == dltLoop {
			hatype = 772 // ARPHRD_LOOPBACK
		}
		if hl < 0 || len(data) <= hl {
			return nil, 0
		}
		switch data[hl] >> 4 {
		case 4:
			proto = 0x0800
		case 6:
			proto = 0x86dd
		default:
			return nil, 0
		}
	}
	out := make([]byte, 16+len(data)-hl)
	binary.BigEndian.PutUint16(out[2:], hatype)
	binary.BigEndian.PutUint16(out[4:], uint16(len(addr)))
	copy(out[6:14], addr)
	binary.BigEndian.PutUint16(out[14:], proto)
	copy(out[16:], data[hl:])
	return out, wire - hl + 16
}
