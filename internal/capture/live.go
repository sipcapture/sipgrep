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
