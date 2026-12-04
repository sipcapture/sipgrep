// sipgrep - SIP messages flow viewer
//
// (C) Homer Project 2014-2026 (http://www.sipcapture.org)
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

package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// ANSI colours used by the sipgrep 2.x line dumper.
const (
	cReset   = "\033[0m"
	cBRed    = "\033[1m\033[31m"
	cBGreen  = "\033[1m\033[32m"
	cBYellow = "\033[1m\033[33m"
	cBBlue   = "\033[1m\033[34m"
	cBMagen  = "\033[1m\033[35m"
	cBCyan   = "\033[1m\033[36m"
)

type sipInfo struct {
	isRequest  bool
	method     string
	ruri       string // request URI (requests)
	reply      int
	reason     string // reason phrase (responses)
	cseqNum    uint32
	cseqMethod string
	callID     string
	from       string
	to         string
	ua         string
	hasToTag   bool
}

// parseSIP extracts the few headers the grep mode needs from a SIP message.
func parseSIP(msg []byte) sipInfo {
	var p sipInfo
	s := string(msg)
	lines := strings.Split(s, "\n")
	if len(lines) == 0 {
		return p
	}
	first := strings.TrimRight(lines[0], "\r")
	if strings.HasPrefix(first, "SIP/2.0") {
		fields := strings.SplitN(first, " ", 3)
		if len(fields) >= 2 {
			p.reply, _ = strconv.Atoi(fields[1])
		}
		if len(fields) == 3 {
			p.reason = strings.TrimSpace(fields[2])
		}
	} else {
		p.isRequest = true
		if i := strings.IndexByte(first, ' '); i > 0 {
			p.method = first[:i]
			rest := strings.TrimSpace(first[i+1:])
			if j := strings.LastIndexByte(rest, ' '); j > 0 {
				rest = rest[:j]
			}
			p.ruri = rest
		} else {
			p.method = first
		}
	}
	for _, ln := range lines[1:] {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			break // end of headers
		}
		name, val, ok := cutHeader(ln)
		if !ok {
			continue
		}
		lname := strings.ToLower(name)
		switch {
		case lname == "call-id" || lname == "i":
			if p.callID == "" {
				p.callID = strings.TrimSpace(val)
			}
		case lname == "cseq":
			f := strings.Fields(val)
			if len(f) >= 1 {
				n, _ := strconv.ParseUint(f[0], 10, 32)
				p.cseqNum = uint32(n)
			}
			if len(f) >= 2 {
				p.cseqMethod = f[1]
			}
		case lname == "from" || lname == "f":
			if p.from == "" {
				p.from = strings.TrimSpace(val)
			}
		case lname == "to" || lname == "t":
			if p.to == "" {
				p.to = strings.TrimSpace(val)
				p.hasToTag = strings.Contains(strings.ToLower(val), ";tag=")
			}
		case lname == "user-agent":
			if p.ua == "" {
				p.ua = strings.TrimSpace(val)
			}
		}
	}
	return p
}

func cutHeader(ln string) (name, val string, ok bool) {
	i := strings.IndexByte(ln, ':')
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(ln[:i]), ln[i+1:], true
}

// messageLen returns the length of the first SIP message in seg, using the
// Content-Length header to find the end of the body. It returns len(seg) when
// the boundary cannot be determined.
func messageLen(seg []byte) int {
	sep := []byte("\r\n\r\n")
	idx := indexOf(seg, sep)
	sepLen := 4
	if idx < 0 {
		sep = []byte("\n\n")
		idx = indexOf(seg, sep)
		sepLen = 2
	}
	if idx < 0 {
		return len(seg)
	}
	headerEnd := idx + sepLen
	cl := contentLength(seg[:headerEnd])
	if cl < 0 {
		return len(seg)
	}
	total := headerEnd + cl
	if total > len(seg) || total < headerEnd {
		return len(seg)
	}
	return total
}

func contentLength(hdr []byte) int {
	lines := strings.Split(string(hdr), "\n")
	for _, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		name, val, ok := cutHeader(ln)
		if !ok {
			continue
		}
		l := strings.ToLower(name)
		if l == "content-length" || l == "l" {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || n < 0 {
				return -1
			}
			return n
		}
	}
	return -1
}

func indexOf(b, sub []byte) int {
	return strings.Index(string(b), string(sub))
}

// printMessage writes one SIP message in the sipgrep 2.x headless format.
func (st *state) printMessage(pkt *packet.Packet, msg []byte) {
	var b strings.Builder
	if st.o.quiet < 2 {
		b.WriteByte('\n')
		b.WriteByte(protoIdent(pkt.Proto))
	}
	if st.o.showProto {
		fmt.Fprintf(&b, "(%d)", pkt.Proto)
	}
	b.WriteByte(' ')
	b.WriteString(st.timestamp(pkt.Time()))
	if hasPorts(pkt.Proto) && (pkt.Src.Port != 0 || pkt.Dst.Port != 0) {
		fmt.Fprintf(&b, "%s:%d -> %s:%d\n", pkt.Src.IP, pkt.Src.Port, pkt.Dst.IP, pkt.Dst.Port)
	} else {
		fmt.Fprintf(&b, "%s -> %s\n", pkt.Src.IP, pkt.Dst.IP)
	}
	b.WriteByte('\n')
	st.writePayload(&b, msg)
	b.WriteByte('\n')
	os.Stdout.WriteString(b.String())
}

func hasPorts(proto uint8) bool {
	return proto == packet.ProtoTCP || proto == packet.ProtoUDP || proto == packet.ProtoSCTP
}

func (st *state) timestamp(t time.Time) string {
	if st.tsDelta {
		var d time.Duration
		if !st.prevTS.IsZero() {
			d = t.Sub(st.prevTS)
		}
		st.prevTS = t
		if d < 0 {
			d = 0
		}
		return fmt.Sprintf("+%d.%06d ", int(d/time.Second), int(d%time.Second/time.Microsecond))
	}
	t = t.Local()
	return fmt.Sprintf("%04d/%02d/%02d %02d:%02d:%02d.%06d ",
		t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond()/1000)
}

// writePayload writes the message payload, colourising the significant SIP
// tokens like sipgrep 2.x (unless -C disabled colours).
func (st *state) writePayload(b *strings.Builder, msg []byte) {
	lines := strings.Split(string(msg), "\n")
	viaDone := false
	for i, ln := range lines {
		if i == len(lines)-1 && ln == "" {
			break
		}
		hadCR := strings.HasSuffix(ln, "\r")
		ln = strings.TrimRight(ln, "\r")
		if !st.o.useColor {
			b.WriteString(sanitize(ln))
		} else {
			st.colorLine(b, ln, i == 0, &viaDone)
		}
		_ = hadCR
		b.WriteByte('\n')
	}
}

func (st *state) colorLine(b *strings.Builder, ln string, first bool, viaDone *bool) {
	switch {
	case first && strings.HasPrefix(ln, "SIP/2.0"):
		// Status line: colour the reason after "SIP/2.0 ".
		if len(ln) > 8 {
			b.WriteString(sanitize(ln[:8]))
			b.WriteString(cBYellow)
			b.WriteString(sanitize(ln[8:]))
			b.WriteString(cReset)
			return
		}
	case first:
		// Request line: colour the method token.
		if i := strings.IndexByte(ln, ' '); i > 0 {
			b.WriteString(cBRed)
			b.WriteString(sanitize(ln[:i]))
			b.WriteString(cReset)
			b.WriteString(sanitize(ln[i:]))
			return
		}
	case hasPrefixFold(ln, "Call-ID:") || hasPrefixFold(ln, "i:"):
		colorValue(b, ln, cBMagen)
		return
	case hasPrefixFold(ln, "From:") || hasPrefixFold(ln, "f:"):
		colorTag(b, ln, cBBlue)
		return
	case hasPrefixFold(ln, "To:") || hasPrefixFold(ln, "t:"):
		colorTag(b, ln, cBGreen)
		return
	case !*viaDone && (hasPrefixFold(ln, "Via:") || hasPrefixFold(ln, "v:")):
		if colorBranch(b, ln, cBCyan) {
			*viaDone = true
			return
		}
	}
	b.WriteString(sanitize(ln))
}

// colorValue colours the header value after the first colon.
func colorValue(b *strings.Builder, ln, color string) {
	i := strings.IndexByte(ln, ':')
	b.WriteString(sanitize(ln[:i+1]))
	b.WriteString(color)
	b.WriteString(sanitize(ln[i+1:]))
	b.WriteString(cReset)
}

// colorTag colours from the ";tag=" parameter to the end of the line.
func colorTag(b *strings.Builder, ln, color string) {
	j := strings.Index(strings.ToLower(ln), ";tag=")
	if j < 0 {
		b.WriteString(sanitize(ln))
		return
	}
	b.WriteString(sanitize(ln[:j]))
	b.WriteString(color)
	b.WriteString(sanitize(ln[j:]))
	b.WriteString(cReset)
}

// colorBranch colours the Via branch parameter.
func colorBranch(b *strings.Builder, ln, color string) bool {
	j := strings.Index(ln, "branch=")
	if j < 0 {
		return false
	}
	end := strings.IndexByte(ln[j:], ';')
	b.WriteString(sanitize(ln[:j]))
	b.WriteString(color)
	if end < 0 {
		b.WriteString(sanitize(ln[j:]))
		b.WriteString(cReset)
	} else {
		b.WriteString(sanitize(ln[j : j+end]))
		b.WriteString(cReset)
		b.WriteString(sanitize(ln[j+end:]))
	}
	return true
}

func hasPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	return strings.EqualFold(s[:len(prefix)], prefix)
}

// sanitize replaces non-printable bytes with '.' like sipgrep 2.x.
func sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c < 0x7f || c == '\t' {
			b.WriteByte(c)
		} else {
			b.WriteByte('.')
		}
	}
	return b.String()
}
