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

package sip

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sipcapture/sipgrep/internal/metrics"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
)

// countMessage counts a SIP message in the metrics, by method or status
// code; the label values are bounded (known methods, codes 100-699)
func countMessage(msg *Msg) {
	if msg.IsRequest() {
		m := MethodString(msg.ReqResp)
		if msg.ReqResp == MethodUnknown || m == "" {
			m = "OTHER"
		}
		metrics.SIPRequests.With(m).Inc()
		return
	}
	code := "other"
	if msg.ReqResp >= 100 && msg.ReqResp <= 699 {
		code = strconv.Itoa(msg.ReqResp)
	}
	metrics.SIPResponses.With(code).Inc()
}

// Limits
const (
	MaxSIPPayload         = 65536
	MaxCallIDSize         = 1024
	MaxXCallIDSize        = 1024
	CallActiveGraceSecs   = 60
	maxContentLengthDigit = 9
)

// Validation results of a SIP payload
const (
	ValidateNotSIP      = -1
	ValidatePartialSIP  = 0
	ValidateCompleteSIP = 1
	ValidateMultipleSIP = 2
)

// Stats of the call list
type Stats struct {
	Total     int
	Displayed int
}

// Sort options of the call list
type Sort struct {
	By  AttrID
	Asc bool
}

// CallList stores all captured calls
type CallList struct {
	list           []*Call
	active         []*Call
	changed        bool
	sort           Sort
	lastIndex      int
	callids        map[string]*Call
	countUnrotated int
	// lastExpire is the second (of packet time) of the last expiration
	// check of the active calls
	lastExpire int64
	// activeSeq numbers the calls added to the active list and byDst
	// indexes their streams by destination (see streamindex.go)
	activeSeq uint64
	byDst     map[packet.Address][]dstRef
	limit     int
	// mem is the estimated memory of the stored calls, memLimit its
	// limit (0 = none) and memEvicted the calls removed by it
	mem          int64
	memLimit     int64
	memEvicted   int
	onlyCalls    bool
	ignoreIncomp bool

	matchExpr   string
	matchRegex  *regexp.Regexp
	matchInvert bool

	regMethod, regCallID, regXCallID, regResponse, regCSeq *regexp.Regexp
	regFrom, regTo, regContact, regValid, regCL            *regexp.Regexp
	regReason, regWarning                                  *regexp.Regexp
}

var calls = &CallList{callids: map[string]*Call{}}

func xcallidRegex(hdr string) (*regexp.Regexp, error) {
	return regexp.Compile(`(?im)^(` + hdr + `)[ \t]*:[ \t]*([^ \n]+) *\r$`)
}

// Init initializes the call storage
func Init(limit int, onlyCalls, noIncomplete bool) {
	calls = &CallList{
		callids:      map[string]*Call{},
		limit:        limit,
		onlyCalls:    onlyCalls,
		ignoreIncomp: noIncomplete,
	}
	if by := AttrFromName(setting.Value(setting.CLSortField)); by >= 0 {
		calls.sort.By = by
		calls.sort.Asc = setting.Value(setting.CLSortOrder) == "asc"
	} else {
		calls.sort = Sort{AttrCallIndex, true}
	}
	calls.regMethod = regexp.MustCompile(`(?is)^([A-Z]+) [A-Z]+:.* SIP/2\.0 *\r`)
	calls.regCallID = regexp.MustCompile(`(?im)^(Call-ID|i)[ \t]*:[ \t]*([^ \n]+) *\r$`)
	hdr := setting.Value(setting.SIPHeaderXCID)
	if len(hdr)+22 >= AttrMaxLen {
		fmt.Fprintf(os.Stderr, "%s setting too long, using default.\n", setting.Name(setting.SIPHeaderXCID))
		hdr = "X-Call-ID|X-CID"
	}
	var err error
	if calls.regXCallID, err = xcallidRegex(hdr); err != nil {
		fmt.Fprintf(os.Stderr, "%s setting produces regex compilation error: %v using default value instead\n",
			setting.Name(setting.SIPHeaderXCID), err)
		calls.regXCallID, _ = xcallidRegex("X-Call-ID|X-CID")
	}
	calls.regResponse = regexp.MustCompile(`(?is)^SIP/2\.0 *(([0-9]{3}) [^\r]*) *\r`)
	calls.regCSeq = regexp.MustCompile(`(?im)^CSeq[ \t]*:[ \t]*([0-9]{1,10}) [^\n]+\r$`)
	calls.regFrom = regexp.MustCompile(`(?im)^(From|f)[ \t]*:[ \t]*[^:\n]*:(([^@>\n]+)@?[^\r>;\n]+)`)
	calls.regTo = regexp.MustCompile(`(?im)^(To|t)[ \t]*:[ \t]*[^:\n]*:(([^@>\n]+)@?[^\r>;\n]+)`)
	calls.regContact = regexp.MustCompile(`(?im)^(Contact|m)[ \t]*:[ \t]*[^:\n]*:(([^@>\n]+)@?[^\r>;\n]+)`)
	calls.regValid = regexp.MustCompile(`(?i)^([A-Z]+ [A-Z]+:|SIP/2\.0 [0-9]{3})`)
	calls.regCL = regexp.MustCompile(`(?im)^(Content-Length|l)[ \t]*:[ \t]*([0-9]+) *\r$`)
	calls.regReason = regexp.MustCompile(`(?i)Reason: *[^\r\n]*;text="([^\r\n]+)"`)
	calls.regWarning = regexp.MustCompile(`(?i)Warning: *([0-9]*)`)
	AttrRegisterHeaders(setting.Value(setting.CLHeaders))
}

// activeExpire removes from the active list the calls that ended more
// than CallActiveGraceSecs ago. Expiration works with whole seconds, so the
// list is only checked once per second of packet time: checking it for
// every message made the capture quadratic with the number of active
// calls.
func (l *CallList) activeExpire(now time.Time) {
	sec := now.Unix()
	if sec == l.lastExpire {
		return
	}
	l.lastExpire = sec
	n := 0
	for _, call := range l.active {
		if !call.IsActive() {
			if last := call.LastMsg(); last != nil && sec-last.Time().Unix() > CallActiveGraceSecs {
				l.indexCall(call, false)
				call.inActive = false
				continue
			}
		}
		l.active[n] = call
		n++
	}
	clear(l.active[n:])
	l.active = l.active[:n]
}

// addActive appends a call to the active calls list
func (l *CallList) addActive(call *Call) {
	if !call.inActive {
		l.activeSeq++
		call.inActive, call.activeSeq, call.list = true, l.activeSeq, l
		l.active = append(l.active, call)
		l.indexCall(call, true)
	}
}

// removeActive removes a call from the active calls list
func (l *CallList) removeActive(call *Call) {
	if !call.inActive {
		return
	}
	l.indexCall(call, false)
	call.inActive = false
	for j, a := range l.active {
		if a == call {
			l.active = append(l.active[:j], l.active[j+1:]...)
			l.active[len(l.active):cap(l.active)][0] = nil
			break
		}
	}
}

// resetActive sets the active calls list
func (l *CallList) resetActive(active []*Call) {
	for _, c := range l.active {
		c.inActive = false
	}
	l.active = l.active[:0:0]
	l.byDst = nil
	for _, c := range active {
		l.addActive(c)
	}
}

func submatch(re *regexp.Regexp, payload string, n int) (string, bool) {
	m := re.FindStringSubmatchIndex(payload)
	if m == nil || m[2*n] < 0 {
		return "", false
	}
	return payload[m[2*n]:m[2*n+1]], true
}

// GetCallID returns the Call-ID of a payload
func GetCallID(payload string) string {
	v, _ := submatch(calls.regCallID, payload, 2)
	if len(v) > MaxCallIDSize-1 {
		v = v[:MaxCallIDSize-1]
	}
	return v
}

// GetXCallID returns the X-Call-ID of a payload
func GetXCallID(payload string) string {
	v, _ := submatch(calls.regXCallID, payload, 2)
	if len(v) > MaxXCallIDSize-1 {
		v = v[:MaxXCallIDSize-1]
	}
	return v
}

// GetXCallIDs returns the values of all the X-Call-ID headers of a payload
func GetXCallIDs(payload string) []string {
	var ids []string
	for _, m := range calls.regXCallID.FindAllStringSubmatch(payload, -1) {
		v := m[2]
		if len(v) > MaxXCallIDSize-1 {
			v = v[:MaxXCallIDSize-1]
		}
		dup := false
		for _, id := range ids {
			dup = dup || id == v
		}
		if v != "" && !dup {
			ids = append(ids, v)
		}
	}
	return ids
}

// normalizeLineEnds rewrites the headers of a SIP message that uses bare
// LF line endings (not RFC compliant, but sent by some devices) with CRLF,
// so it can be parsed. The body is kept as is, so Content-Length stays
// valid.
func normalizeLineEnds(pkt *packet.Packet) {
	p := pkt.Payload
	nl := bytes.IndexByte(p, '\n')
	if nl <= 0 || p[nl-1] == '\r' || bytes.IndexByte(p[:nl], 0) >= 0 {
		return
	}
	if !calls.regValid.Match(p[:nl]) {
		return
	}
	end := bytes.Index(p, []byte("\n\n"))
	if end < 0 {
		end = len(p)
	} else {
		end += 2
	}
	if bytes.IndexByte(p[:end], '\r') >= 0 {
		return
	}
	out := make([]byte, 0, len(p)+bytes.Count(p[:end], []byte("\n")))
	out = append(out, bytes.ReplaceAll(p[:end], []byte("\n"), []byte("\r\n"))...)
	out = append(out, p[end:]...)
	pkt.Payload = out
}

// cstr returns the payload up to the first NUL byte (C string semantics)
func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// StartsMessage tells if data starts like a SIP request or response
func StartsMessage(data []byte) bool {
	return calls.regValid.Match(data)
}

// ValidatePacket checks if packet payload is a complete SIP message.
// For multiple SIP messages in the same payload, the packet payload is
// truncated to the first message.
func ValidatePacket(pkt *packet.Packet) int {
	normalizeLineEnds(pkt)
	plen := len(pkt.Payload)
	if plen == 0 {
		return ValidateNotSIP
	}
	payload := cstr(pkt.Payload)
	if !calls.regValid.MatchString(payload) {
		return ValidateNotSIP
	}
	cl, ok := submatch(calls.regCL, payload, 2)
	if !ok {
		if plen > MaxSIPPayload {
			return ValidateNotSIP
		}
		return ValidatePartialSIP
	}
	if len(cl) > maxContentLengthDigit {
		cl = cl[:maxContentLengthDigit]
	}
	contentLen, _ := strconv.Atoi(cl)
	sep := strings.Index(payload, "\r\n\r\n")
	if sep < 0 {
		if plen > MaxSIPPayload {
			return ValidateNotSIP
		}
		return ValidatePartialSIP
	}
	bodyStart := sep + 4
	bodyLen := len(payload) - bodyStart
	// The size limit applies to each SIP message, not to the whole
	// segment that may hold many of them
	if bodyStart+contentLen > MaxSIPPayload {
		return ValidateNotSIP
	}
	if contentLen > bodyLen {
		return ValidatePartialSIP
	}
	if contentLen < bodyLen {
		end := bodyStart + contentLen
		if end < 2 || payload[end-1] != '\n' || payload[end-2] != '\r' {
			return ValidateNotSIP
		}
		pkt.SetPayload(pkt.Payload[:end])
		return ValidateMultipleSIP
	}
	return ValidateCompleteSIP
}

// CheckPacket parses a SIP packet and stores it in its call.
// Returns the created message or nil if packet was discarded.
func CheckPacket(pkt *packet.Packet) *Msg {
	return calls.checkPacket(pkt)
}

func (l *CallList) checkPacket(pkt *packet.Packet) *Msg {
	if len(pkt.Payload) > MaxSIPPayload {
		return nil
	}
	normalizeLineEnds(pkt)
	payload := cstr(pkt.Payload)
	callid := GetCallID(payload)
	if callid == "" {
		return nil
	}
	msg := &Msg{}
	if l.getMsgReqResp(msg, payload) == 0 {
		return nil
	}
	countMessage(msg)
	newcall := false
	call := l.callids[callid]
	if call == nil {
		if !l.checkMatchExpression(payload) {
			return nil
		}
		if l.onlyCalls && msg.ReqResp != MethodInvite {
			return nil
		}
		if l.ignoreIncomp && msg.ReqResp > MethodMessage && msg.ReqResp != MethodUnknown {
			return nil
		}
		xcallids := GetXCallIDs(payload)
		xcallid := ""
		if len(xcallids) > 0 {
			xcallid = xcallids[0]
		}
		if l.limit == len(l.list) {
			l.rotate()
		}
		call = NewCall(callid, xcallid)
		call.XCallIDs = xcallids
		call.addMem(callMemSize(payload))
		l.callids[callid] = call
		l.lastIndex++
		call.Index = l.lastIndex
		newcall = true
	}
	msg.Packet = pkt
	if len(call.Msgs) == 0 {
		parseMsgPayload(msg, payload)
		for _, xcallid := range call.XCallIDs {
			if parent := l.callids[xcallid]; parent != nil && parent != call {
				parent.AddXCall(call)
			}
		}
	}
	call.AddMessage(msg)
	call.retransCheck(msg)
	if msg.Retrans != nil {
		metrics.SIPRetransmissions.Inc()
	}
	if call.IsInvite() {
		l.parseMsgMedia(msg, payload)
		call.updateState(msg)
		l.parseExtraHeaders(msg, payload)
		if call.IsActive() {
			l.addActive(call)
		}
	}
	if max := setting.IntValue(setting.SIPMaxTransactions); max > 0 {
		call.trimTransactions(max)
	}
	l.activeExpire(msg.Time())
	if newcall {
		l.insertSorted(call)
		l.own(call)
		l.countUnrotated++
		metrics.DialogsCreated.Inc()
	}
	l.enforceMemLimit(call)
	l.changed = true
	return msg
}

func (l *CallList) isActive(call *Call) bool { return call.inActive }

func (l *CallList) getMsgReqResp(msg *Msg, payload string) int {
	if msg.ReqResp != 0 {
		return msg.ReqResp
	}
	var reqresp, respStr string
	if m := l.regMethod.FindStringSubmatch(payload); m != nil {
		if len(m[1]) >= AttrMaxLen {
			reqresp = "<malformed>"
		} else {
			reqresp = m[1]
		}
	}
	if v, ok := submatch(l.regCSeq, payload, 1); ok {
		// CSeq is a 32-bit unsigned integer (RFC 3261). A value that does
		// not fit is left unset rather than wrapped into another sequence.
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			msg.CSeq = uint32(n)
		}
	}
	if m := l.regResponse.FindStringSubmatch(payload); m != nil {
		if len(m[1]) >= AttrMaxLen {
			respStr = "<malformed>"
		} else {
			respStr = m[1]
		}
		if len(m[2]) >= AttrMaxLen {
			respStr = "<malformed>"
		} else {
			reqresp = m[2]
		}
	}
	msg.ReqResp = MethodFromString(reqresp)
	if msg.ReqResp == 0 && reqresp != "" && !strings.HasPrefix(reqresp, "<malformed>") {
		msg.ReqResp = MethodUnknown
		msg.MethodStr = reqresp
	}
	if msg.ReqResp != 0 && !msg.IsRequest() {
		if def := MethodString(msg.ReqResp); def == "" || def != respStr {
			msg.RespStr = respStr
		}
	}
	return msg.ReqResp
}

func parseMsgPayload(msg *Msg, payload string) {
	msg.parsed = true
	if v, ok := submatch(calls.regFrom, payload, 2); ok {
		msg.From = v
	} else {
		msg.From = "<malformed>"
	}
	if v, ok := submatch(calls.regTo, payload, 2); ok {
		msg.To = v
	} else {
		msg.To = "<malformed>"
	}
	if v, ok := submatch(calls.regContact, payload, 2); ok {
		msg.Contact = v
	}
}

// leadingDigits returns the leading decimal digits of s (sscanf %u).
func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func scanUint32(s string) (uint32, bool) {
	d := leadingDigits(s)
	if d == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(d, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

func scanUint16(s string) (uint16, bool) {
	d := leadingDigits(s)
	if d == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(d, 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(n), true
}

// mediaLine is a parsed SDP m= line
type mediaLine struct {
	mtype   string
	port    uint16
	proto   string
	fmtCode uint32
	fmtName string
}

// parseMediaLine parses "m=<type> <port> RTP/xxx <fmt>" (or UDP/xxx, TCP/RTP/xxx) and
// T.38 fax "m=image <port> udptl t38"
func parseMediaLine(line string) (mediaLine, bool) {
	var ml mediaLine
	f := strings.Fields(line[2:])
	if len(f) < 4 {
		return ml, false
	}
	ml.mtype = f[0]
	if len(ml.mtype) > MediaTypeLen {
		return ml, false
	}
	port, err := strconv.ParseUint(f[1], 10, 16)
	if err != nil {
		return ml, false
	}
	ml.port = uint16(port)
	ml.proto = f[2]
	if strings.EqualFold(f[2], "udptl") {
		ml.fmtName = f[3]
		if len(ml.fmtName) > 29 {
			ml.fmtName = ml.fmtName[:29]
		}
		return ml, true
	}
	// RTP over TCP (RFC 4571): TCP/RTP/AVP, TCP/RTP/SAVP...
	proto := strings.TrimPrefix(f[2], "TCP/")
	if !(strings.HasPrefix(proto, "RTP/") || strings.HasPrefix(proto, "UDP/")) || len(proto) <= 4 {
		return ml, false
	}
	fmtc, ok := scanUint32(f[3])
	if !ok {
		return ml, false
	}
	ml.fmtCode = fmtc
	return ml, true
}

func (l *CallList) parseMsgMedia(msg *Msg, payload string) {
	call := msg.Call
	if msg.Retrans != nil {
		msg.Medias = msg.Retrans.Medias
		return
	}
	var dst, src packet.Address
	var rtpStream, rtcpStream, msgRTPStream *Stream
	var media *Media
	parseRTP := !setting.Disabled(setting.RTPParse)
	addStream := func(s **Stream) {
		if *s != nil {
			if (*s).UDPTL {
				if call.findUDPTLStream(src, (*s).Dst, true) == nil {
					call.AddStream(*s)
				}
			} else if call.findStream(src, (*s).Dst) == nil {
				call.AddStream(*s)
			}
			*s = nil
		}
	}
	lines := strings.FieldsFunc(payload, func(r rune) bool { return r == '\r' || r == '\n' })
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "m="):
			ml, ok := parseMediaLine(line)
			if !ok {
				break
			}
			dst.Port = ml.port
			addStream(&msgRTPStream)
			addStream(&rtpStream)
			addStream(&rtcpStream)
			media = NewMedia(msg)
			media.Type = ml.mtype
			media.Proto = ml.proto
			media.Address = dst
			media.FmtCode = ml.fmtCode
			media.FmtName = ml.fmtName
			msg.AddMedia(media)
			if !parseRTP {
				break
			}
			msgRTPStream = NewStream(media, dst, packet.RTP)
			msgRTPStream.Dst = msg.Packet.Src
			msgRTPStream.Dst.Port = dst.Port
			rtpStream = NewStream(media, dst, packet.RTP)
			if media.IsUDPTL() {
				// T.38 fax: UDPTL packets, no RTCP
				msgRTPStream.UDPTL, rtpStream.UDPTL = true, true
				break
			}
			rtcpStream = NewStream(media, dst, packet.RTCP)
			rtcpStream.Dst.Port++
		case strings.HasPrefix(line, "c=IN IP") && len(line) > 8:
			f := strings.Fields(line[8:])
			if len(f) == 0 {
				break
			}
			addr := f[0]
			if len(addr) > 46 {
				addr = addr[:46]
			}
			dst.IP = addr
			if media != nil {
				media.Address = dst
				if rtpStream != nil {
					rtpStream.Dst.IP = dst.IP
				}
				if rtcpStream != nil {
					rtcpStream.Dst.IP = dst.IP
				}
			}
		case strings.HasPrefix(line, "a=rtpmap:"):
			if media == nil {
				break
			}
			rest := line[9:]
			code, ok := scanUint32(rest)
			if !ok {
				break
			}
			rest = strings.TrimLeft(rest[len(strconv.FormatUint(uint64(code), 10)):], " \t")
			// sscanf %29[^ ] needs at least one char
			if i := strings.IndexByte(rest, ' '); i >= 0 {
				rest = rest[:i]
			}
			if rest == "" {
				break
			}
			if len(rest) > 29 {
				rest = rest[:29]
			}
			media.AddFormat(code, rest)
		case strings.HasPrefix(line, "a=crypto:") && media != nil:
			if c := parseCrypto(line[9:]); c != nil {
				media.Crypto = append(media.Crypto, c)
			}
		case strings.HasPrefix(line, "a=rtcp:") && rtcpStream != nil:
			if p, ok := scanUint16(line[7:]); ok {
				rtcpStream.Dst.Port = p
			}
		}
	}
	addStream(&msgRTPStream)
	addStream(&rtpStream)
	addStream(&rtcpStream)
}

func (l *CallList) parseExtraHeaders(msg *Msg, payload string) {
	// These expressions are not anchored: the regexp engine would try
	// them at every position of every message
	if !mayContainFold(payload, "reason:") {
	} else if v, ok := submatch(l.regReason, payload, 1); ok {
		msg.Call.ReasonTxt = v
	}
	if !mayContainFold(payload, "warning:") {
	} else if v, ok := submatch(l.regWarning, payload, 1); ok && v != "" {
		if len(v) > 9 {
			v = v[:9]
		}
		msg.Call.Warning = setting.Atoi(v)
	}
}

// mayContainFold tells if s may contain lit (lower case ASCII) with
// case-insensitive matching: it is a quick check before running a (?i)
// expression. Non ASCII text always may (Unicode case folding maps some
// letters, like the Kelvin sign, to ASCII ones).
func mayContainFold(s, lit string) bool {
	first := lit[0]
	for i := 0; i+len(lit) <= len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return true
		}
		if c|0x20 != first {
			continue
		}
		j := 1
		for ; j < len(lit); j++ {
			d := s[i+j]
			if d >= 0x80 {
				return true
			}
			if d != lit[j] && (d|0x20 != lit[j] || lit[j] < 'a' || lit[j] > 'z') {
				break
			}
		}
		if j == len(lit) {
			return true
		}
	}
	for i := len(s) - len(lit) + 1; i < len(s); i++ {
		if i >= 0 && s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// HasChanged returns true if the call list changed since the last check
func HasChanged() bool {
	c := calls.changed
	calls.changed = false
	return c
}

// SetChanged marks the call list as changed
func SetChanged() { calls.changed = true }

// Count returns the number of stored calls
func Count() int { return len(calls.list) }

// CountUnrotated returns the number of captured calls including rotated ones
func CountUnrotated() int { return calls.countUnrotated }

// Calls returns the call list (do not modify)
func Calls() []*Call { return calls.list }

// ActiveCalls returns the list of active calls (do not modify)
func ActiveCalls() []*Call { return calls.active }

// IsActiveCall returns true if call is in the active calls list
func IsActiveCall(c *Call) bool { return calls.isActive(c) }

// CallsStats returns the call list stats
func CallsStats() Stats {
	s := Stats{Total: len(calls.list)}
	for _, c := range calls.list {
		if FilterCheckCall(c) {
			s.Displayed++
		}
	}
	return s
}

// FindByIndex returns the call at position index
func FindByIndex(index int) *Call {
	if index < 0 || index >= len(calls.list) {
		return nil
	}
	return calls.list[index]
}

// FindByCallID returns the call with the given Call-ID
func FindByCallID(callid string) *Call { return calls.callids[callid] }

// Clear removes all calls
func Clear() {
	old := calls.list
	calls.callids = map[string]*Call{}
	calls.list = nil
	calls.recountMem(old)
	calls.resetActive(nil)
}

// ClearSoft removes all calls not matching the current filter
func ClearSoft() {
	calls.callids = map[string]*Call{}
	var list, active []*Call
	for _, c := range calls.list {
		if FilterCheckCall(c) {
			list = append(list, c)
			calls.callids[c.CallID] = c
		}
	}
	for _, c := range calls.active {
		if FilterCheckCall(c) {
			active = append(active, c)
		}
	}
	old := calls.list
	calls.list = list
	calls.recountMem(old)
	calls.resetActive(active)
}

// Rotate removes the oldest unlocked call
func Rotate() { calls.rotate() }

func (l *CallList) rotate() {
	for i, call := range l.list {
		if call.Locked {
			continue
		}
		delete(l.callids, call.CallID)
		l.removeActive(call)
		l.disown(call)
		metrics.DialogsRotated.Inc()
		l.list = append(l.list[:i], l.list[i+1:]...)
		l.list[len(l.list):cap(l.list)][0] = nil
		return
	}
}

// SetMatchExpression sets the payload match expression for new dialogs.
// Returns false if expression is not valid.
func SetMatchExpression(expr string, insensitive, invert bool) bool {
	calls.matchExpr = expr
	calls.matchInvert = invert
	flags := "(?sU"
	if insensitive {
		flags += "i"
	}
	re, err := regexp.Compile(flags + ")" + expr)
	if err != nil {
		calls.matchRegex = nil
		return false
	}
	calls.matchRegex = re
	return true
}

// MatchExpression returns the match expression
func MatchExpression() string { return calls.matchExpr }

func (l *CallList) checkMatchExpression(payload string) bool {
	if l.matchExpr == "" || l.matchRegex == nil {
		return true
	}
	return l.matchRegex.MatchString(payload) != l.matchInvert
}

// SetSortOptions sets the call list sorting and resorts the list
func SetSortOptions(s Sort) {
	calls.sort = s
	SortList()
}

// SortOptions returns the call list sorting
func SortOptions() Sort { return calls.sort }

// SortList sorts the call list using current sort options
func SortList() {
	old := calls.list
	calls.list = make([]*Call, 0, len(old))
	for _, c := range old {
		calls.insertSorted(c)
	}
}

func (l *CallList) insertSorted(c *Call) {
	n := len(l.list)
	pos := 0
	for i := n - 1; i >= 0; i-- {
		cmp := AttrCompare(c, l.list[i], l.sort.By)
		if (l.sort.Asc && cmp > 0) || (!l.sort.Asc && cmp < 0) {
			pos = i + 1
			break
		}
	}
	l.list = append(l.list, nil)
	copy(l.list[pos+1:], l.list[pos:])
	l.list[pos] = c
}

// CheckRTPPacket checks if the packet belongs to a known RTP/RTCP stream
func CheckRTPPacket(pkt *packet.Packet) *Stream { return calls.CheckRTPPacket(pkt) }
