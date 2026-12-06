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
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
)

// RTP related constants
const (
	RTPVersionRFC1889  = 2
	RTPHdrLength       = 12
	RTCPHdrLength      = 4
	StreamInactiveSecs = 3
)

// RTCP header types
const (
	rtcpSR    = 200
	rtcpRR    = 201
	rtcpSDES  = 202
	rtcpBYE   = 203
	rtcpAPP   = 204
	rtcpRTPFB = 205
	rtcpPSFB  = 206
	rtcpXR    = 207
)

const rtcpXRVoIPMetrics = 7

// Telephone event errors
const (
	TelEventNoError = iota
	TelEventShort
	TelEventWrongVersion
	TelEventUnknown
)

type rtpEncoding struct {
	id     uint32
	name   string
	format string
}

var encodings = []rtpEncoding{
	{0, "PCMU/8000", "g711u"},
	{3, "GSM/8000", "gsm"},
	{4, "G723/8000", "g723"},
	{5, "DVI4/8000", "dvi"},
	{6, "DVI4/16000", "dvi"},
	{7, "LPC/8000", "lpc"},
	{8, "PCMA/8000", "g711a"},
	{9, "G722/8000", "g722"},
	{10, "L16/44100", "l16"},
	{11, "L16/44100", "l16"},
	{12, "QCELP/8000", "qcelp"},
	{13, "CN/8000", "cn"},
	{14, "MPA/90000", "mpa"},
	{15, "G728/8000", "g728"},
	{16, "DVI4/11025", "dvi"},
	{17, "DVI4/22050", "dvi"},
	{18, "G729/8000", "g729"},
	{25, "CelB/90000", "celb"},
	{26, "JPEG/90000", "jpeg"},
	{28, "nv/90000", "nv"},
	{31, "H261/90000", "h261"},
	{32, "MPV/90000", "mpv"},
	{33, "MP2T/90000", "mp2t"},
	{34, "H263/90000", "h263"},
}

// RTPStats are the RTP stream quality statistics
type RTPStats struct {
	Initialized    bool
	PayloadType    uint8
	SSRC           uint32
	FirstSeq       uint16
	LastSeq        uint16
	MaxSeq         uint32
	BaseSeq        uint32
	Cycles         uint32
	FirstTS        uint32
	LastTS         uint32
	LastTime       time.Time
	Received       uint32
	Duplicates     uint32
	OutOfOrder     uint32
	Marker         uint32
	ComfortNoise   uint32
	TelephoneEvent uint32
	WrongTimestamp uint32
	Jitter         float64
	Transit        float64
	MaxDelta       float64
	MinDelta       float64
	MeanDelta      float64
	DeltaSamples   uint32
	JitterMs       float64
	MaxJitter      float64
	MinJitter      float64
	MeanJitter     float64
	JitterSamples  uint32
	Regular        uint32
}

// RTCPInfo stores information parsed from RTCP packets
type RTCPInfo struct {
	SPC      uint32
	Lost     int32
	HSeq     uint32
	Jitter   uint32
	Reported bool
	FLost    uint8
	FDiscard uint8
	MOSL     uint8
	MOSC     uint8

	// Summary of all the RTCP packets of the stream
	SRCount, RRCount, XRCount uint32
	// Blocks is the number of report blocks
	Blocks uint32
	// MaxFLost and MeanFLost are the fraction lost (/256) of report blocks
	MaxFLost  uint8
	MeanFLost float64
	// MaxJitter is the max interarrival jitter (timestamp units)
	MaxJitter uint32
	// Round trip time (ms) computed from LSR/DLSR as seen at the capture
	// point (RFC 3550 section 6.4.1)
	RTTSamples               uint32
	RTTLast, RTTMax, RTTMean float64
}

// Event is a RFC4733 telephone event
type Event struct {
	Stream   *Stream
	Error    int
	Time     time.Time
	Volume   uint8
	Duration uint16
	End      bool
	DTMF     byte
}

// Stream is a RTP or RTCP stream
type Stream struct {
	Type           packet.Type
	Src            packet.Address
	Dst            packet.Address
	Media          *Media
	PktCnt         uint32
	Time           time.Time
	LastTm         int64
	TelephoneEvent bool
	Events         []*Event
	Stats          RTPStats
	FmtCode        uint32
	RTCP           RTCPInfo
	// UDPTL is true for T.38 fax streams (m=image udptl): their packets are
	// not RTP so no RTP statistics are computed
	UDPTL bool
	// srtp is the SRTP decryption state (SDES keys)
	srtp *srtpState
}

// Label returns the protocol name of the stream to display (RTP, RTCP, T38)
func (s *Stream) Label() string {
	switch {
	case s == nil:
		return ""
	case s.UDPTL:
		return "T38"
	case s.Type == packet.RTCP && s.Media.Secure():
		return "SRTCP"
	case s.Type == packet.RTCP:
		return "RTCP"
	case s.Media.Secure():
		return "SRTP"
	}
	return "RTP"
}

// NewStream creates a new stream
func NewStream(media *Media, dst packet.Address, typ packet.Type) *Stream {
	return &Stream{Type: typ, Media: media, Dst: dst}
}

func (s *Stream) complete(src packet.Address) { s.Src = src }

func (s *Stream) setFormat(format uint32) { s.FmtCode = format }

func (s *Stream) setTelephoneEvent() {
	if strings.HasPrefix(s.Format(), "telephone-event") {
		s.TelephoneEvent = true
	}
}

// Call returns the call owning this stream
func (s *Stream) Call() *Call {
	if s != nil && s.Media != nil && s.Media.Msg != nil {
		return s.Media.Msg.Call
	}
	return nil
}

// Format returns the stream payload format name
func (s *Stream) Format() string {
	if s == nil || s.Media == nil {
		return ""
	}
	if s.UDPTL {
		return s.Media.PreferedFormat()
	}
	if f := RTPStandardFormat(s.FmtCode); f != "" {
		return f
	}
	return s.Media.Format(s.FmtCode)
}

// Count returns the number of packets of the stream
func (s *Stream) Count() uint32 { return s.PktCnt }

// IsComplete returns true when the stream has received packets
func (s *Stream) IsComplete() bool { return s.PktCnt != 0 }

// IsActive returns true if the stream has received packets recently
func (s *Stream) IsActive() bool {
	return time.Now().Unix()-s.LastTm <= StreamInactiveSecs
}

// IsOlder returns true when s is newer or equal than other (sngrep semantics)
func (s *Stream) IsOlder(other *Stream) bool {
	if other == nil {
		return true
	}
	if s == other {
		return false
	}
	return TimeIsOlder(s.Time, other.Time)
}

// ExpectedCount returns the number of expected packets
func (s *Stream) ExpectedCount() uint32 {
	if s == nil || !s.Stats.Initialized {
		return 0
	}
	return s.Stats.MaxSeq - s.Stats.BaseSeq + 1
}

// LostCount returns the number of lost packets
func (s *Stream) LostCount() uint32 {
	if s == nil || !s.Stats.Initialized {
		return 0
	}
	expected := s.ExpectedCount()
	received := s.Stats.Received - s.Stats.Duplicates
	if expected > received {
		return expected - received
	}
	return 0
}

// DurationMs returns the stream duration in milliseconds
func (s *Stream) DurationMs() uint32 {
	if s == nil || !s.Stats.Initialized {
		return 0
	}
	d := s.Stats.LastTime.Sub(s.Time).Milliseconds()
	if d < 0 {
		return 0
	}
	return uint32(d)
}

// ClockRate returns the stream clock rate (0 if unknown)
func (s *Stream) ClockRate() uint32 {
	if s == nil {
		return 0
	}
	if r := encodingClockRate(s.FmtCode); r != 0 {
		return r
	}
	if s.Media != nil {
		return formatClockRate(s.Media.Format(s.FmtCode))
	}
	return 0
}

func encodingClockRate(code uint32) uint32 {
	for _, e := range encodings {
		if e.id == code {
			return formatClockRate(e.name)
		}
	}
	return 0
}

func formatClockRate(format string) uint32 {
	i := strings.IndexByte(format, '/')
	if i < 0 {
		return 0
	}
	rest := format[i+1:]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	n, err := strconv.ParseUint(rest[:end], 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// RTPStandardFormat returns the short format name of a static payload type
func RTPStandardFormat(code uint32) string {
	for _, e := range encodings {
		if e.id == code {
			return e.format
		}
	}
	return ""
}

// RTPStandardName returns the encoding name of a static payload type
func RTPStandardName(code uint32) string {
	for _, e := range encodings {
		if e.id == code {
			return e.name
		}
	}
	return ""
}

func isComfortNoise(pt uint8) bool { return pt == 13 || pt == 19 }

func (st *RTPStats) extendedSeq(seq uint16) uint32 {
	cycles := st.Cycles
	maxSeq := uint16(st.MaxSeq & 0xffff)
	if st.Initialized && seq < maxSeq && maxSeq-seq > 30000 {
		cycles += 0x10000
		st.Cycles = cycles
	} else if st.Initialized && seq > maxSeq && seq-maxSeq > 30000 && cycles >= 0x10000 {
		cycles -= 0x10000
	}
	return cycles + uint32(seq)
}

func timeSecs(t time.Time) float64 {
	return float64(t.Unix()) + float64(t.Nanosecond()/1000)/1000000.0
}

func (s *Stream) updateRTPStats(pkt *packet.Packet) {
	payload := pkt.Payload
	if s.Type != packet.RTP || s.UDPTL || len(payload) < RTPHdrLength {
		return
	}
	st := &s.Stats
	marker := payload[1]>>7 != 0
	pt := payload[1] & 0x7f
	seq := binary.BigEndian.Uint16(payload[2:])
	ts := binary.BigEndian.Uint32(payload[4:])
	ssrc := binary.BigEndian.Uint32(payload[8:])
	ptime := pkt.Time()

	if !st.Initialized {
		*st = RTPStats{}
		st.Initialized = true
		st.PayloadType = pt
		st.SSRC = ssrc
		st.FirstSeq, st.LastSeq = seq, seq
		st.BaseSeq, st.MaxSeq = uint32(seq), uint32(seq)
		st.FirstTS, st.LastTS = ts, ts
		st.LastTime = ptime
		st.Received = 1
		if marker {
			st.Marker++
		}
		if isComfortNoise(pt) {
			st.ComfortNoise++
		}
		if s.TelephoneEvent {
			st.TelephoneEvent++
		}
		if clock := s.ClockRate(); clock != 0 {
			st.Transit = timeSecs(ptime)*float64(clock) - float64(ts)
		}
		return
	}

	extSeq := st.extendedSeq(seq)
	st.Received++
	st.PayloadType = pt
	st.SSRC = ssrc
	regular, accepted := true, true
	if marker {
		st.Marker++
		regular = false
	}
	if isComfortNoise(pt) {
		st.ComfortNoise++
		regular = false
	}
	if s.TelephoneEvent {
		st.TelephoneEvent++
		regular = false
	}
	if ts-st.FirstTS >= 0x80000000 {
		st.WrongTimestamp++
		regular = false
		accepted = false
	}
	if extSeq > st.MaxSeq {
		if extSeq > st.MaxSeq+1 {
			st.OutOfOrder++
		}
		st.MaxSeq = extSeq
	} else if seq == st.LastSeq && ts == st.LastTS {
		st.Duplicates++
		st.OutOfOrder++
		accepted = false
	} else {
		st.OutOfOrder++
		accepted = false
	}
	if !accepted {
		return
	}

	clock := s.ClockRate()
	delta := float64(ptime.Sub(st.LastTime).Microseconds()) / 1000.0
	if regular {
		if delta > st.MaxDelta {
			st.MaxDelta = delta
		}
		if st.DeltaSamples == 0 || delta < st.MinDelta {
			st.MinDelta = delta
		}
		st.DeltaSamples++
		st.MeanDelta += (delta - st.MeanDelta) / float64(st.DeltaSamples)
		st.Regular++
	}
	if clock != 0 && !s.TelephoneEvent {
		arrival := timeSecs(ptime) * float64(clock)
		transit := arrival - float64(ts)
		d := transit - st.Transit
		if d < 0 {
			d = -d
		}
		if st.Received > 1 {
			st.Jitter += (d - st.Jitter) / 16.0
		}
		st.Transit = transit
		st.JitterMs = st.Jitter * 1000 / float64(clock)
		if regular {
			if st.JitterMs > st.MaxJitter {
				st.MaxJitter = st.JitterMs
			}
			if st.JitterSamples == 0 || st.JitterMs < st.MinJitter {
				st.MinJitter = st.JitterMs
			}
			st.JitterSamples++
			st.MeanJitter += (st.JitterMs - st.MeanJitter) / float64(st.JitterSamples)
		}
	}
	st.LastSeq = seq
	st.LastTS = ts
	st.LastTime = ptime
}

func (s *Stream) addEvent(pkt *packet.Packet) {
	payload := pkt.Payload
	ev := &Event{Stream: s, Time: pkt.Time()}
	s.Events = append(s.Events, ev)
	if len(payload) < 12 {
		ev.Error = TelEventShort
		return
	}
	if payload[0]>>6 != 2 {
		ev.Error = TelEventWrongVersion
		return
	}
	cc := int(payload[0] & 0x0f)
	off := 12 + cc*4
	if len(payload) < off+4 {
		ev.Error = TelEventShort
		return
	}
	evt := payload[off]
	if evt > 15 {
		ev.Error = TelEventUnknown
		return
	}
	ev.End = payload[off+1]>>7 != 0
	switch {
	case evt < 10:
		ev.DTMF = '0' + evt
	case evt < 14:
		ev.DTMF = 'A' + evt - 10
	case evt == 14:
		ev.DTMF = '*'
	default:
		ev.DTMF = '#'
	}
	ev.Volume = payload[off+1] & 0x3f
	ev.Duration = binary.BigEndian.Uint16(payload[off+2:])
}

// AddPacket accounts a new packet in the stream
func (s *Stream) AddPacket(pkt *packet.Packet) {
	if s.PktCnt == 0 {
		s.Time = pkt.Time()
	}
	s.updateRTPStats(pkt)
	s.LastTm = time.Now().Unix()
	s.PktCnt++
}

// DataIsRTP checks if data looks like a RTP packet
func DataIsRTP(data []byte) bool {
	if len(data) < RTPHdrLength {
		return false
	}
	pt := data[1] & 0x7f
	return data[0]>>6 == RTPVersionRFC1889 && data[0] > 127 && data[0] < 192 && (pt <= 64 || pt >= 96)
}

// DataIsRTCP checks if data looks like a RTCP packet
func DataIsRTCP(data []byte) bool {
	if len(data) < RTCPHdrLength {
		return false
	}
	return data[0]>>6 == RTPVersionRFC1889 && data[0] > 127 && data[0] < 192 && data[1] >= 192 && data[1] <= 223
}

// ntpMiddle returns the middle 32 bits of the NTP timestamp of t
func ntpMiddle(t time.Time) uint32 {
	secs := uint64(t.Unix()) + 2208988800
	frac := uint64(t.Nanosecond()) * 65536 / 1000000000
	return uint32((secs&0xffff)<<16 | frac)
}

func (s *Stream) parseReportBlocks(payload []byte, offset int, count int, arrival time.Time) {
	info := &s.RTCP
	for i := 0; i < count; i++ {
		if offset+24 > len(payload) {
			break
		}
		blk := payload[offset:]
		info.FLost = blk[4]
		lost := uint32(blk[5])<<16 | uint32(blk[6])<<8 | uint32(blk[7])
		if lost&0x800000 != 0 {
			lost |= 0xff000000
		}
		info.Lost = int32(lost)
		info.HSeq = binary.BigEndian.Uint32(blk[8:])
		info.Jitter = binary.BigEndian.Uint32(blk[12:])
		info.Reported = true
		info.Blocks++
		if info.FLost > info.MaxFLost {
			info.MaxFLost = info.FLost
		}
		info.MeanFLost += (float64(info.FLost) - info.MeanFLost) / float64(info.Blocks)
		if info.Jitter > info.MaxJitter {
			info.MaxJitter = info.Jitter
		}
		lsr := binary.BigEndian.Uint32(blk[16:])
		dlsr := binary.BigEndian.Uint32(blk[20:])
		if lsr != 0 && !arrival.IsZero() {
			// 1/65536 s units, ignore negative or absurd (> 60s) values
			if rtt := ntpMiddle(arrival) - lsr - dlsr; rtt < 60*65536 {
				ms := float64(rtt) * 1000 / 65536
				info.RTTSamples++
				info.RTTLast = ms
				if ms > info.RTTMax {
					info.RTTMax = ms
				}
				info.RTTMean += (ms - info.RTTMean) / float64(info.RTTSamples)
			}
		}
		offset += 24
	}
}

// RTCPSummary returns a text summary of the RTCP reports of the stream.
// clock is the RTP clock rate of the related RTP stream, used to show the
// jitter in milliseconds (0 if unknown).
func (s *Stream) RTCPSummary(clock uint32) []string {
	if s == nil {
		return nil
	}
	info := &s.RTCP
	jitter := func(ts uint32) string {
		if clock == 0 {
			return fmt.Sprintf("%d ts units", ts)
		}
		return fmt.Sprintf("%.2f ms", float64(ts)*1000/float64(clock))
	}
	l := []string{
		fmt.Sprintf("RTCP packets:        %d (SR %d, RR %d, XR %d)", s.PktCnt, info.SRCount, info.RRCount, info.XRCount),
	}
	if info.SRCount > 0 {
		l = append(l, fmt.Sprintf("Sender packets:      %d", info.SPC))
	}
	if info.Reported {
		l = append(l,
			fmt.Sprintf("Report blocks:       %d", info.Blocks),
			fmt.Sprintf("Fraction lost:       last %.1f%%, max %.1f%%, mean %.1f%%",
				float64(info.FLost)*100/256, float64(info.MaxFLost)*100/256, info.MeanFLost*100/256),
			fmt.Sprintf("Cumulative lost:     %d", info.Lost),
			fmt.Sprintf("Highest sequence:    %d", info.HSeq),
			fmt.Sprintf("Jitter:              last %s, max %s", jitter(info.Jitter), jitter(info.MaxJitter)),
		)
	}
	if info.RTTSamples > 0 {
		l = append(l, fmt.Sprintf("Round trip (LSR):    last %.1f ms, max %.1f ms, mean %.1f ms",
			info.RTTLast, info.RTTMax, info.RTTMean))
	}
	if info.FDiscard > 0 || info.MOSL > 0 || info.MOSC > 0 {
		l = append(l, fmt.Sprintf("Fraction discarded:  %d / 256", info.FDiscard))
	}
	if info.MOSL > 0 || info.MOSC > 0 {
		l = append(l,
			fmt.Sprintf("MOS Listening:       %.1f", float64(info.MOSL)/10),
			fmt.Sprintf("MOS Conversational:  %.1f", float64(info.MOSC)/10))
	}
	return l
}

// CheckRTPPacket checks if the packet belongs to a known RTP/RTCP/UDPTL
// stream and updates the stream information.
func (l *CallList) CheckRTPPacket(pkt *packet.Packet) *Stream {
	if setting.Disabled(setting.RTPParse) {
		return nil
	}
	payload := pkt.Payload
	if DataIsRTP(payload) {
		if stream := l.checkRTP(pkt); stream != nil {
			return stream
		}
	} else if DataIsRTCP(payload) {
		if stream := l.checkRTCP(pkt); stream != nil {
			return stream
		}
	}
	if DataIsUDPTL(payload) {
		return l.checkUDPTL(pkt)
	}
	return nil
}

func (l *CallList) checkRTP(pkt *packet.Packet) *Stream {
	payload := pkt.Payload
	src, dst := pkt.Src, pkt.Dst
	format := uint32(payload[1] & 0x7f)
	stream := l.findStreamFormat(src, dst, format)
	if stream == nil {
		return nil
	}
	call := stream.Media.Msg.Call
	// Stream with different format: create a new one
	if stream.IsComplete() && stream.FmtCode != format {
		stream = NewStream(stream.Media, dst, packet.RTP)
		stream.complete(src)
		stream.setFormat(format)
		stream.setTelephoneEvent()
		call.AddStream(stream)
	}
	if !stream.IsComplete() {
		stream.complete(src)
		stream.setFormat(format)
		stream.setTelephoneEvent()
		// Create an stream for the reverse direction
		reverse := call.findStream(stream.Dst, stream.Src)
		if reverse == nil {
			reverse = NewStream(stream.Media, stream.Src, packet.RTP)
			reverse.complete(stream.Dst)
			reverse.setFormat(format)
			reverse.setTelephoneEvent()
			call.AddStream(reverse)
		} else if reverse.Src.Port != 0 && !stream.Src.Equals(reverse.Src) {
			if call.findExactStream(stream.Dst, stream.Src) == nil {
				reverse = NewStream(stream.Media, stream.Src, packet.RTP)
				reverse.complete(stream.Dst)
				reverse.setFormat(format)
				reverse.setTelephoneEvent()
				call.AddStream(reverse)
			}
		}
	}
	stream.decrypt(pkt)
	if stream.TelephoneEvent {
		stream.addEvent(pkt)
	}
	stream.AddPacket(pkt)
	return stream
}

func (l *CallList) checkRTCP(pkt *packet.Packet) *Stream {
	payload := pkt.Payload
	src, dst := pkt.Src, pkt.Dst
	stream := l.findRTCPStream(src, dst)
	if stream == nil {
		return nil
	}
	if stream.decrypt(pkt) {
		payload = pkt.Payload
	} else if stream.Media.Secure() {
		// encrypted reports can't be read: only count the packet
		payload = nil
	}
	for len(payload) > 0 {
		if len(payload) < RTCPHdrLength {
			break
		}
		if payload[0]>>6 != RTPVersionRFC1889 {
			break
		}
		plen := int(binary.BigEndian.Uint16(payload[2:]))*4 + 4
		if plen > len(payload) {
			break
		}
		count := int(payload[0] & 0x1f)
		switch payload[1] {
		case rtcpSR:
			if len(payload) >= 28 {
				stream.RTCP.SRCount++
				stream.RTCP.SPC = binary.BigEndian.Uint32(payload[20:])
				stream.parseReportBlocks(payload, 28, count, pkt.Time())
			}
		case rtcpRR:
			stream.RTCP.RRCount++
			stream.parseReportBlocks(payload, 8, count, pkt.Time())
		case rtcpSDES, rtcpBYE, rtcpAPP, rtcpRTPFB, rtcpPSFB:
		case rtcpXR:
			if len(payload) < 8 {
				break
			}
			stream.RTCP.XRCount++
			xrlen := int(binary.BigEndian.Uint16(payload[2:]))*4 + 4
			bsize := 8
			for bsize < xrlen {
				if bsize+4 > len(payload) {
					break
				}
				btype := payload[bsize]
				blen := int(binary.BigEndian.Uint16(payload[bsize+2:]))
				if btype == rtcpXRVoIPMetrics && bsize+36 <= len(payload) {
					b := payload[bsize:]
					stream.RTCP.FLost = b[8]
					stream.RTCP.FDiscard = b[9]
					stream.RTCP.MOSL = b[28]
					stream.RTCP.MOSC = b[29]
				}
				bsize += blen*4 + 4
			}
		default:
			plen = len(payload)
		}
		payload = payload[plen:]
	}
	stream.complete(src)
	stream.AddPacket(pkt)
	return stream
}

// DataIsUDPTL checks if data looks like a UDPTL packet (T.38, ITU-T T.38
// annex A): a sequence number followed by a primary IFP packet with a
// length determinant that fits in the packet
func DataIsUDPTL(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	var l, off int
	switch {
	case data[2]&0x80 == 0:
		l, off = int(data[2]), 3
	case data[2]&0xc0 == 0x80:
		l, off = int(data[2]&0x3f)<<8|int(data[3]), 4
	default:
		return false
	}
	return l > 0 && off+l <= len(data)
}

func (l *CallList) checkUDPTL(pkt *packet.Packet) *Stream {
	src, dst := pkt.Src, pkt.Dst
	var stream *Stream
	refs := l.callsTo(dst)
	for i := len(refs) - 1; i >= 0 && stream == nil; i-- {
		stream = refs[i].call.findUDPTLStream(src, dst, false)
	}
	if stream == nil && setting.Enabled(setting.RTPPortMatch) {
		stream = l.findPortStream(dst, func(s *Stream) bool { return s.UDPTL })
	}
	if stream == nil {
		return nil
	}
	if !stream.IsComplete() {
		stream.complete(src)
		call := stream.Call()
		if call.findUDPTLStream(stream.Dst, stream.Src, false) == nil {
			reverse := NewStream(stream.Media, stream.Src, packet.RTP)
			reverse.UDPTL = true
			reverse.complete(stream.Dst)
			call.AddStream(reverse)
		}
	}
	stream.AddPacket(pkt)
	return stream
}

// findUDPTLStream finds a T.38 stream of the call. Streams that have not
// received packets match any source. With sdp set, it only checks the
// destination (used to avoid duplicated SDP streams).
func (c *Call) findUDPTLStream(src, dst packet.Address, sdp bool) *Stream {
	for i := len(c.Streams) - 1; i >= 0; i-- {
		s := c.Streams[i]
		if !s.UDPTL || !s.Dst.Equals(dst) {
			continue
		}
		if sdp || !s.IsComplete() || s.Src.Equals(src) {
			return s
		}
	}
	return nil
}

// findPortStream finds a stream of an active call that has not received
// packets yet and whose SDP port is the destination port of the packet.
// Used when media goes through NAT or a DMZ and its addresses do not
// match the SDP ones (rtp.portmatch setting). The stream destination is
// updated to the real address.
func (l *CallList) findPortStream(dst packet.Address, kind func(*Stream) bool) *Stream {
	for i := len(l.active) - 1; i >= 0; i-- {
		call := l.active[i]
		for j := len(call.Streams) - 1; j >= 0; j-- {
			s := call.Streams[j]
			if s.IsComplete() || s.Dst.Port != dst.Port || !kind(s) {
				continue
			}
			call.setStreamDst(s, dst)
			return s
		}
	}
	return nil
}

func (l *CallList) findStreamFormat(src, dst packet.Address, format uint32) *Stream {
	var candidate *Stream
	refs := l.callsTo(dst)
	for i := len(refs) - 1; i >= 0; i-- {
		call := refs[i].call
		for j := len(call.Streams) - 1; j >= 0; j-- {
			stream := call.Streams[j]
			if stream.Type != packet.RTP || stream.UDPTL {
				continue
			}
			if stream.IsComplete() {
				if stream.Src.Equals(src) && stream.Dst.Equals(dst) {
					if stream.FmtCode == format {
						return stream
					}
					candidate = stream
				}
			} else if stream.Dst.Equals(dst) {
				return stream
			}
		}
	}
	if candidate == nil && setting.Enabled(setting.RTPPortMatch) {
		candidate = l.findPortStream(dst, func(s *Stream) bool { return s.Type == packet.RTP && !s.UDPTL })
	}
	return candidate
}

func (l *CallList) findRTCPStream(src, dst packet.Address) *Stream {
	refs := l.callsTo(dst)
	for i := len(refs) - 1; i >= 0; i-- {
		if stream := refs[i].call.findStream(src, dst); stream != nil {
			if stream.Type != packet.RTCP {
				continue
			}
			return stream
		}
	}
	if setting.Enabled(setting.RTPPortMatch) {
		return l.findPortStream(dst, func(s *Stream) bool { return s.Type == packet.RTCP })
	}
	return nil
}

// findStream finds a stream of the call for the given addresses
func (c *Call) findStream(src, dst packet.Address) *Stream {
	for i := len(c.Streams) - 1; i >= 0; i-- {
		stream := c.Streams[i]
		if dst.Equals(stream.Dst) {
			if src.Port == 0 || stream.PktCnt == 0 {
				return stream
			}
		}
	}
	if src.Port != 0 {
		return c.findExactStream(src, dst)
	}
	return nil
}

func (c *Call) findExactStream(src, dst packet.Address) *Stream {
	for i := len(c.Streams) - 1; i >= 0; i-- {
		stream := c.Streams[i]
		if src.Equals(stream.Src) && dst.Equals(stream.Dst) {
			return stream
		}
	}
	return nil
}

// RelatedRTCPStream returns the RTCP stream related to a RTP stream
func RelatedRTCPStream(rtp *Stream) *Stream {
	if rtp == nil || rtp.Type != packet.RTP {
		return nil
	}
	call := rtp.Call()
	if call == nil {
		return nil
	}
	for _, s := range call.Streams {
		if s.Type != packet.RTCP {
			continue
		}
		if s.Src.IPEquals(rtp.Src) && s.Dst.IPEquals(rtp.Dst) &&
			((s.Src.Port == rtp.Src.Port+1 && s.Dst.Port == rtp.Dst.Port+1) ||
				(s.Src.Port == rtp.Src.Port && s.Dst.Port == rtp.Dst.Port)) {
			return s
		}
	}
	return nil
}
