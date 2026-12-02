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

package capture

import (
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// RTP and RTCP over TCP (RFC 4571, sngrep #490): each packet is preceded
// by a 16 bit length, and a TCP segment may hold several packets or only a
// part of one. SDP announces these streams with the TCP/RTP/AVP (and
// TCP/RTP/SAVP...) protocol.

// rtpTCPFlow is the framing state of a TCP flow carrying RTP
type rtpTCPFlow struct {
	src, dst packet.Address
	buf      []byte
	frames   []*packet.Frame
}

// rtpTCPStart checks if a TCP payload starts with a RFC 4571 frame holding
// a RTP or RTCP packet of a stream announced in SDP. SIP text can't match:
// the first byte of a RTP header (version 2) is not printable ASCII.
func rtpTCPStart(src, dst packet.Address, p []byte) bool {
	if len(p) < 2+sip.RTCPHdrLength {
		return false
	}
	l := int(be16(p))
	if l < sip.RTCPHdrLength {
		return false
	}
	frame := p[2:]
	if len(frame) > l {
		frame = frame[:l]
	}
	if !sip.DataIsRTP(frame) && !sip.DataIsRTCP(frame) {
		return false
	}
	packet.Lock()
	defer packet.Unlock()
	return sip.IsRTPFlow(src, dst, frame)
}

func (s *Source) rtpTCPFind(src, dst packet.Address) int {
	for i, f := range s.rtpTCP {
		if f.src.Equals(src) && f.dst.Equals(dst) {
			return i
		}
	}
	return -1
}

// rtpTCPPackets handles a segment of a flow carrying RFC 4571 framed RTP.
// It returns the complete RTP/RTCP packets, and false when the segment is
// not part of such a flow (it is then handled as SIP).
func (s *Source) rtpTCPPackets(pkt *packet.Packet) ([]*packet.Packet, bool) {
	idx := s.rtpTCPFind(pkt.Src, pkt.Dst)
	if idx < 0 {
		// A flow is taken as RTP when a segment starts with a frame of a
		// RTP stream and no SIP message of this flow waits for more segments
		if s.tcpPending(pkt.Src, pkt.Dst) || !rtpTCPStart(pkt.Src, pkt.Dst, pkt.Payload) {
			return nil, false
		}
		if len(s.rtpTCP) >= maxPendingReasm {
			s.rtpTCP = s.rtpTCP[1:]
		}
		s.rtpTCP = append(s.rtpTCP, &rtpTCPFlow{src: pkt.Src, dst: pkt.Dst})
		idx = len(s.rtpTCP) - 1
	}
	flow := s.rtpTCP[idx]
	flow.buf = append(flow.buf, pkt.Payload...)
	flow.frames = append(flow.frames, pkt.Frames...)
	var out []*packet.Packet
	for len(flow.buf) >= 2 {
		l := int(be16(flow.buf))
		if l < sip.RTCPHdrLength || len(flow.buf) >= 2+sip.RTPHdrLength &&
			!sip.DataIsRTP(flow.buf[2:]) && !sip.DataIsRTCP(flow.buf[2:]) {
			// Lost the framing (missed segment): forget the flow. SIP can
			// use the connection again and a new frame start restores it.
			s.rtpTCP = append(s.rtpTCP[:idx], s.rtpTCP[idx+1:]...)
			return out, true
		}
		if len(flow.buf) < 2+l {
			break
		}
		m := pkt.ShareFrames()
		m.Frames = flow.frames
		m.SetPayload(flow.buf[2 : 2+l])
		out = append(out, m)
		flow.buf = flow.buf[2+l:]
		// The frames of this segment are kept for the packet that ends in
		// a following segment
		flow.frames = append([]*packet.Frame(nil), pkt.Frames...)
	}
	if len(flow.buf) == 0 {
		flow.buf = nil
		flow.frames = nil
	}
	if len(flow.buf) > MaxCaptureLen {
		s.rtpTCP = append(s.rtpTCP[:idx], s.rtpTCP[idx+1:]...)
	}
	return out, true
}

// tcpPending returns true when a partial SIP message of the flow is
// waiting in the TCP reassembly buffer
func (s *Source) tcpPending(src, dst packet.Address) bool {
	for _, p := range s.tcpReasm {
		if p.Src.Equals(src) && p.Dst.Equals(dst) {
			return true
		}
	}
	return false
}
