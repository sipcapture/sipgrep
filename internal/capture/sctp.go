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
	"fmt"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// SIP over SCTP (RFC 4168, sngrep #510). Each SIP message is one SCTP user
// message, carried in one DATA chunk or, when it is bigger than the path
// MTU, fragmented over several DATA chunks of the same stream. A packet
// can bundle several chunks, so several SIP messages.

const (
	sctpCommonHeaderLen = 12
	sctpChunkHeaderLen  = 4
	sctpChunkData       = 0
	sctpChunkIData      = 64 // RFC 8260
	sctpDataHeaderLen   = 16
	sctpIDataHeaderLen  = 20
	sctpFlagEnd         = 0x01
	sctpFlagBegin       = 0x02
)

// sctpPending is a user message being reassembled from DATA fragments
type sctpPending struct {
	key string
	pkt *packet.Packet
}

// sctpMessages returns the SIP messages (complete SCTP user messages)
// carried in a SCTP packet. pkt has the IP addresses and the frames of
// the packet; data is the SCTP packet.
func (s *Source) sctpMessages(pkt *packet.Packet, data []byte) []*packet.Packet {
	if len(data) < sctpCommonHeaderLen {
		return nil
	}
	pkt.Src.Port = be16(data)
	pkt.Dst.Port = be16(data[2:])
	pkt.Type = packet.SIPSCTP
	var out []*packet.Packet
	pos := sctpCommonHeaderLen
	for pos+sctpChunkHeaderLen <= len(data) {
		typ := data[pos]
		flags := data[pos+1]
		clen := int(be16(data[pos+2:]))
		if clen < sctpChunkHeaderLen || pos+clen > len(data) {
			break
		}
		chunk := data[pos : pos+clen]
		pos += (clen + 3) &^ 3
		var hlen int
		switch typ {
		case sctpChunkData:
			hlen = sctpDataHeaderLen
		case sctpChunkIData:
			hlen = sctpIDataHeaderLen
		default:
			continue
		}
		if len(chunk) <= hlen {
			continue
		}
		stream := be16(chunk[8:])
		payload := chunk[hlen:]
		if flags&(sctpFlagBegin|sctpFlagEnd) == sctpFlagBegin|sctpFlagEnd {
			m := pkt.ShareFrames()
			m.SetPayload(payload)
			out = append(out, m)
			continue
		}
		if m := s.sctpReassemble(pkt, stream, flags, payload); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// sctpReassemble adds a fragment of a user message and returns the message
// when its last fragment arrives
func (s *Source) sctpReassemble(pkt *packet.Packet, stream uint16, flags uint8, payload []byte) *packet.Packet {
	key := fmt.Sprintf("%s>%s/%d", pkt.Src, pkt.Dst, stream)
	idx := -1
	for i, p := range s.sctpReasm {
		if p.key == key {
			idx = i
			break
		}
	}
	remove := func() {
		if idx >= 0 {
			s.sctpReasm = append(s.sctpReasm[:idx], s.sctpReasm[idx+1:]...)
		}
	}
	if flags&sctpFlagBegin != 0 {
		// A new message starts: drop an unfinished one of the same stream
		remove()
		m := pkt.ShareFrames()
		m.SetPayload(payload)
		if len(s.sctpReasm) >= maxPendingReasm {
			s.sctpReasm = s.sctpReasm[1:]
		}
		s.sctpReasm = append(s.sctpReasm, &sctpPending{key: key, pkt: m})
		return nil
	}
	if idx < 0 {
		// Middle or last fragment of a message whose start was not seen
		return nil
	}
	m := s.sctpReasm[idx].pkt
	if len(m.Payload)+len(payload) > MaxCaptureLen {
		remove()
		return nil
	}
	m.Payload = append(m.Payload, payload...)
	last := len(m.Frames) - 1
	for _, f := range pkt.Frames {
		if last < 0 || m.Frames[last] != f {
			m.Frames = append(m.Frames, f)
		}
	}
	if flags&sctpFlagEnd == 0 {
		return nil
	}
	remove()
	return m
}
