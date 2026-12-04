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

package sip

import (
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
)

// IsRTPFlow returns true when a RTP or RTCP packet from src to dst belongs
// to a stream announced in SDP. Unlike CheckRTPPacket it changes nothing.
// Caller holds the capture lock.
func IsRTPFlow(src, dst packet.Address, payload []byte) bool {
	if setting.Disabled(setting.RTPParse) {
		return false
	}
	if DataIsRTP(payload) {
		return calls.findStreamFormat(src, dst, uint32(payload[1]&0x7f)) != nil
	}
	if DataIsRTCP(payload) {
		return calls.findRTCPStream(src, dst) != nil
	}
	return false
}
