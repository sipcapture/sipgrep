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

import "github.com/sipcapture/sipgrep/internal/packet"

// The stream index finds the active calls that have a media stream to a
// destination address. Every RTP, RTCP and UDPTL lookup needs a stream
// whose destination is the packet destination, so only those calls have
// to be checked, instead of all the active calls for every media packet
// (that made the capture quadratic with the number of concurrent calls).
//
// Each bucket keeps its calls in the order of the active list (by
// activeSeq), so lookups walk them newest first, as the active list walk
// they replace.

// dstRef counts the streams of a call to one destination
type dstRef struct {
	call *Call
	n    int
}

// indexAdd records a stream of an active call to dst
func (l *CallList) indexAdd(call *Call, dst packet.Address) {
	if l.byDst == nil {
		l.byDst = map[packet.Address][]dstRef{}
	}
	refs := l.byDst[dst]
	pos := len(refs)
	for i := len(refs) - 1; i >= 0; i-- {
		if refs[i].call == call {
			refs[i].n++
			return
		}
		if refs[i].call.activeSeq < call.activeSeq {
			break
		}
		pos = i
	}
	refs = append(refs, dstRef{})
	copy(refs[pos+1:], refs[pos:])
	refs[pos] = dstRef{call: call, n: 1}
	l.byDst[dst] = refs
}

// indexRemove forgets a stream of an active call to dst
func (l *CallList) indexRemove(call *Call, dst packet.Address) {
	refs := l.byDst[dst]
	for i := range refs {
		if refs[i].call != call {
			continue
		}
		if refs[i].n--; refs[i].n > 0 {
			return
		}
		if len(refs) == 1 {
			delete(l.byDst, dst)
			return
		}
		copy(refs[i:], refs[i+1:])
		refs[len(refs)-1] = dstRef{}
		l.byDst[dst] = refs[:len(refs)-1]
		return
	}
}

// indexCall adds or removes all the streams of a call to the index
func (l *CallList) indexCall(call *Call, add bool) {
	for _, s := range call.Streams {
		if add {
			l.indexAdd(call, s.Dst)
		} else {
			l.indexRemove(call, s.Dst)
		}
	}
}

// streamAdded indexes a stream added to a call
func (c *Call) streamAdded(s *Stream) {
	if c.inActive && c.list != nil {
		c.list.indexAdd(c, s.Dst)
	}
}

// setStreamDst changes the destination of a stream of the call
func (c *Call) setStreamDst(s *Stream, dst packet.Address) {
	if c.inActive && c.list != nil {
		c.list.indexRemove(c, s.Dst)
		c.list.indexAdd(c, dst)
	}
	s.Dst = dst
}

// callsTo returns the active calls with a stream to dst, newest last.
// The returned slice must not be kept.
func (l *CallList) callsTo(dst packet.Address) []dstRef {
	return l.byDst[dst]
}
