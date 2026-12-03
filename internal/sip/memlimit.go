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
	"slices"
	"unsafe"

	"github.com/sipcapture/sipgrep/internal/metrics"
)

// Memory limit of the stored calls (capture.memlimit, --memory-limit).
//
// Every stored call accounts the estimated memory of its SIP messages and
// captured RTP packets (frame bytes plus the bookkeeping structures). When
// the total passes the limit the oldest calls are removed until it is back
// under memLowWater of the limit: finished calls first, then active ones,
// never locked calls nor the call being updated. Removing a batch at once
// keeps the cost of the scan low on long captures.

// memLowWater is the part (in percent) of the limit that eviction goes
// down to
const memLowWater = 90

// Estimated memory besides the packet bytes, checked against the Go heap
// by TestMemLimitHeapEstimate: a Msg, a SDP media, a RTP/RTCP stream and a
// call (its index entries and the copy of the first message text that its
// parsed headers point to)
const (
	msgOverhead    = int64(unsafe.Sizeof(Msg{})) + 64
	mediaOverhead  = int64(unsafe.Sizeof(Media{})) + 16
	streamOverhead = int64(unsafe.Sizeof(Stream{})) + 16
	callOverhead   = int64(unsafe.Sizeof(Call{})) + 256
)

func callMemSize(firstPayload string) int64 {
	return callOverhead + int64(len(firstPayload))
}

func msgMemSize(m *Msg) int64 {
	m.mem = msgOverhead
	if m.Packet != nil {
		m.mem += m.Packet.MemSize()
	}
	return m.mem
}

// addMem changes the memory accounted for the call and its list
func (c *Call) addMem(n int64) {
	c.mem += n
	if c.owner != nil {
		c.owner.mem += n
	}
}

// MemSize returns the estimated memory held by the call packets
func (c *Call) MemSize() int64 { return c.mem }

// SetMemLimit sets the memory limit of the stored calls in bytes (0 = no
// limit)
func SetMemLimit(bytes int64) { calls.memLimit = bytes }

// MemUsage returns the estimated memory held by the stored calls
func MemUsage() int64 { return calls.mem }

// MemEvicted returns the number of calls removed by the memory limit
func MemEvicted() int { return calls.memEvicted }

// own starts accounting the call memory in the list
func (l *CallList) own(c *Call) {
	c.owner = l
	l.mem += c.mem
}

// disown stops accounting the call memory in the list
func (l *CallList) disown(c *Call) {
	if c.owner == l {
		l.mem -= c.mem
		c.owner = nil
	}
}

// recountMem recomputes the list memory after it has been rebuilt
func (l *CallList) recountMem(old []*Call) {
	for _, c := range old {
		c.owner = nil
	}
	l.mem = 0
	for _, c := range l.list {
		l.own(c)
	}
}

// enforceMemLimit removes old calls while the stored calls use more memory
// than the limit. keep is never removed.
func (l *CallList) enforceMemLimit(keep *Call) {
	if l.memLimit <= 0 || l.mem <= l.memLimit {
		return
	}
	target := l.memLimit / 100 * memLowWater
	victims := make([]*Call, 0, len(l.list)/8+1)
	for _, c := range l.list {
		if c != keep && !c.Locked {
			victims = append(victims, c)
		}
	}
	// Finished calls (and dialogs that are not calls) first, the oldest
	// first in each group
	slices.SortFunc(victims, func(a, b *Call) int {
		if aa, ba := a.IsActive(), b.IsActive(); aa != ba {
			if aa {
				return 1
			}
			return -1
		}
		return a.Index - b.Index
	})
	drop := make(map[*Call]struct{})
	mem := l.mem
	for _, c := range victims {
		if mem <= target {
			break
		}
		drop[c] = struct{}{}
		mem -= c.mem
	}
	if len(drop) == 0 {
		return
	}
	kept := l.list[:0]
	for _, c := range l.list {
		if _, ok := drop[c]; ok {
			continue
		}
		kept = append(kept, c)
	}
	clear(l.list[len(kept):])
	l.list = kept
	active := l.active[:0]
	for _, c := range l.active {
		if _, ok := drop[c]; ok {
			l.indexCall(c, false)
			c.inActive = false
			continue
		}
		active = append(active, c)
	}
	clear(l.active[len(active):])
	l.active = active
	for c := range drop {
		if l.callids[c.CallID] == c {
			delete(l.callids, c.CallID)
		}
		l.disown(c)
	}
	l.memEvicted += len(drop)
	metrics.DialogsEvicted.Add(uint64(len(drop)))
	l.changed = true
}
