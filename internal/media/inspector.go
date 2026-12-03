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

// Package media implements the standalone RTP media inspector (sipgrep -m)
// and the RTPengine NG statistics poller used by the media dashboard.
package media

import (
	"encoding/binary"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// MaxFlows is the maximum number of tracked RTP flows
const MaxFlows = 2048

// Stats is an aggregated snapshot of all flows
type Stats struct {
	Count   int
	Packets uint64
	Loss    uint64
}

// Flow is an observed RTP flow (src, dst, ssrc)
type Flow struct {
	Src, Dst                           packet.Address
	SSRC                               uint32
	FirstSeq, MaxSeq                   uint32
	seenRecent                         uint64
	Packets, Bytes, Unique             uint64
	Duplicates, OutOfOrder             uint64
	FirstUs, LastUs                    uint64
	PayloadType                        uint8
	ClockRate                          uint32
	jitterUnits, JitterMs, prevTransit float64
	JitterAvailable                    bool
	initialized                        bool
}

var (
	flows      []Flow
	enabled    bool
	standalone bool
)

func staticClock(pt uint8) uint32 {
	switch pt {
	case 0, 3, 4, 5, 6, 7, 8, 9, 12, 13, 15, 18:
		return 8000
	case 10, 11:
		return 44100
	case 14, 25, 26, 28, 31, 32, 33, 34:
		return 90000
	case 16:
		return 11025
	case 17:
		return 22050
	}
	return 0
}

// SetEnabled enables or disables flow inspection
func SetEnabled(v bool) { enabled = v }

// Enabled returns true if inspector is enabled
func Enabled() bool { return enabled }

// SetStandalone sets the media-only mode (implies enabled)
func SetStandalone(v bool) {
	standalone = v
	if v {
		enabled = true
	}
}

// Standalone returns true in media-only mode
func Standalone() bool { return standalone }

// Reset removes all flows
func Reset() {
	flows = flows[:0]
	flowIndex = nil
}

// FlowCount returns the number of tracked flows
func FlowCount() int { return len(flows) }

// EstimatedLoss returns the estimated lost packets of a flow
func (f *Flow) EstimatedLoss() uint64 {
	if !f.initialized {
		return 0
	}
	expected := uint64(f.MaxSeq) - uint64(f.FirstSeq) + 1
	if expected > f.Unique {
		return expected - f.Unique
	}
	return 0
}

// Snapshot returns a copy of all flows. Caller must hold the capture lock.
func Snapshot() []Flow { return append([]Flow(nil), flows...) }

// SnapshotStats returns aggregated stats
func SnapshotStats() Stats {
	packet.Lock()
	defer packet.Unlock()
	s := Stats{Count: len(flows)}
	for i := range flows {
		s.Packets += flows[i].Packets
		s.Loss += flows[i].EstimatedLoss()
	}
	return s
}

// flowKey identifies a RTP flow
type flowKey struct {
	src, dst packet.Address
	ssrc     uint32
}

// flowIndex maps the flows to their position in flows
var flowIndex map[flowKey]int

func findFlow(p *packet.Packet, ssrc uint32, now uint64) *Flow {
	key := flowKey{p.Src, p.Dst, ssrc}
	if i, ok := flowIndex[key]; ok {
		return &flows[i]
	}
	if flowIndex == nil {
		flowIndex = map[flowKey]int{}
	}
	var i int
	if len(flows) < MaxFlows {
		flows = append(flows, Flow{})
		i = len(flows) - 1
	} else {
		for j := range flows {
			if flows[j].LastUs < flows[i].LastUs {
				i = j
			}
		}
		old := &flows[i]
		delete(flowIndex, flowKey{old.Src, old.Dst, old.SSRC})
	}
	flows[i] = Flow{Src: p.Src, Dst: p.Dst, SSRC: ssrc, FirstUs: now, LastUs: now}
	flowIndex[key] = i
	return &flows[i]
}

// Ingest processes a packet. Returns true if it was accounted as RTP.
// Caller must hold the capture lock.
func Ingest(p *packet.Packet) bool {
	if !enabled || p == nil || p.Proto != packet.ProtoUDP {
		return false
	}
	b := p.Payload
	n := uint32(len(b))
	if n < 12 || b[0]>>6 != 2 {
		return false
	}
	// RTCP
	if b[1] >= 200 && b[1] <= 211 && (uint32(binary.BigEndian.Uint16(b[2:]))+1)*4 <= n {
		return false
	}
	cc := uint32(b[0] & 0x0f)
	hlen := 12 + cc*4
	if hlen > n {
		return false
	}
	if b[0]&0x10 != 0 {
		if n-hlen < 4 {
			return false
		}
		ext := 4 + uint32(binary.BigEndian.Uint16(b[hlen+2:]))*4
		if ext > n-hlen {
			return false
		}
		hlen += ext
	}
	if b[0]&0x20 != 0 {
		pad := uint32(b[n-1])
		if pad == 0 || pad > n-hlen {
			return false
		}
	}
	seq := binary.BigEndian.Uint16(b[2:])
	ssrc := binary.BigEndian.Uint32(b[8:])
	ts := binary.BigEndian.Uint32(b[4:])
	pt := b[1] & 0x7f
	t := p.Time()
	now := uint64(t.Unix())*1000000 + uint64(t.Nanosecond()/1000)
	f := findFlow(p, ssrc, now)
	clock := staticClock(pt)
	f.LastUs = now
	f.Packets++
	f.Bytes += uint64(n)
	f.PayloadType = pt
	if !f.initialized {
		f.initialized = true
		f.FirstSeq, f.MaxSeq = uint32(seq), uint32(seq)
		f.seenRecent = 1
		f.Unique = 1
		f.ClockRate = clock
		f.JitterAvailable = clock != 0
		if clock != 0 {
			f.prevTransit = float64(now)*float64(clock)/1000000.0 - float64(ts)
		}
		return true
	}
	delta := int16(seq - uint16(f.MaxSeq))
	switch {
	case delta > 0:
		if delta >= 64 {
			f.seenRecent = 1
		} else {
			f.seenRecent = f.seenRecent<<uint(delta) | 1
		}
		f.MaxSeq += uint32(uint16(delta))
		f.Unique++
	case -int(delta) < 64 && f.seenRecent&(1<<uint(-int(delta))) != 0:
		f.Duplicates++
		return true
	default:
		f.OutOfOrder++
		if -int(delta) < 64 {
			f.seenRecent |= 1 << uint(-int(delta))
			f.Unique++
		}
	}
	if f.ClockRate != clock || clock == 0 {
		f.JitterAvailable = false
	} else {
		transit := float64(now)*float64(clock)/1000000.0 - float64(ts)
		d := transit - f.prevTransit
		if d < 0 {
			d = -d
		}
		f.jitterUnits += (d - f.jitterUnits) / 16.0
		f.JitterMs = f.jitterUnits * 1000.0 / float64(clock)
		f.prevTransit = transit
	}
	return true
}
