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
	"hash/maphash"
	"sync"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// dedupWindow is how close in time two identical packets must be to be
// taken as copies of the same packet. Copies seen on several interfaces
// (the "any" device with a bond and its slaves, both ends of a veth pair,
// the input and output interface of a router) are microseconds apart,
// while SIP retransmissions are at least 500 ms (T1) apart and TCP ones
// some hundred milliseconds.
const dedupWindow = 10 * time.Millisecond

// dedup drops packets that are copies of one seen just before. Packets
// are compared from the network layer on (the link layer header differs
// between interfaces), ignoring the IPv4 TTL and header checksum and the
// IPv6 hop limit, which a router changes.
type dedup struct {
	mu     sync.Mutex
	seed   maphash.Seed
	seen   map[uint64][]time.Time
	recent []dedupEntry
	// keep, when set, is how long a key is remembered after it arrived
	// (by the clock of this host). Without it keys are forgotten by the
	// packet timestamps, which only works when packets arrive in time
	// order.
	keep time.Duration
	now  func() time.Time
}

type dedupEntry struct {
	key     uint64
	ts      time.Time
	arrival time.Time
}

// dedupMaxKeys caps the remembered keys
const dedupMaxKeys = 1 << 20

// hepDedupKeep is how long a HEP packet is remembered. Capture agents
// send packets with their own timestamps, and one agent may lag behind
// another (buffering, a TCP reconnection, or pcap files replayed with -H
// as fast as possible), so HEP keys are forgotten by arrival time.
const hepDedupKeep = 5 * time.Second

func newDedup() *dedup {
	return &dedup{seed: maphash.MakeSeed(), seen: map[uint64][]time.Time{}, now: time.Now}
}

func newHEPDedup() *dedup {
	d := newDedup()
	d.keep = hepDedupKeep
	return d
}

// duplicate returns true when an identical network layer packet was seen
// within the dedup window of ts
func (d *dedup) duplicate(ts time.Time, nl []byte) bool {
	if len(nl) == 0 {
		return false
	}
	var h maphash.Hash
	h.SetSeed(d.seed)
	switch nl[0] >> 4 {
	case 4:
		if len(nl) >= 20 {
			h.Write(nl[:8])
			h.Write(nl[9:10])
			h.Write(nl[12:])
			break
		}
		h.Write(nl)
	case 6:
		if len(nl) >= 40 {
			h.Write(nl[:7])
			h.Write(nl[8:])
			break
		}
		h.Write(nl)
	default:
		h.Write(nl)
	}
	return d.seenKey(h.Sum64(), ts, dedupWindow)
}

// hepDedupWindow is the dedup window of packets received in HEP. The same
// packet sent by several capture agents (sngrep #428) has the timestamps
// of hosts whose clocks differ by some milliseconds; SIP retransmissions
// are still at least 500 ms apart.
const hepDedupWindow = 200 * time.Millisecond

// duplicateHEP returns true when a packet with the same addresses, ports,
// protocol and payload was received in HEP within the window of its
// timestamp, possibly from another capture agent
func (d *dedup) duplicateHEP(pkt *packet.Packet) bool {
	var h maphash.Hash
	h.SetSeed(d.seed)
	h.WriteString(pkt.Src.String())
	h.WriteByte(0)
	h.WriteString(pkt.Dst.String())
	h.WriteByte(pkt.Proto)
	h.Write(pkt.Payload)
	return d.seenKey(h.Sum64(), pkt.Time(), hepDedupWindow)
}

// seenKey records a packet key and returns true when the same key was seen
// within window of ts
func (d *dedup) seenKey(key uint64, ts time.Time, window time.Duration) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	var now time.Time
	if d.keep > 0 {
		now = d.now()
	}
	// Forget packets older than the window (packets of several sources may
	// arrive a bit out of order, so keep some slack), or that arrived
	// longer than keep ago
	for len(d.recent) > 0 && (len(d.recent) >= dedupMaxKeys ||
		(d.keep == 0 && ts.Sub(d.recent[0].ts) > 4*window) ||
		(d.keep > 0 && now.Sub(d.recent[0].arrival) > d.keep)) {
		e := d.recent[0]
		d.forget(e.key, e.ts)
		d.recent = d.recent[1:]
	}
	if len(d.recent) == 0 {
		d.recent = nil
	}
	// The same key may have several times: SIP retransmissions of one
	// agent arrive before the copies of a lagging one
	for _, prev := range d.seen[key] {
		diff := ts.Sub(prev)
		if diff < 0 {
			diff = -diff
		}
		if diff <= window {
			return true
		}
	}
	d.seen[key] = append(d.seen[key], ts)
	d.recent = append(d.recent, dedupEntry{key, ts, now})
	return false
}

// forget removes the time ts of key
func (d *dedup) forget(key uint64, ts time.Time) {
	times := d.seen[key]
	for i, t := range times {
		if t.Equal(ts) {
			times = append(times[:i], times[i+1:]...)
			break
		}
	}
	if len(times) == 0 {
		delete(d.seen, key)
	} else {
		d.seen[key] = times
	}
}
