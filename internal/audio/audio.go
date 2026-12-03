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

// Package audio turns captured RTP packets into PCM audio and WAV files.
//
// Only G.711 (PCMU and PCMA, 8 kHz) is decoded. Packets are placed on the
// output timeline by their RTP timestamp, so reordered packets land where
// they belong, duplicates are dropped and lost packets become silence.
// Comfort noise and RFC 4733 telephone events are rendered as silence.
package audio

import (
	"sort"
	"time"
)

// SampleRate is the sample rate of the decoded audio (G.711)
const SampleRate = 8000

// MaxSamples limits the length of one rendered track (4 hours)
const MaxSamples = SampleRate * 3600 * 4

// segmentIdle is the arrival gap after which a SSRC that comes back starts a
// new segment placed by wall clock
const segmentIdle = 2 * time.Second

// Codec is how the payload of a RTP packet is rendered
type Codec int

// Codecs
const (
	// Unsupported payloads are rendered as silence and counted
	Unsupported Codec = iota
	// PCMU is G.711 mu-law
	PCMU
	// PCMA is G.711 A-law
	PCMA
	// Silence is a payload that carries no audio samples (comfort noise,
	// telephone events): its time is left silent
	Silence
)

// Packet is a RTP packet of one direction of a call
type Packet struct {
	Time    time.Time
	SSRC    uint32
	Seq     uint16
	TS      uint32
	PT      uint8
	Payload []byte // RTP payload, without header, extension and padding
}

// Stats describe how a track was rendered
type Stats struct {
	Packets     int // packets received
	Decoded     int // packets decoded to audio
	Duplicates  int // packets dropped because their sequence was already seen
	Reordered   int // packets that arrived after a later sequence number
	Lost        int // sequence numbers never received (rendered as silence)
	Unsupported int // packets with a payload type that can't be decoded
	Segments    int // timelines (a new SSRC or a timestamp jump starts one)
	Truncated   bool
}

// Track is the decoded mono audio of one RTP direction
type Track struct {
	// Start is the capture time of the first sample
	Start   time.Time
	Samples []int16
	Stats   Stats
}

// Duration returns the length of the track
func (t *Track) Duration() time.Duration {
	return time.Duration(len(t.Samples)) * time.Second / SampleRate
}

type entry struct {
	pkt    *Packet
	extSeq int64
	extTS  int64
	order  int
}

type segment struct {
	ssrc    uint32
	entries []entry
	lastSeq int64
	lastTS  int64
	maxSeq  int64
	last    time.Time
}

// Render decodes the packets of one RTP direction, given in arrival order.
// codec tells how to render each payload type.
func Render(pkts []Packet, codec func(pt uint8) Codec) Track {
	var tr Track
	if len(pkts) == 0 {
		return tr
	}
	tr.Stats.Packets = len(pkts)

	// Split the packets into segments of one SSRC, unwrapping the 16 bit
	// sequence and the 32 bit timestamp from the previous packet
	var segs []*segment
	open := map[uint32]*segment{}
	for i := range pkts {
		p := &pkts[i]
		s := open[p.SSRC]
		if s == nil || p.Time.Sub(s.last) > segmentIdle && segs[len(segs)-1] != s {
			s = &segment{ssrc: p.SSRC, lastSeq: int64(p.Seq), lastTS: int64(p.TS), maxSeq: int64(p.Seq)}
			open[p.SSRC] = s
			segs = append(segs, s)
		}
		ext := s.lastSeq + int64(int16(p.Seq-uint16(s.lastSeq)))
		ets := s.lastTS + int64(int32(p.TS-uint32(s.lastTS)))
		s.lastSeq, s.lastTS, s.last = ext, ets, p.Time
		if ext < s.maxSeq {
			tr.Stats.Reordered++
		} else {
			s.maxSeq = ext
		}
		s.entries = append(s.entries, entry{pkt: p, extSeq: ext, extTS: ets, order: i})
	}

	// Order every segment by timestamp, drop duplicates, and split it where
	// the timestamps jump much further than the capture time did
	var runs [][]entry
	for _, s := range segs {
		e := s.entries
		sort.SliceStable(e, func(i, j int) bool {
			if e[i].extSeq != e[j].extSeq {
				return e[i].extSeq < e[j].extSeq
			}
			return e[i].order < e[j].order
		})
		uniq := e[:0]
		for i := range e {
			if len(uniq) > 0 && uniq[len(uniq)-1].extSeq == e[i].extSeq {
				tr.Stats.Duplicates++
				continue
			}
			uniq = append(uniq, e[i])
		}
		if len(uniq) > 0 {
			tr.Stats.Lost += int(uniq[len(uniq)-1].extSeq-uniq[0].extSeq+1) - len(uniq)
		}
		start := 0
		for i := 1; i < len(uniq); i++ {
			dts := uniq[i].extTS - uniq[i-1].extTS
			wall := uniq[i].pkt.Time.Sub(uniq[i-1].pkt.Time)
			if dts < 0 || dts > int64(wall)*SampleRate/int64(time.Second)+2*SampleRate {
				runs = append(runs, uniq[start:i])
				start = i
			}
		}
		runs = append(runs, uniq[start:])
	}
	tr.Stats.Segments = len(runs)

	// Each run starts at the capture time of its first packet; the packets
	// of a run are placed by timestamp from there
	base := pkts[0].Time
	for i := range pkts {
		if pkts[i].Time.Before(base) {
			base = pkts[i].Time
		}
	}
	type placed struct {
		run   []entry
		start int64
	}
	var place []placed
	var length int64
	for _, run := range runs {
		// the earliest estimate of when the first timestamp was played
		first := run[0].extTS
		start := int64(-1)
		for _, e := range run {
			at := int64(e.pkt.Time.Sub(base))*SampleRate/int64(time.Second) - (e.extTS - first)
			if start < 0 || at < start {
				start = at
			}
		}
		if start < 0 {
			start = 0
		}
		place = append(place, placed{run, start})
		for _, e := range run {
			end := start + e.extTS - first + int64(samplesIn(e.pkt, codec))
			if end > length {
				length = end
			}
		}
	}
	if length > MaxSamples {
		length = MaxSamples
		tr.Stats.Truncated = true
	}
	tr.Start = base
	tr.Samples = make([]int16, length)
	for _, pl := range place {
		first := pl.run[0].extTS
		for _, e := range pl.run {
			pos := pl.start + e.extTS - first
			switch codec(e.pkt.PT) {
			case PCMU:
				decode(tr.Samples, pos, e.pkt.Payload, ulaw[:])
				tr.Stats.Decoded++
			case PCMA:
				decode(tr.Samples, pos, e.pkt.Payload, alaw[:])
				tr.Stats.Decoded++
			case Unsupported:
				tr.Stats.Unsupported++
			}
		}
	}
	return tr
}

func samplesIn(p *Packet, codec func(pt uint8) Codec) int {
	switch codec(p.PT) {
	case PCMU, PCMA:
		return len(p.Payload)
	}
	return 0
}

func decode(dst []int16, pos int64, payload []byte, table []int16) {
	if pos < 0 || pos >= int64(len(dst)) {
		return
	}
	out := dst[pos:]
	if len(payload) > len(out) {
		payload = payload[:len(out)]
	}
	for i, b := range payload {
		out[i] = table[b]
	}
}

// Stereo interleaves two tracks into a stereo signal (left, right), aligned
// by their capture time. It returns the start time of the result.
func Stereo(left, right *Track) ([]int16, time.Time) {
	start := left.Start
	switch {
	case len(left.Samples) == 0:
		start = right.Start
	case len(right.Samples) > 0 && right.Start.Before(start):
		start = right.Start
	}
	offset := func(t *Track) int64 {
		if len(t.Samples) == 0 {
			return 0
		}
		return int64(t.Start.Sub(start)) * SampleRate / int64(time.Second)
	}
	lo, ro := offset(left), offset(right)
	n := lo + int64(len(left.Samples))
	if e := ro + int64(len(right.Samples)); e > n {
		n = e
	}
	if n > MaxSamples {
		n = MaxSamples
	}
	out := make([]int16, 2*n)
	for i, s := range left.Samples {
		if j := lo + int64(i); j < n {
			out[2*j] = s
		}
	}
	for i, s := range right.Samples {
		if j := ro + int64(i); j < n {
			out[2*j+1] = s
		}
	}
	return out, start
}
