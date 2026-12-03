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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sipcapture/sipgrep/internal/audio"
	"github.com/sipcapture/sipgrep/internal/packet"
)

// Audio export errors
var (
	ErrNoRTPStored = errors.New("no RTP packets stored for this stream (start sipgrep with -r / capture.rtp to keep them)")
	ErrNotAudio    = errors.New("selected stream is not an audio RTP stream")
	ErrEncrypted   = errors.New("SRTP stream can't be decrypted (no matching a=crypto key)")
)

// AudioExport describes a WAV export of RTP streams
type AudioExport struct {
	Channels int
	Start    time.Time
	Duration time.Duration
	// Tracks is the decoding summary of each channel
	Tracks []audio.Stats
}

// Reverse returns the RTP stream of the opposite direction of the call
func (s *Stream) Reverse() *Stream {
	call := s.Call()
	if call == nil || s.Type != packet.RTP {
		return nil
	}
	var found *Stream
	for _, o := range call.Streams {
		if o.Type == packet.RTP && !o.UDPTL && o.Src.Equals(s.Dst) && o.Dst.Equals(s.Src) {
			if found == nil || (!found.IsComplete() && o.IsComplete()) {
				found = o
			}
		}
	}
	return found
}

// AudioCodec tells how a payload type of the stream is rendered
func (s *Stream) AudioCodec(pt uint8) audio.Codec {
	switch pt {
	case 0:
		return audio.PCMU
	case 8:
		return audio.PCMA
	case 13, 19:
		return audio.Silence
	}
	if pt < 96 || s.Media == nil {
		return audio.Unsupported
	}
	name := strings.ToLower(s.Media.Format(uint32(pt)))
	switch {
	case strings.HasPrefix(name, "pcmu/8000"):
		return audio.PCMU
	case strings.HasPrefix(name, "pcma/8000"):
		return audio.PCMA
	case strings.HasPrefix(name, "telephone-event"), strings.HasPrefix(name, "cn/"):
		return audio.Silence
	}
	return audio.Unsupported
}

// rtpPayload strips the RTP header, CSRCs, header extension and padding
func rtpPayload(data []byte) ([]byte, bool) {
	if len(data) < RTPHdrLength {
		return nil, false
	}
	off := RTPHdrLength + 4*int(data[0]&0x0f)
	if data[0]&0x10 != 0 {
		if len(data) < off+4 {
			return nil, false
		}
		off += 4 + 4*int(binary.BigEndian.Uint16(data[off+2:]))
	}
	end := len(data)
	if data[0]&0x20 != 0 && end > 0 {
		end -= int(data[end-1])
	}
	if off > end {
		return nil, false
	}
	return data[off:end], true
}

// AudioPackets returns the stored RTP packets sent in the direction of the
// stream (all payload types), in arrival order
func (s *Stream) AudioPackets() []audio.Packet {
	call := s.Call()
	if call == nil {
		return nil
	}
	var out []audio.Packet
	for _, p := range call.RTPPackets {
		if !p.Src.Equals(s.Src) || !p.Dst.Equals(s.Dst) || !DataIsRTP(p.Payload) || DataIsRTCP(p.Payload) {
			continue
		}
		d := p.Payload
		payload, ok := rtpPayload(d)
		if !ok {
			continue
		}
		out = append(out, audio.Packet{
			Time:    p.Time(),
			SSRC:    binary.BigEndian.Uint32(d[8:]),
			Seq:     binary.BigEndian.Uint16(d[2:]),
			TS:      binary.BigEndian.Uint32(d[4:]),
			PT:      d[1] & 0x7f,
			Payload: payload,
		})
	}
	return out
}

// RenderAudio decodes the stored packets of the stream
func (s *Stream) RenderAudio() (audio.Track, error) {
	if s == nil || s.Type != packet.RTP || s.UDPTL {
		return audio.Track{}, ErrNotAudio
	}
	if s.Media.Secure() && !s.Decrypted() {
		return audio.Track{}, ErrEncrypted
	}
	pkts := s.AudioPackets()
	if len(pkts) == 0 {
		return audio.Track{}, ErrNoRTPStored
	}
	tr := audio.Render(pkts, s.AudioCodec)
	if tr.Stats.Decoded == 0 {
		return tr, fmt.Errorf("codec %s is not supported, only G.711 (PCMU/PCMA) can be exported", s.Format())
	}
	return tr, nil
}

// ExportWAV writes the audio of the stream to w as a 8 kHz 16 bit WAV file.
// With stereo, the left channel is the stream and the right channel its
// reverse direction, aligned by capture time.
func ExportWAV(w io.Writer, s *Stream, stereo bool) (AudioExport, error) {
	var exp AudioExport
	left, err := s.RenderAudio()
	if err != nil {
		return exp, err
	}
	if !stereo {
		exp = AudioExport{Channels: 1, Start: left.Start, Duration: left.Duration(), Tracks: []audio.Stats{left.Stats}}
		return exp, audio.WriteWAV(w, audio.SampleRate, 1, left.Samples)
	}
	var right audio.Track
	if rev := s.Reverse(); rev != nil {
		// a reverse direction without audio is exported as silence
		right, _ = rev.RenderAudio()
	}
	samples, start := audio.Stereo(&left, &right)
	exp = AudioExport{
		Channels: 2,
		Start:    start,
		Duration: time.Duration(len(samples)/2) * time.Second / audio.SampleRate,
		Tracks:   []audio.Stats{left.Stats, right.Stats},
	}
	return exp, audio.WriteWAV(w, audio.SampleRate, 2, samples)
}
