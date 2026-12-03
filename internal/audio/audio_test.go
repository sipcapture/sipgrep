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

package audio

import (
	"bytes"
	"testing"
	"time"
)

func TestG711(t *testing.T) {
	for _, c := range []struct {
		in   byte
		u, a int16
	}{
		{0xff, 0, 848}, {0x7f, 0, -848}, {0x80, 32124, 5504}, {0x00, -32124, -5504},
		{0xd5, 8, 8}, {0x55, -8, -8}, {0xaa, 32124 - 0, 32256}, {0x2a, -32124 + 0, -32256},
	} {
		if got := ALawToLinear(c.in); got != c.a {
			t.Errorf("alaw %#x = %d, want %d", c.in, got, c.a)
		}
		if c.in == 0xff || c.in == 0x7f || c.in == 0x80 || c.in == 0x00 {
			if got := ULawToLinear(c.in); got != c.u {
				t.Errorf("ulaw %#x = %d, want %d", c.in, got, c.u)
			}
		}
	}
}

func pcmu(pt uint8) Codec {
	switch pt {
	case 0:
		return PCMU
	case 101:
		return Silence
	}
	return Unsupported
}

var t0 = time.Unix(1700000000, 0)

// payload of n samples all encoding the linear value of b
func pl(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func TestRenderOrderAndGaps(t *testing.T) {
	// 4 packets of 80 samples: seq 65534, 65535, 0 (lost), 1; timestamps
	// wrap too. 65535 arrives after 1 and 65534 twice
	mk := func(i int, seq uint16, b byte, at time.Duration) Packet {
		return Packet{Time: t0.Add(at), SSRC: 1, Seq: seq, TS: 0xffffff00 + uint32(i)*80, Payload: pl(b, 80)}
	}
	pkts := []Packet{
		mk(0, 65534, 0x80, 0),
		mk(0, 65534, 0x80, 1*time.Millisecond),
		mk(3, 1, 0x00, 30*time.Millisecond),
		mk(1, 65535, 0x80, 31*time.Millisecond),
	}
	tr := Render(pkts, pcmu)
	if len(tr.Samples) != 320 {
		t.Fatalf("%d samples", len(tr.Samples))
	}
	st := tr.Stats
	if st.Duplicates != 1 || st.Reordered != 1 || st.Lost != 1 || st.Decoded != 3 || st.Segments != 1 {
		t.Errorf("stats %+v", st)
	}
	for i, s := range tr.Samples {
		want := int16(32124)
		switch {
		case i >= 160 && i < 240:
			want = 0
		case i >= 240:
			want = -32124
		}
		if s != want {
			t.Fatalf("sample %d = %d, want %d", i, s, want)
		}
	}
}

func TestRenderSSRCChangeAndJump(t *testing.T) {
	pkts := []Packet{
		{Time: t0, SSRC: 1, Seq: 10, TS: 1000, Payload: pl(0x80, 160)},
		// new SSRC 1 s later: placed by capture time
		{Time: t0.Add(time.Second), SSRC: 2, Seq: 500, TS: 777, Payload: pl(0x80, 160)},
		// timestamp jumps an hour ahead 20 ms later: re-anchored
		{Time: t0.Add(time.Second + 20*time.Millisecond), SSRC: 2, Seq: 501, TS: 777 + 8000*3600, Payload: pl(0x80, 160)},
		// unknown payload type and DTMF: silence
		{Time: t0.Add(time.Second + 40*time.Millisecond), SSRC: 2, Seq: 502, TS: 777 + 8000*3600 + 160, PT: 18, Payload: pl(0x80, 20)},
		{Time: t0.Add(time.Second + 60*time.Millisecond), SSRC: 2, Seq: 503, TS: 777 + 8000*3600 + 320, PT: 101, Payload: pl(0x80, 4)},
	}
	tr := Render(pkts, pcmu)
	if tr.Stats.Segments != 3 || tr.Stats.Unsupported != 1 || tr.Stats.Decoded != 3 {
		t.Errorf("stats %+v", tr.Stats)
	}
	// the DTMF packet is at 8160+320: the timeline reaches its timestamp
	if len(tr.Samples) != 8000+160+320 {
		t.Fatalf("%d samples", len(tr.Samples))
	}
	if tr.Samples[159] == 0 || tr.Samples[160] != 0 || tr.Samples[7999] != 0 || tr.Samples[8000] == 0 || tr.Samples[8319] == 0 || tr.Samples[8320] != 0 {
		t.Errorf("wrong placement")
	}
	if tr.Duration() != time.Second+60*time.Millisecond {
		t.Errorf("duration %s", tr.Duration())
	}
}

func TestStereoAlign(t *testing.T) {
	l := Track{Start: t0.Add(10 * time.Millisecond), Samples: []int16{1, 1}}
	r := Track{Start: t0, Samples: []int16{2, 2}}
	s, start := Stereo(&l, &r)
	if !start.Equal(t0) {
		t.Errorf("start %s", start)
	}
	// left starts 80 samples after right
	if len(s) != 2*82 || s[0] != 0 || s[1] != 2 || s[3] != 2 || s[160] != 1 || s[162] != 1 || s[5] != 0 {
		t.Errorf("stereo %v", s)
	}
	s, _ = Stereo(&l, &Track{})
	if len(s) != 4 || s[0] != 1 || s[1] != 0 {
		t.Errorf("left only %v", s)
	}
}

func TestWriteWAV(t *testing.T) {
	var b bytes.Buffer
	if err := WriteWAV(&b, 8000, 2, []int16{1, -1}); err != nil {
		t.Fatal(err)
	}
	want := "RIFF\x28\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x02\x00\x40\x1f\x00\x00\x00\x7d\x00\x00\x04\x00\x10\x00data\x04\x00\x00\x00\x01\x00\xff\xff"
	if b.String() != want {
		t.Errorf("got % x", b.Bytes())
	}
}
