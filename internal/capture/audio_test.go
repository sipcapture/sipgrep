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
	"bytes"
	"encoding/binary"
	"math"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

func loadAudioCall(t *testing.T, rtp bool) *sip.Call {
	t.Helper()
	setting.Init(true)
	sip.Init(0, false, false)
	Init(0, rtp, false, 0)
	t.Cleanup(Close)
	if err := Offline("../../testdata/rtp_audio.pcap"); err != nil {
		t.Fatal(err)
	}
	if err := LaunchThreads(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for IsRunning() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	calls := sip.Calls()
	if len(calls) != 1 {
		t.Fatalf("%d calls, want 1", len(calls))
	}
	return calls[0]
}

func audioStream(t *testing.T, call *sip.Call, srcPort uint16) *sip.Stream {
	t.Helper()
	for _, s := range call.Streams {
		if s.Type == packet.RTP && s.Src.Port == srcPort && s.FmtCode != 101 {
			return s
		}
	}
	t.Fatalf("no RTP stream from port %d", srcPort)
	return nil
}

// wavSamples checks the WAV header and returns its samples
func wavSamples(t *testing.T, b []byte, channels int) []int16 {
	t.Helper()
	if len(b) < 44 || string(b[0:4]) != "RIFF" || string(b[8:16]) != "WAVEfmt " || string(b[36:40]) != "data" {
		t.Fatalf("bad WAV header % x", b[:44])
	}
	if ch := binary.LittleEndian.Uint16(b[22:]); int(ch) != channels {
		t.Fatalf("channels %d, want %d", ch, channels)
	}
	if rate := binary.LittleEndian.Uint32(b[24:]); rate != 8000 {
		t.Fatalf("rate %d", rate)
	}
	n := binary.LittleEndian.Uint32(b[40:])
	if int(n) != len(b)-44 || binary.LittleEndian.Uint32(b[4:]) != n+36 {
		t.Fatalf("bad sizes riff=%d data=%d file=%d", binary.LittleEndian.Uint32(b[4:]), n, len(b))
	}
	out := make([]int16, n/2)
	for i := range out {
		out[i] = int16(binary.LittleEndian.Uint16(b[44+2*i:]))
	}
	return out
}

// checkTone checks that samples [from, to) are a 12000 amplitude sine of
// freq Hz with phase n0 (within the G.711 quantization error)
func checkTone(t *testing.T, name string, s []int16, from, to, n0 int, freq float64) {
	t.Helper()
	for n := from; n < to; n++ {
		want := 12000 * math.Sin(2*math.Pi*freq*float64(n-n0)/8000)
		if d := math.Abs(float64(s[n]) - want); d > 450 {
			t.Fatalf("%s: sample %d = %d, want %.0f", name, n, s[n], want)
		}
	}
}

func checkSilence(t *testing.T, name string, s []int16, from, to int) {
	t.Helper()
	for n := from; n < to; n++ {
		if s[n] != 0 {
			t.Fatalf("%s: sample %d = %d, want silence", name, n, s[n])
		}
	}
}

// TestExportWAV decodes a G.711 call with sequence and timestamp wrap, a
// lost, a reordered and a duplicated packet, DTMF and a SSRC change
func TestExportWAV(t *testing.T) {
	call := loadAudioCall(t, true)
	packet.Lock()
	defer packet.Unlock()
	ab := audioStream(t, call, 4000)

	var buf bytes.Buffer
	exp, err := sip.ExportWAV(&buf, ab, false)
	if err != nil {
		t.Fatal(err)
	}
	st := exp.Tracks[0]
	if st.Lost != 1 || st.Reordered != 1 || st.Duplicates != 1 || st.Unsupported != 0 || st.Segments != 2 {
		t.Errorf("stats %+v", st)
	}
	if exp.Duration != 3*time.Second {
		t.Errorf("duration %s", exp.Duration)
	}
	s := wavSamples(t, buf.Bytes(), 1)
	if len(s) != 150*160 {
		t.Fatalf("%d samples", len(s))
	}
	checkTone(t, "A->B", s, 0, 50*160, 0, 440)
	checkSilence(t, "lost packet", s, 50*160, 51*160)
	checkTone(t, "A->B", s, 51*160, 120*160, 0, 440)
	checkSilence(t, "DTMF", s, 120*160, 124*160)
	checkTone(t, "A->B", s, 124*160, 150*160, 0, 440)

	// stereo: right channel is B->A (1 kHz A-law), 5 ms later
	buf.Reset()
	exp, err = sip.ExportWAV(&buf, ab, true)
	if err != nil {
		t.Fatal(err)
	}
	s = wavSamples(t, buf.Bytes(), 2)
	if exp.Channels != 2 || len(s) != 2*(150*160+40) {
		t.Fatalf("channels %d, %d samples", exp.Channels, len(s))
	}
	left := make([]int16, len(s)/2)
	right := make([]int16, len(s)/2)
	for i := range left {
		left[i], right[i] = s[2*i], s[2*i+1]
	}
	checkTone(t, "left", left, 0, 50*160, 0, 440)
	checkSilence(t, "right before start", right, 0, 40)
	checkTone(t, "right", right, 40, 40+150*160, 40, 1000)

	// the reverse stream exported alone
	buf.Reset()
	if _, err := sip.ExportWAV(&buf, ab.Reverse(), false); err != nil {
		t.Fatal(err)
	}
	s = wavSamples(t, buf.Bytes(), 1)
	checkTone(t, "B->A", s, 0, len(s), 0, 1000)
}

func TestExportWAVWithoutRTPCapture(t *testing.T) {
	call := loadAudioCall(t, false)
	packet.Lock()
	defer packet.Unlock()
	var buf bytes.Buffer
	if _, err := sip.ExportWAV(&buf, audioStream(t, call, 4000), false); err != sip.ErrNoRTPStored {
		t.Fatalf("err %v, want ErrNoRTPStored", err)
	}
}
