// sipgrep - SIP messages flow viewer
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package capture

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// tcpSegments splits a message in TCP segments of size bytes and returns
// them in the given order (indexes may repeat: retransmissions)
func tcpSegments(t *testing.T, m []byte, size int, order []int) []testFrame {
	type seg struct {
		seq  uint32
		data []byte
	}
	var segs []seg
	seq := uint32(1<<32 - 2500) // wraps around inside the message
	for i := 0; i < len(m); i += size {
		end := i + size
		if end > len(m) {
			end = len(m)
		}
		segs = append(segs, seg{seq, m[i:end]})
		seq += uint32(end - i)
	}
	if order == nil {
		for i := range segs {
			order = append(order, i)
		}
	}
	var frames []testFrame
	for n, i := range order {
		frames = append(frames, testFrame{t0.Add(time.Duration(n) * time.Millisecond),
			ethIPv4(t, "10.0.0.1", "10.0.0.2", uint16(n), 0, 0, layers.IPProtocolTCP, tcpBytes(40000, 5060, segs[i].seq, segs[i].data))})
	}
	return frames
}

func TestTCPReassemblyRetransAndOrder(t *testing.T) {
	body := "v=0\r\n" + strings.Repeat("a=x-pad:"+strings.Repeat("p", 90)+"\r\n", 40)
	m := []byte(sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "re@x", "1 INVITE", "Content-Type: application/sdp\r\n", body))
	n := (len(m) + 999) / 1000
	for name, order := range map[string][]int{
		"in order":         nil,
		"retransmission":   {0, 1, 1, 2, 3, 4},
		"first twice":      {0, 0, 1, 2, 3, 4},
		"swapped":          {0, 2, 1, 3, 4},
		"retrans swapped":  {0, 2, 1, 2, 3, 4},
		"late duplicate":   {0, 1, 2, 3, 2, 4},
	} {
		if order != nil && n != 5 {
			t.Fatalf("message has %d segments", n)
		}
		calls := runFiles(t, "", writePcap(t, tcpSegments(t, m, 1000, order)))
		if len(calls) != 1 || calls[0].MsgCount() != 1 {
			t.Errorf("%s: %d calls", name, len(calls))
			continue
		}
		if got := calls[0].Msgs[0].Payload(); got != string(m) {
			t.Errorf("%s: payload %d bytes, want %d", name, len(got), len(m))
		}
	}
}

// A segment lost in the capture: the messages after it are parsed once
// the gap is given up
func TestTCPReassemblyLostSegment(t *testing.T) {
	body := "v=0\r\n" + strings.Repeat("a=x-pad:"+strings.Repeat("p", 90)+"\r\n", 40)
	m := []byte(sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "lost@x", "1 INVITE", "Content-Type: application/sdp\r\n", body))
	segs := [][]byte{m[:1000], m[1000:2000], m[2000:3000], m[3000:]}
	for i := 0; i < 10; i++ {
		segs = append(segs, []byte(sipMsg("OPTIONS sip:b@10.0.0.2 SIP/2.0", fmt.Sprintf("next%d@x", i), "1 OPTIONS", "", "")))
	}
	var frames []testFrame
	seq := uint32(1000)
	for i, d := range segs {
		if i != 1 { // lost
			frames = append(frames, testFrame{t0.Add(time.Duration(i) * time.Millisecond),
				ethIPv4(t, "10.0.0.1", "10.0.0.2", uint16(i), 0, 0, layers.IPProtocolTCP, tcpBytes(40000, 5060, seq, d))})
		}
		seq += uint32(len(d))
	}
	ids := callIDs(runFiles(t, "", writePcap(t, frames)))
	if ids["lost@x"] != 1 {
		t.Errorf("message with the lost segment not shown: %v", ids)
	}
	for i := 0; i < 10; i++ {
		if id := fmt.Sprintf("next%d@x", i); ids[id] != 1 {
			t.Errorf("%s after the gap not parsed: %v", id, ids)
		}
	}
}

// Fragments that never complete an IP packet (duplicated or forged) do
// not make its reassembly entry grow without limit
func TestIPFragmentFloodBounded(t *testing.T) {
	fuzzOnce.Do(fuzzSetup)
	s := newSource()
	s.link, s.linkHL = dltEN10MB, 14
	data := make([]byte, 1400)
	for i := 0; i < 3*maxFragments; i++ {
		f := ethIPv4(t, "10.9.0.1", "10.9.0.2", 77, layers.IPv4MoreFragments, 0, layers.IPProtocolUDP, data)
		s.parsePacket(packetInfo(f), f, dltEN10MB, 14)
	}
	for _, p := range s.ipReasm {
		if len(p.Frames) > maxFragments {
			t.Fatalf("reassembly entry with %d frames", len(p.Frames))
		}
	}
}

func packetInfo(data []byte) packet.CaptureInfo {
	return packet.CaptureInfo{Timestamp: t0, CapLen: len(data), Len: len(data)}
}
