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

package capture

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

func testPacket(ver uint8, src, dst string) *packet.Packet {
	p := packet.New(ver, 17, packet.Address{IP: src, Port: 5060}, packet.Address{IP: dst, Port: 5070}, 0)
	ts := time.Unix(1700000000, 123456000)
	p.AddFrame(packet.CaptureInfo{Timestamp: ts}, nil)
	p.SetPayload([]byte("OPTIONS sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	return p
}

func checkDecoded(t *testing.T, in, out *packet.Packet) {
	t.Helper()
	if out == nil {
		t.Fatal("packet not decoded")
	}
	if !out.Src.Equals(in.Src) || !out.Dst.Equals(in.Dst) {
		t.Errorf("addresses %v -> %v, want %v -> %v", out.Src, out.Dst, in.Src, in.Dst)
	}
	if !bytes.Equal(out.Payload, in.Payload) {
		t.Errorf("payload %q, want %q", out.Payload, in.Payload)
	}
	if !out.Time().Equal(in.Time()) {
		t.Errorf("time %v, want %v", out.Time(), in.Time())
	}
	if out.IPVersion != in.IPVersion {
		t.Errorf("ip version %d, want %d", out.IPVersion, in.IPVersion)
	}
}

func TestHEPRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		ver      uint8
		src, dst string
	}{{4, "10.0.0.1", "10.0.0.2"}, {6, "2001:db8::1", "2001:db8::2"}} {
		in := testPacket(tc.ver, tc.src, tc.dst)
		checkDecoded(t, in, eepReceiveV2(EncodeHEPv2(in, 2001)))
		eep.srvPassword = ""
		checkDecoded(t, in, eepReceiveV3(EncodeHEPv3(in, 70000, "")))

		// authentication key
		eep.srvPassword = "secret"
		if eepReceiveV3(EncodeHEPv3(in, 1, "wrong")) != nil {
			t.Error("packet with wrong password accepted")
		}
		checkDecoded(t, in, eepReceiveV3(EncodeHEPv3(in, 1, "secret")))
		eep.srvPassword = ""
	}
}

func TestHEPv3CaptureIDIs32Bits(t *testing.T) {
	b := EncodeHEPv3(testPacket(4, "1.1.1.1", "2.2.2.2"), 0x12345678, "")
	if !bytes.Contains(b, []byte{0, 0, 0, 0x0c, 0, 10, 0x12, 0x34, 0x56, 0x78}) {
		t.Errorf("capture id chunk not found in %x", b)
	}
}

func TestHEPInvalid(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("HEP3"), []byte("HEP3\xff\xff"), {2, 16, 99, 17}} {
		if eepReceiveV3(b) != nil || eepReceiveV2(b) != nil {
			t.Errorf("invalid packet %x decoded", b)
		}
	}
}

func TestESPNullParse(t *testing.T) {
	sipdata := []byte("OPTIONS sip:x SIP/2.0\r\n\r\n")
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], 5060)
	binary.BigEndian.PutUint16(udp[2:], 5070)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(sipdata)))
	inner := append(udp, sipdata...)
	pad := (2 - (len(inner)+2)%4 + 4) % 4
	esp := append([]byte{0, 0, 0x12, 0x34, 0, 0, 0, 1}, inner...)
	for i := 1; i <= pad; i++ {
		esp = append(esp, byte(i))
	}
	esp = append(esp, byte(pad), 17)
	esp = append(esp, bytes.Repeat([]byte{0xaa}, 12)...)
	proto, sport, dport, poff, plen, ok := ESPNullParse(esp)
	if !ok || proto != 17 || sport != 5060 || dport != 5070 {
		t.Fatalf("ESPNullParse = %d %d %d %v", proto, sport, dport, ok)
	}
	if got := esp[poff : poff+plen]; !bytes.Equal(got, sipdata) {
		t.Errorf("payload %q, want %q", got, sipdata)
	}
}

func TestWebSocketFrames(t *testing.T) {
	sipmsg := []byte("ACK sip:bob@10.0.0.2 SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	// a plain SIP request must not be taken as a websocket frame
	p := &packet.Packet{Payload: append([]byte(nil), sipmsg...)}
	if wsCheckPacket(p) {
		t.Errorf("plain SIP decoded as websocket: %q", p.Payload)
	}
	// short masked text frame
	key := []byte{1, 2, 3, 4}
	frame := []byte{0x81, 0x80 | byte(len(sipmsg))}
	frame = append(frame, key...)
	for i, c := range sipmsg {
		frame = append(frame, c^key[i%4])
	}
	p = &packet.Packet{Payload: frame}
	if !wsCheckPacket(p) || !bytes.Equal(p.Payload, sipmsg) {
		t.Errorf("short masked frame not decoded: %q", p.Payload)
	}
	// extended length unmasked frame
	long := bytes.Repeat([]byte("a"), 300)
	frame = append([]byte{0x81, 126, 1, 44}, long...)
	p = &packet.Packet{Payload: frame}
	if !wsCheckPacket(p) || !bytes.Equal(p.Payload, long) {
		t.Error("extended frame not decoded")
	}
}

// TestOfflineRTP reads a capture with a call, RTP, RFC4733 events and
// RTCP and checks the computed stream statistics.
func TestOfflineRTP(t *testing.T) {
	setting.Init(true)
	sip.Init(0, false, false)
	Init(0, true, false, 0)
	defer Close()
	if err := Offline("../../testdata/rtp.pcap"); err != nil {
		t.Fatal(err)
	}
	if err := LaunchThreads(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for IsRunning() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	packet.Lock()
	defer packet.Unlock()
	calls := sip.Calls()
	if len(calls) != 1 {
		t.Fatalf("%d calls, want 1", len(calls))
	}
	call := calls[0]
	if call.MsgCount() != 7 || call.State != sip.CallStateCompleted {
		t.Errorf("msgs=%d state=%s", call.MsgCount(), sip.StateString(call.State))
	}
	var ab, ba *sip.Stream
	for _, s := range call.Streams {
		if s.Type != packet.RTP || s.FmtCode != 0 {
			continue
		}
		if s.Src.Port == 4000 {
			ab = s
		} else if s.Src.Port == 5000 {
			ba = s
		}
	}
	if ab == nil || ba == nil {
		t.Fatalf("streams not found: %+v", call.Streams)
	}
	if ab.Stats.Received != 147 || ab.LostCount() != 3 || ab.ExpectedCount() != 150 {
		t.Errorf("A->B received=%d lost=%d expected=%d", ab.Stats.Received, ab.LostCount(), ab.ExpectedCount())
	}
	if ba.Stats.Received != 150 || ba.LostCount() != 0 {
		t.Errorf("B->A received=%d lost=%d", ba.Stats.Received, ba.LostCount())
	}
	if ab.Format() != "g711u" || ab.ClockRate() != 8000 {
		t.Errorf("format %q clock %d", ab.Format(), ab.ClockRate())
	}
	if len(call.RTPPackets) == 0 {
		t.Error("RTP packets not stored with capture.rtp enabled")
	}
	// RTCP report block from B about A's stream
	rtcp := sip.RelatedRTCPStream(ba)
	if rtcp == nil {
		t.Fatal("no RTCP stream")
	}
	if !rtcp.RTCP.Reported || rtcp.RTCP.FLost != 5 || rtcp.RTCP.Lost != 3 ||
		rtcp.RTCP.HSeq != 1149 || rtcp.RTCP.Jitter != 12 || rtcp.RTCP.SPC != 150 {
		t.Errorf("RTCP info %+v", rtcp.RTCP)
	}
}

// Packets received over HEP go to the packet handler of the cli grep mode,
// like captured packets, instead of the sngrep storage
func TestHEPPacketHandler(t *testing.T) {
	var got []*packet.Packet
	SetPacketHandler(func(p *packet.Packet) { got = append(got, p) })
	defer SetPacketHandler(nil)
	p := testPacket(4, "10.0.0.1", "10.0.0.2")
	eepParsePacket(p)
	if len(got) != 1 || got[0] != p {
		t.Fatalf("handler got %d packets", len(got))
	}
}
