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

// Tests for the capture protocols and output options requested in sngrep
// issues #245 (GRE/ERSPAN), #510 (SCTP), #490 (RTP over TCP), #428 (HEP
// from several agents) and #465 (-O rotation by size).

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// runFilesWith is runFiles with settings applied after the defaults
func runFilesWith(t *testing.T, set map[setting.ID]string, files ...string) []*sip.Call {
	t.Helper()
	setting.Init(true)
	for id, v := range set {
		old := setting.Value(id)
		t.Cleanup(func() { setting.SetValue(id, old) })
		setting.SetValue(id, v)
	}
	sip.Init(0, false, false)
	Init(0, false, false, 0)
	t.Cleanup(Close)
	for _, f := range files {
		if err := Offline(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := LaunchThreads(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	for deadline := time.Now().Add(10 * time.Second); IsRunning() && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	packet.Lock()
	defer packet.Unlock()
	return append([]*sip.Call(nil), sip.Calls()...)
}

func callIDs(calls []*sip.Call) map[string]int {
	ids := map[string]int{}
	for _, c := range calls {
		ids[c.CallID] = c.MsgCount()
	}
	return ids
}

func gre(flags, proto uint16, extra []byte, payload []byte) []byte {
	b := []byte{byte(flags >> 8), byte(flags), byte(proto >> 8), byte(proto)}
	b = append(b, extra...)
	return append(b, payload...)
}

// SIP mirrored in GRE, gretap and ERSPAN type I, II and III (sngrep #245)
func TestGREAndERSPAN(t *testing.T) {
	inner := func(id string) []byte {
		m := sipMsg("OPTIONS sip:b@10.0.0.2 SIP/2.0", id, "1 OPTIONS", "", "")
		return ethIPv4(t, "10.0.0.1", "10.0.0.2", 7, 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(m)))
	}
	erspan3 := make([]byte, 12)
	erspan3[11] = 0x01 // O flag: 8 more bytes
	erspan3 = append(erspan3, make([]byte, 8)...)
	vlan := inner("vlan@x")
	// Insert a 802.1Q tag in the mirrored frame
	vlan = append(append(append([]byte(nil), vlan[:12]...), 0x81, 0x00, 0x00, 0x0a), vlan[12:]...)
	payloads := map[string][]byte{
		"gre@x":     gre(0x2000, greProtoIPv4, []byte{0, 0, 0, 1}, inner("gre@x")[14:]), // with key
		"teb@x":     gre(0, greProtoTEB, nil, inner("teb@x")),
		"erspan1@x": gre(0, greProtoERSPAN2, nil, inner("erspan1@x")),
		"erspan2@x": gre(0x1000, greProtoERSPAN2, append([]byte{0, 0, 0, 1}, make([]byte, 8)...), inner("erspan2@x")),
		"erspan3@x": gre(0x1000, greProtoERSPAN3, append([]byte{0, 0, 0, 1}, erspan3...), inner("erspan3@x")),
		"vlan@x":    gre(0, greProtoTEB, nil, vlan),
	}
	var frames []testFrame
	i := 0
	for _, p := range payloads {
		frames = append(frames, testFrame{t0.Add(time.Duration(i) * time.Second),
			ethIPv4(t, "192.0.2.1", "192.0.2.2", uint16(i), 0, 0, layers.IPProtocolGRE, p)})
		i++
	}
	// Enhanced GRE (PPTP) is not decoded
	frames = append(frames, testFrame{t0.Add(time.Minute), ethIPv4(t, "192.0.2.1", "192.0.2.2", 99, 0, 0,
		layers.IPProtocolGRE, gre(0x0001, greProtoIPv4, nil, inner("pptp@x")[14:]))})
	ids := callIDs(runFiles(t, "", writePcap(t, frames)))
	for id := range payloads {
		if ids[id] != 1 {
			t.Errorf("%s: %d messages, want 1", id, ids[id])
		}
	}
	if len(ids) != len(payloads) {
		t.Errorf("calls %v", ids)
	}
}

// sctpPacket builds a SCTP packet with DATA chunks
func sctpPacket(sport, dport uint16, chunks ...[]byte) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b, sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	for _, c := range chunks {
		b = append(b, c...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	return b
}

func sctpData(flags byte, tsn uint32, stream uint16, data []byte) []byte {
	c := make([]byte, 16)
	c[0] = sctpChunkData
	c[1] = flags
	binary.BigEndian.PutUint16(c[2:], uint16(16+len(data)))
	binary.BigEndian.PutUint32(c[4:], tsn)
	binary.BigEndian.PutUint16(c[8:], stream)
	return append(c, data...)
}

// SIP over SCTP (RFC 4168, sngrep #510): bundled chunks and a message
// fragmented in two packets
func TestSCTP(t *testing.T) {
	inv := sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "sctp@x", "1 INVITE", "", "")
	opt := sipMsg("OPTIONS sip:b@10.0.0.2 SIP/2.0", "sctp2@x", "1 OPTIONS", "", "")
	ok := sipMsg("SIP/2.0 200 OK", "sctp@x", "1 INVITE", "", "")
	// A SACK chunk bundled before the DATA chunks is skipped
	sack := []byte{3, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	frames := []testFrame{
		{t0, ethIPv4(t, "10.0.0.1", "10.0.0.2", 1, 0, 0, layers.IPProtocol(132),
			sctpPacket(5060, 5060, sack, sctpData(3, 1, 0, []byte(inv)), sctpData(3, 2, 1, []byte(opt))))},
		{t0.Add(time.Second), ethIPv4(t, "10.0.0.2", "10.0.0.1", 2, 0, 0, layers.IPProtocol(132),
			sctpPacket(5060, 5060, sctpData(2, 1, 0, []byte(ok[:40]))))},
		{t0.Add(time.Second + time.Millisecond), ethIPv4(t, "10.0.0.2", "10.0.0.1", 3, 0, 0, layers.IPProtocol(132),
			sctpPacket(5060, 5060, sctpData(1, 2, 0, []byte(ok[40:]))))},
	}
	out := filepath.Join(t.TempDir(), "out.pcap")
	calls := runFilesWith(t, map[setting.ID]string{setting.CaptureOutfile: ""}, writePcap(t, frames))
	ids := callIDs(calls)
	if ids["sctp@x"] != 2 || ids["sctp2@x"] != 1 {
		t.Fatalf("calls %v, want INVITE+200 and OPTIONS", ids)
	}
	packet.Lock()
	msg := calls[0].Msgs[0]
	transport := msg.Packet.Type
	packet.Unlock()
	if packet.TransportString(transport) != "SCTP" {
		t.Errorf("transport %q", packet.TransportString(transport))
	}

	// The packet with two messages is written once to a dump file
	d, err := OpenDumper(out, dltEN10MB)
	if err != nil {
		t.Fatal(err)
	}
	packet.Lock()
	for _, c := range calls {
		for _, m := range c.Msgs {
			d.WritePacket(m.Packet)
		}
	}
	packet.Unlock()
	d.Close()
	if n := countFrames(t, out); n != 3 {
		t.Errorf("dump has %d frames, want 3", n)
	}
}

func countFrames(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		if _, _, err := r.ReadPacketData(); err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			return n
		}
		n++
	}
}

func rtpFrame(seq uint16, size int) []byte {
	p := make([]byte, 12+size)
	p[0] = 0x80
	p[1] = 0 // PCMU
	binary.BigEndian.PutUint16(p[2:], seq)
	binary.BigEndian.PutUint32(p[4:], uint32(seq)*160)
	binary.BigEndian.PutUint32(p[8:], 0x1234)
	return append([]byte{byte(len(p) >> 8), byte(len(p))}, p...)
}

// RTP over TCP (RFC 4571, sngrep #490): a segment with one and a half
// frames, then the rest
func TestRTPOverTCP(t *testing.T) {
	sdp := "v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\n" +
		"m=audio 40000 TCP/RTP/AVP 0\r\na=setup:passive\r\na=connection:new\r\n"
	inv := sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "tcprtp@x", "1 INVITE", "Content-Type: application/sdp\r\n", sdp)
	var stream []byte
	for seq := uint16(1); seq <= 4; seq++ {
		stream = append(stream, rtpFrame(seq, 160)...)
	}
	cut := 174 + 80
	frames := []testFrame{
		{t0, ethIPv4(t, "10.0.0.2", "10.0.0.1", 1, 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(inv)))},
		{t0.Add(time.Second), ethIPv4(t, "10.0.0.1", "10.0.0.2", 2, 0, 0, layers.IPProtocolTCP, tcpBytes(51000, 40000, 1, stream[:cut]))},
		{t0.Add(time.Second + 20*time.Millisecond), ethIPv4(t, "10.0.0.1", "10.0.0.2", 3, 0, 0, layers.IPProtocolTCP, tcpBytes(51000, 40000, uint32(1+cut), stream[cut:]))},
	}
	calls := runFilesWith(t, map[setting.ID]string{setting.CaptureRTP: setting.On}, writePcap(t, frames))
	if len(calls) != 1 {
		t.Fatalf("%d calls", len(calls))
	}
	packet.Lock()
	defer packet.Unlock()
	var got uint32
	for _, s := range calls[0].Streams {
		if s.Type == packet.RTP && s.Src.Port == 51000 {
			got += s.Count()
		}
	}
	if got != 4 {
		t.Errorf("%d RTP packets in streams, want 4", got)
	}
}

func hepFrame(t *testing.T, agent string, ts time.Time, msg string) []byte {
	src := packet.Address{IP: "10.0.0.1", Port: 5060}
	dst := packet.Address{IP: "10.0.0.2", Port: 5060}
	p := packet.New(4, packet.ProtoUDP, src, dst, 0)
	p.AddFrame(packet.CaptureInfo{Timestamp: ts}, nil)
	p.SetPayload([]byte(msg))
	return ethIPv4(t, agent, "192.0.2.100", 1, 0, 0, layers.IPProtocolUDP, udpBytes(9060, 9060, EncodeHEPv3(p, 1, "")))
}

// The same packet sent in HEP by two capture agents (sngrep #428): only
// one copy is kept, retransmissions are
func TestHEPFromSeveralAgents(t *testing.T) {
	inv := sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "hep@x", "1 INVITE", "", "")
	frames := []testFrame{
		{t0, hepFrame(t, "192.0.2.1", t0, inv)},
		{t0.Add(time.Millisecond), hepFrame(t, "192.0.2.2", t0.Add(3*time.Millisecond), inv)},
		// Retransmission
		{t0.Add(500 * time.Millisecond), hepFrame(t, "192.0.2.1", t0.Add(500*time.Millisecond), inv)},
		{t0.Add(501 * time.Millisecond), hepFrame(t, "192.0.2.2", t0.Add(502*time.Millisecond), inv)},
	}
	file := writePcap(t, frames)
	ids := callIDs(runFilesWith(t, map[setting.ID]string{setting.CaptureEEP: setting.On, setting.CaptureDedup: setting.On}, file))
	if ids["hep@x"] != 2 {
		t.Errorf("dedup on: %d messages, want 2", ids["hep@x"])
	}
	Close()
	ids = callIDs(runFilesWith(t, map[setting.ID]string{setting.CaptureEEP: setting.On, setting.CaptureDedup: setting.Off}, file))
	if ids["hep@x"] != 4 {
		t.Errorf("dedup off: %d messages, want 4", ids["hep@x"])
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"10": 10 << 20, "512K": 512 << 10, "2g": 2 << 30, "100MB": 100 << 20} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "-1", "x", "10T"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) accepted", in)
		}
	}
	for in, want := range map[string]string{"/a/out.pcap": "/a/out.3.pcap", "out.pcap.gz": "out.3.pcap.gz", "dump": "dump.3", "x.cap": "x.3.cap"} {
		if got := rotatedName(in, 3); got != want {
			t.Errorf("rotatedName(%q) = %q, want %q", in, got, want)
		}
	}
}

// -O rotation by size, keeping 2 rotated files (sngrep #465)
func TestOutputRotation(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.pcap")
	d, err := OpenDumper(out, dltEN10MB)
	if err != nil {
		t.Fatal(err)
	}
	SetDumper(d, out)
	SetDumpRotation(4096, 2)
	defer func() {
		cfg.dumper.Close()
		cfg.dumper, cfg.dumpFile = nil, ""
		SetDumpRotation(0, 0)
	}()
	packet.Lock()
	for i := 0; i < 80; i++ {
		m := sipMsg("OPTIONS sip:b@10.0.0.2 SIP/2.0", fmt.Sprintf("rot%d@x", i), "1 OPTIONS", "", "")
		frame := ethIPv4(t, "10.0.0.1", "10.0.0.2", uint16(i), 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(m)))
		p := packet.New(4, packet.ProtoUDP, packet.Address{}, packet.Address{}, 0)
		p.AddFrame(packet.CaptureInfo{Timestamp: t0, Len: len(frame)}, frame)
		dumpPacket(p)
	}
	packet.Unlock()
	cfg.dumper.Flush()
	total := 0
	for _, name := range []string{out, rotatedName(out, 1), rotatedName(out, 2)} {
		fi, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() > 4096+1024 {
			t.Errorf("%s is %d bytes", name, fi.Size())
		}
		total += countFrames(t, name)
	}
	if _, err := os.Stat(rotatedName(out, 3)); err == nil {
		t.Error("more than 2 rotated files kept")
	}
	if total == 0 || total >= 80 {
		t.Errorf("%d frames kept, want the newest ones only", total)
	}
}

// HEP keys are forgotten by arrival time, so a copy from an agent that
// lags behind another (or pcap files replayed with -H at full speed) is
// still found when newer packets of the first agent came in between
func TestHEPDedupLaggingAgent(t *testing.T) {
	d := newHEPDedup()
	clock := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return clock }
	t0 := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	key := func(i int) uint64 { return uint64(1000 + i) }
	// agent A sends 100 packets 100 ms apart (10 s of capture time) at once
	for i := 0; i < 100; i++ {
		if d.seenKey(key(i), t0.Add(time.Duration(i)*100*time.Millisecond), hepDedupWindow) {
			t.Fatalf("packet %d of agent A taken as a copy", i)
		}
	}
	// agent B sends the same packets a second later
	clock = clock.Add(time.Second)
	for i := 0; i < 100; i++ {
		if !d.seenKey(key(i), t0.Add(time.Duration(i)*100*time.Millisecond+2*time.Millisecond), hepDedupWindow) {
			t.Fatalf("packet %d of agent B not taken as a copy", i)
		}
	}
	// retransmissions of agent A (same payload, 500 ms and 1.5 s later)
	// arrive before the first copy of agent B
	d2 := newHEPDedup()
	d2.now = d.now
	for _, ms := range []int{0, 500, 1500} {
		if d2.seenKey(1, t0.Add(time.Duration(ms)*time.Millisecond), hepDedupWindow) {
			t.Fatalf("retransmission at %d ms taken as a copy", ms)
		}
	}
	for _, ms := range []int{0, 500, 1500} {
		if !d2.seenKey(1, t0.Add(time.Duration(ms+3)*time.Millisecond), hepDedupWindow) {
			t.Fatalf("copy of the retransmission at %d ms not found", ms)
		}
	}
	// keys are forgotten after hepDedupKeep
	clock = clock.Add(hepDedupKeep + time.Second)
	if d.seenKey(key(200), t0, hepDedupWindow) || len(d.recent) != 1 {
		t.Fatalf("%d keys remembered, want 1", len(d.recent))
	}
}

// Packets of the capture devices are still forgotten by their timestamps
func TestDedupForgetsByTimestamp(t *testing.T) {
	d := newDedup()
	t0 := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		d.seenKey(uint64(i), t0.Add(time.Duration(i)*time.Second), dedupWindow)
	}
	if len(d.recent) != 1 {
		t.Fatalf("%d keys remembered, want 1", len(d.recent))
	}
}
