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

// Regression tests for problems reported in sngrep issues
// (https://github.com/irontec/sngrep/issues) that the port fixes.

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

var t0 = time.Unix(1700000000, 0)

type testFrame struct {
	ts   time.Time
	data []byte
}

func ethIPv4(t *testing.T, src, dst string, id uint16, flags layers.IPv4Flag, fragOff uint16, proto layers.IPProtocol, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: id, Flags: flags, FragOffset: fragOff, Protocol: proto,
		SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		eth, ip, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func udpBytes(sport, dport uint16, payload []byte) []byte {
	b := []byte{byte(sport >> 8), byte(sport), byte(dport >> 8), byte(dport), 0, 0, 0, 0}
	l := 8 + len(payload)
	b[4], b[5] = byte(l>>8), byte(l)
	return append(b, payload...)
}

func tcpBytes(sport, dport uint16, seq uint32, payload []byte) []byte {
	b := make([]byte, 20)
	b[0], b[1], b[2], b[3] = byte(sport>>8), byte(sport), byte(dport>>8), byte(dport)
	b[4], b[5], b[6], b[7] = byte(seq>>24), byte(seq>>16), byte(seq>>8), byte(seq)
	b[11] = 1
	b[12] = 5 << 4
	b[13] = 0x18 // PSH ACK
	b[14], b[15] = 0xff, 0xff
	return append(b, payload...)
}

func writePcap(t *testing.T, frames []testFrame) string {
	t.Helper()
	return writePcapLink(t, layers.LinkTypeEthernet, frames)
}

func writePcapLink(t *testing.T, link layers.LinkType, frames []testFrame) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), fmt.Sprintf("f%d.pcap", time.Now().UnixNano()))
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, link); err != nil {
		t.Fatal(err)
	}
	for _, fr := range frames {
		ci := gopacket.CaptureInfo{Timestamp: fr.ts, CaptureLength: len(fr.data), Length: len(fr.data)}
		if err := w.WritePacket(ci, fr.data); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func sipMsg(first, callid, cseq, extra, body string) string {
	return fmt.Sprintf("%s\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK%s%d\r\nFrom: <sip:a@10.0.0.1>;tag=1\r\n"+
		"To: <sip:b@10.0.0.2>\r\nCall-ID: %s\r\nCSeq: %s\r\n%sContent-Length: %d\r\n\r\n%s",
		first, strings.ReplaceAll(callid, "@", ""), len(first), callid, cseq, extra, len(body), body)
}

// runFiles reads the capture files with an optional BPF filter and
// returns the stored calls
func runFiles(t *testing.T, bpf string, files ...string) []*sip.Call {
	t.Helper()
	setting.Init(true)
	sip.Init(0, false, false)
	Init(0, false, false, 0)
	t.Cleanup(Close)
	for _, f := range files {
		if err := Offline(f); err != nil {
			t.Fatal(err)
		}
	}
	if bpf != "" {
		if err := SetBPFFilter(bpf); err != nil {
			t.Fatal(err)
		}
	}
	if err := LaunchThreads(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	time.Sleep(10 * time.Millisecond)
	for IsRunning() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	packet.Lock()
	defer packet.Unlock()
	return append([]*sip.Call(nil), sip.Calls()...)
}

// A TCP segment bigger than 10 KB holding many SIP messages, as captured
// with GRO or on loopback, used to be dropped with all its messages.
func TestBigTCPSegment(t *testing.T) {
	var all string
	for i := 0; i < 300; i++ {
		all += sipMsg("OPTIONS sip:b@10.0.0.2 SIP/2.0", fmt.Sprintf("gro%d@x", i), "1 OPTIONS", "", "")
	}
	if len(all) < 40000 {
		t.Fatalf("segment too small: %d", len(all))
	}
	f := writePcap(t, []testFrame{{t0, ethIPv4(t, "10.0.0.1", "10.0.0.2", 1, 0, 0, layers.IPProtocolTCP, tcpBytes(40000, 5060, 1, []byte(all)))}})
	if calls := runFiles(t, "", f); len(calls) != 300 {
		t.Errorf("%d calls, want 300", len(calls))
	}
}

// A SIP message bigger than 10 KB (big SDP) split in TCP segments
func TestBigSIPMessage(t *testing.T) {
	body := "v=0\r\n" + strings.Repeat("a=x-pad:"+strings.Repeat("p", 90)+"\r\n", 130)
	m := []byte(sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "big@x", "1 INVITE", "Content-Type: application/sdp\r\n", body))
	var frames []testFrame
	seq := uint32(1000)
	for i := 0; i < len(m); i += 1400 {
		end := i + 1400
		if end > len(m) {
			end = len(m)
		}
		frames = append(frames, testFrame{t0.Add(time.Duration(i) * time.Microsecond),
			ethIPv4(t, "10.0.0.1", "10.0.0.2", uint16(i), 0, 0, layers.IPProtocolTCP, tcpBytes(40000, 5060, seq, m[i:end]))})
		seq += uint32(end - i)
	}
	calls := runFiles(t, "", writePcap(t, frames))
	if len(calls) != 1 || calls[0].MsgCount() != 1 {
		t.Fatalf("%d calls, want 1", len(calls))
	}
	if got := len(calls[0].Msgs[0].Payload()); got != len(m) {
		t.Errorf("payload %d bytes, want %d", got, len(m))
	}
}

// Several input files are merged in time order (sngrep #323)
func TestFilesMergedInTimeOrder(t *testing.T) {
	udp := func(ts time.Duration, src, dst, msg string) testFrame {
		return testFrame{t0.Add(ts), ethIPv4(t, src, dst, uint16(ts/time.Millisecond), 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(msg)))}
	}
	inv := sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "merge@x", "1 INVITE", "", "")
	ok := sipMsg("SIP/2.0 200 OK", "merge@x", "1 INVITE", "", "")
	ack := sipMsg("ACK sip:b@10.0.0.2 SIP/2.0", "merge@x", "1 ACK", "", "")
	a := writePcap(t, []testFrame{udp(0, "10.0.0.1", "10.0.0.2", inv), udp(600*time.Millisecond, "10.0.0.1", "10.0.0.2", ack)})
	b := writePcap(t, []testFrame{udp(500*time.Millisecond, "10.0.0.2", "10.0.0.1", ok)})
	for run := 0; run < 10; run++ {
		calls := runFiles(t, "", a, b)
		if len(calls) != 1 || calls[0].MsgCount() != 3 {
			t.Fatalf("run %d: calls=%d", run, len(calls))
		}
		for i, want := range []string{"INVITE", "200 OK", "ACK"} {
			if !strings.Contains(strings.SplitN(calls[0].Msgs[i].Payload(), "\r\n", 2)[0], want) {
				t.Fatalf("run %d: message %d is not %s", run, i, want)
			}
		}
		Close()
	}
}

// A BPF filter on the port keeps the non-first fragments (sngrep #499)
func TestFragmentsWithPortFilter(t *testing.T) {
	m := []byte(sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "frag@x", "1 INVITE", "X-Pad: "+strings.Repeat("a", 3000)+"\r\n", ""))
	u := udpBytes(5060, 5060, m)
	var frames []testFrame
	for off := 0; off < len(u); off += 1400 {
		end, flags := off+1400, layers.IPv4MoreFragments
		if end >= len(u) {
			end, flags = len(u), 0
		}
		frames = append(frames, testFrame{t0.Add(time.Duration(off) * time.Microsecond),
			ethIPv4(t, "10.0.0.1", "10.0.0.2", 77, flags, uint16(off/8), layers.IPProtocolUDP, u[off:end])})
	}
	if calls := runFiles(t, "port 5060", writePcap(t, frames)); len(calls) != 1 {
		t.Errorf("%d calls, want 1", len(calls))
	}
	if BPFFilter() != "port 5060" {
		t.Errorf("filter shown as %q", BPFFilter())
	}
}

// Messages with bare LF line endings and whitespace before the header
// colon are parsed (sngrep #156)
func TestNotStrictSIP(t *testing.T) {
	lf := "INVITE sip:b@10.0.0.2 SIP/2.0\nVia: SIP/2.0/UDP 10.0.0.1\nFrom: <sip:a@x>;tag=1\nTo: <sip:b@y>\nCall-ID: lf@x\nCSeq: 1 INVITE\nContent-Length: 4\n\nab\r\n"
	sp := "INVITE sip:b@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1\r\nFrom : <sip:a@x>;tag=1\r\nTo: <sip:b@y>\r\nCall-ID :space@x\r\nCSeq:1 INVITE\r\nContent-Length:0\r\n\r\n"
	f := writePcap(t, []testFrame{
		{t0, ethIPv4(t, "10.0.0.1", "10.0.0.2", 1, 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(lf)))},
		{t0.Add(time.Second), ethIPv4(t, "10.0.0.1", "10.0.0.2", 2, 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(sp)))},
	})
	calls := runFiles(t, "", f)
	if len(calls) != 2 {
		t.Fatalf("%d calls, want 2", len(calls))
	}
	if calls[0].CallID != "lf@x" || calls[1].CallID != "space@x" {
		t.Errorf("call ids %q %q", calls[0].CallID, calls[1].CallID)
	}
	if !strings.HasSuffix(calls[0].Msgs[0].Payload(), "\r\n\r\nab\r\n") {
		t.Errorf("body changed: %q", calls[0].Msgs[0].Payload())
	}
}

// A call with several X-Call-ID headers is related to all of them
// (sngrep #339)
func TestSeveralXCallIDs(t *testing.T) {
	var frames []testFrame
	add := func(n int, callid, extra string) {
		m := sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", callid, "1 INVITE", extra, "")
		frames = append(frames, testFrame{t0.Add(time.Duration(n) * time.Second),
			ethIPv4(t, "10.0.0.1", "10.0.0.2", uint16(n), 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(m)))})
	}
	add(0, "A@x", "")
	add(1, "B@x", "X-Call-ID: A@x\r\n")
	add(2, "C@x", "X-Call-ID: A@x\r\nX-Call-ID: B@x\r\n")
	calls := runFiles(t, "", writePcap(t, frames))
	if len(calls) != 3 {
		t.Fatalf("%d calls", len(calls))
	}
	packet.Lock()
	defer packet.Unlock()
	a, b, c := sip.FindByCallID("A@x"), sip.FindByCallID("B@x"), sip.FindByCallID("C@x")
	if len(b.XCalls) != 1 || b.XCalls[0] != c {
		t.Errorf("C is not related to B")
	}
	related, root, ok := sip.RelatedCalls(c)
	if !ok || root != a || len(related) != 3 {
		t.Errorf("related to C: ok=%v root=%v n=%d", ok, root.CallID, len(related))
	}
	related, root, _ = sip.RelatedCalls(a)
	if root != a || len(related) != 3 {
		t.Errorf("related to A: %d", len(related))
	}
}

// Messages decrypted from TLS are saved as plain TCP, so the saved file
// can be read again (sngrep #220)
func TestSaveDecryptedTLS(t *testing.T) {
	SetKeyfile("../../testdata/tls.key")
	defer SetKeyfile("")
	calls := runFiles(t, "", "../../testdata/tls.pcap")
	if len(calls) != 1 || calls[0].MsgCount() != 7 {
		t.Fatalf("calls=%d", len(calls))
	}
	out := filepath.Join(t.TempDir(), "out.pcap")
	d, err := OpenDumper(out, LinkType())
	if err != nil {
		t.Fatal(err)
	}
	packet.Lock()
	for _, m := range calls[0].Msgs {
		d.WritePacket(m.Packet)
	}
	packet.Unlock()
	d.Close()
	Close()
	SetKeyfile("")
	again := runFiles(t, "", out)
	if len(again) != 1 || again[0].MsgCount() != 7 {
		t.Fatalf("saved file: calls=%d", len(again))
	}
	if again[0].Msgs[0].Payload() != calls[0].Msgs[0].Payload() {
		t.Error("saved message differs")
	}
}

// sll replaces the Ethernet header of a frame with a Linux cooked header
// (what the "any" device captures) of the given packet type
func sll(eth []byte, pktType byte) []byte {
	h := make([]byte, 16)
	h[1] = pktType
	h[3] = 1
	copy(h[14:], eth[12:14])
	return append(h, eth[14:]...)
}

// On the "any" device a packet crossing a bond and its slave, or both
// ends of a veth pair, is captured twice. The copies are dropped, which
// also lets duplicated fragments be reassembled (sngrep #505).
func TestDuplicatesOnAnyDevice(t *testing.T) {
	m := []byte(sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "dup@x", "1 INVITE", "X-Pad: "+strings.Repeat("a", 3000)+"\r\n", ""))
	u := udpBytes(5060, 5060, m)
	var frames []testFrame
	ts := t0
	for off := 0; off < len(u); off += 1400 {
		end, flags := off+1400, layers.IPv4MoreFragments
		if end >= len(u) {
			end, flags = len(u), 0
		}
		f := ethIPv4(t, "10.0.0.1", "10.0.0.2", 99, flags, uint16(off/8), layers.IPProtocolUDP, u[off:end])
		frames = append(frames, testFrame{ts, sll(f, 4)}, testFrame{ts.Add(20 * time.Microsecond), sll(f, 0)})
		ts = ts.Add(100 * time.Microsecond)
	}
	ok := sipMsg("SIP/2.0 200 OK", "dup@x", "1 INVITE", "", "")
	f := ethIPv4(t, "10.0.0.2", "10.0.0.1", 5, 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(ok)))
	frames = append(frames, testFrame{t0.Add(time.Second), sll(f, 4)}, testFrame{t0.Add(time.Second + 10*time.Microsecond), sll(f, 0)})
	// A retransmission 500 ms later is a different packet
	frames = append(frames, testFrame{t0.Add(1500 * time.Millisecond), sll(f, 4)})
	file := writePcapLink(t, layers.LinkTypeLinuxSLL, frames)

	calls := runFiles(t, "", file)
	if len(calls) != 1 || calls[0].MsgCount() != 3 {
		n := 0
		if len(calls) > 0 {
			n = calls[0].MsgCount()
		}
		t.Fatalf("calls=%d msgs=%d, want 1 call with INVITE, 200 OK and its retransmission", len(calls), n)
	}
	if calls[0].Msgs[2].Retrans == nil {
		t.Error("retransmission not marked")
	}
	Close()

	// With capture.dedup off every copy is kept
	setting.Init(true)
	setting.SetValue(setting.CaptureDedup, setting.Off)
	sip.Init(0, false, false)
	Init(0, false, false, 0)
	if err := Offline(file); err != nil {
		t.Fatal(err)
	}
	if err := LaunchThreads(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); IsRunning() && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	packet.Lock()
	var first []string
	for _, c := range sip.Calls() {
		for _, m := range c.Msgs {
			first = append(first, strings.SplitN(m.Payload(), "\r\n", 2)[0])
		}
	}
	packet.Unlock()
	oks := 0
	for _, f := range first {
		if strings.HasPrefix(f, "SIP/2.0 200") {
			oks++
		}
	}
	if oks != 3 {
		t.Errorf("dedup off: want the 200 OK, its copy and its retransmission, got %q", first)
	}
}
