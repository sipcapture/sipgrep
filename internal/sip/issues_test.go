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

// Tests for features requested in sngrep issues
// (https://github.com/irontec/sngrep/issues): #167 custom header columns,
// #463 Identity header, #429 transactions limit, #115 RTP port matching,
// #486 RTP parsing switch, #285/#412 RTCP summary, #320 T.38.

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
)

var t0 = time.Unix(1700000000, 0)

func withSetting(t *testing.T, id setting.ID, value string) {
	t.Helper()
	old := setting.Value(id)
	setting.SetValue(id, value)
	t.Cleanup(func() { setting.SetValue(id, old) })
}

func reset(t *testing.T) {
	t.Helper()
	Init(1000, false, false)
}

func mkPacket(src, dst string, ts time.Time, payload []byte) *packet.Packet {
	pkt := packet.New(4, packet.ProtoUDP, packet.AddressFromString(src), packet.AddressFromString(dst), 0)
	pkt.AddFrame(packet.CaptureInfo{Timestamp: ts, CapLen: len(payload), Len: len(payload)}, payload)
	pkt.Payload = payload
	return pkt
}

type sipMsg struct {
	src, dst string
	first    string // request or status line
	callid   string
	cseq     string
	headers  []string
	sdp      string
}

func (m sipMsg) bytes() []byte {
	var b strings.Builder
	b.WriteString(m.first + "\r\n")
	b.WriteString("Via: SIP/2.0/UDP " + m.src + ";branch=z9hG4bK" + m.cseq[:1] + "\r\n")
	b.WriteString("From: <sip:alice@example.com>;tag=a\r\n")
	b.WriteString("To: <sip:bob@example.com>\r\n")
	b.WriteString("Call-ID: " + m.callid + "\r\n")
	b.WriteString("CSeq: " + m.cseq + "\r\n")
	b.WriteString("Contact: <sip:alice@" + m.src + ">\r\n")
	for _, h := range m.headers {
		b.WriteString(h + "\r\n")
	}
	if m.sdp != "" {
		b.WriteString("Content-Type: application/sdp\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(m.sdp), m.sdp)
	return []byte(b.String())
}

func feed(t *testing.T, ts time.Time, m sipMsg) *Msg {
	t.Helper()
	msg := CheckPacket(mkPacket(m.src, m.dst, ts, m.bytes()))
	if msg == nil {
		t.Fatalf("message %q not stored", m.first)
	}
	return msg
}

func sdp(ip string, mline string) string {
	return "v=0\r\no=- 1 1 IN IP4 " + ip + "\r\ns=-\r\nc=IN IP4 " + ip + "\r\nt=0 0\r\n" + mline + "\r\n"
}

func rtpBytes(pt uint8, seq uint16, ts uint32) []byte {
	b := make([]byte, 12+160)
	b[0] = 0x80
	b[1] = pt
	binary.BigEndian.PutUint16(b[2:], seq)
	binary.BigEndian.PutUint32(b[4:], ts)
	binary.BigEndian.PutUint32(b[8:], 0x1234)
	return b
}

// #167: any SIP header can be shown as a call list column
func TestIssue167HeaderColumn(t *testing.T) {
	withSetting(t, setting.CLHeaders, "X-Tenant, P-Asserted-Identity")
	reset(t)
	tenant := AttrFromName("hdr:x-tenant")
	if tenant < AttrCount || AttrName(tenant) != "hdr:X-Tenant" || AttrTitle(tenant) != "X-Tenant" {
		t.Fatalf("cl.headers did not register X-Tenant: id %d name %q", tenant, AttrName(tenant))
	}
	if AttrFromName("hdr:P-Asserted-Identity") < AttrCount {
		t.Fatal("P-Asserted-Identity not registered")
	}
	if AttrFromName("hdr:Bad Header") != -1 || AttrFromName("hdr:a:b") != -1 {
		t.Fatal("invalid header names must be rejected")
	}
	custom := AttrFromName("hdr:X-Customer-ID")
	if custom < AttrCount || AttrFromName("HDR:x-customer-id") != custom {
		t.Fatal("hdr: attributes must be registered once, case insensitive")
	}
	found := false
	for _, id := range AttrIDs() {
		found = found || id == custom
	}
	if !found {
		t.Fatal("custom attribute missing from AttrIDs")
	}

	inv := sipMsg{"10.0.0.1:5060", "10.0.0.2:5060", "INVITE sip:bob@example.com SIP/2.0", "c167", "1 INVITE",
		[]string{"X-Tenant: acme "}, ""}
	feed(t, t0, inv)
	call := FindByCallID("c167")
	if v := call.Attribute(tenant); v != "acme" {
		t.Fatalf("X-Tenant = %q", v)
	}
	// Header only present in a later message of the dialog
	if v := call.Attribute(custom); v != "" {
		t.Fatalf("X-Customer-ID = %q before the 200 OK", v)
	}
	ok := sipMsg{"10.0.0.2:5060", "10.0.0.1:5060", "SIP/2.0 200 OK", "c167", "1 INVITE",
		[]string{"x-customer-id:  42"}, ""}
	feed(t, t0.Add(time.Second), ok)
	if v := call.Attribute(custom); v != "42" {
		t.Fatalf("X-Customer-ID = %q", v)
	}
	if HeaderValue(string(ok.bytes()), "X-Customer-ID") != "42" {
		t.Fatal("HeaderValue failed")
	}
	// Sorting by a header column works like any other attribute
	feed(t, t0, sipMsg{"10.0.0.1:5060", "10.0.0.2:5060", "INVITE sip:bob@example.com SIP/2.0", "c167b", "1 INVITE",
		[]string{"X-Tenant: aaa"}, ""})
	SetSortOptions(Sort{By: tenant, Asc: true})
	if Calls()[0].CallID != "c167b" {
		t.Fatalf("sort by header: first call %s", Calls()[0].CallID)
	}
	SetSortOptions(Sort{By: AttrCallIndex, Asc: true})
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// #463: STIR/SHAKEN Identity header is decoded
func TestIssue463Identity(t *testing.T) {
	reset(t)
	hdr := `{"alg":"ES256","ppt":"shaken","typ":"passport","x5u":"https://cert.example.org/sti.pem"}`
	payload := `{"attest":"A","dest":{"tn":["15551230002"]},"iat":1700000000,"orig":{"tn":"15551230001"},"origid":"123e4567-e89b-12d3-a456-426655440000"}`
	jwt := b64(hdr) + "." + b64(payload) + "." + b64("signature")
	inv := sipMsg{"10.0.0.1:5060", "10.0.0.2:5060", "INVITE sip:bob@example.com SIP/2.0", "c463", "1 INVITE",
		[]string{"Identity: " + jwt + ";info=<https://cert.example.org/sti.pem>;alg=ES256;ppt=shaken"}, ""}
	feed(t, t0, inv)
	call := FindByCallID("c463")
	if call.Attribute(AttrAttest) != "A" || call.Attribute(AttrIdentityOrig) != "15551230001" ||
		call.Attribute(AttrIdentityDest) != "15551230002" {
		t.Fatalf("identity attributes: %q %q %q", call.Attribute(AttrAttest),
			call.Attribute(AttrIdentityOrig), call.Attribute(AttrIdentityDest))
	}
	id := call.Msgs[0].Identity()
	if id == nil || id.Alg != "ES256" || id.Ppt != "shaken" || id.OrigID == "" || id.IAT != 1700000000 ||
		id.Params["info"] != "https://cert.example.org/sti.pem" {
		t.Fatalf("decoded identity: %+v", id)
	}
	text := strings.Join(id.Lines(), "\n")
	for _, want := range []string{"Attestation: A", "Orig TN:     15551230001", "2023-11-14 22:13:20 UTC"} {
		if !strings.Contains(text, want) {
			t.Fatalf("Lines() misses %q:\n%s", want, text)
		}
	}
	if AttrFromName("attest") != AttrAttest {
		t.Fatal("attest attribute name")
	}

	// Compact form and broken values do not fail
	compact, err := ParseIdentity(b64(hdr) + ".." + b64("sig") + ";info=<https://x/y>")
	if err != nil || !compact.Compact || compact.Attest != "" {
		t.Fatalf("compact form: %+v %v", compact, err)
	}
	if _, err := ParseIdentity("not-a-jwt"); err == nil {
		t.Fatal("expected error for non JWT Identity")
	}
	feed(t, t0, sipMsg{"10.0.0.1:5060", "10.0.0.2:5060", "INVITE sip:bob@example.com SIP/2.0", "c463b", "1 INVITE",
		[]string{"Identity: ###.@@@.!!!"}, ""})
	if FindByCallID("c463b").Attribute(AttrAttest) != "" {
		t.Fatal("broken Identity produced an attestation")
	}
}

// #429: limit the number of transactions stored in a dialog
func TestIssue429MaxTransactions(t *testing.T) {
	withSetting(t, setting.SIPMaxTransactions, "3")
	reset(t)
	a, b := "10.0.0.1:5060", "10.0.0.2:5060"
	ts := t0
	feed(t, ts, sipMsg{a, b, "SUBSCRIBE sip:bob@example.com SIP/2.0", "c429", "1 SUBSCRIBE", []string{"X-First: yes"}, ""})
	feed(t, ts, sipMsg{b, a, "SIP/2.0 200 OK", "c429", "1 SUBSCRIBE", nil, ""})
	for i := 2; i <= 20; i++ {
		ts = ts.Add(time.Second)
		cseq := fmt.Sprintf("%d NOTIFY", i)
		feed(t, ts, sipMsg{b, a, "NOTIFY sip:alice@example.com SIP/2.0", "c429", cseq, nil, ""})
		feed(t, ts, sipMsg{a, b, "SIP/2.0 200 OK", "c429", cseq, nil, ""})
	}
	call := FindByCallID("c429")
	if call.MsgCount() != 6 {
		t.Fatalf("stored %d messages, want 6 (3 transactions)", call.MsgCount())
	}
	want := []uint32{1, 1, 19, 19, 20, 20}
	for i, m := range call.Msgs {
		if m.CSeq != want[i] || m.Index != i {
			t.Fatalf("message %d: CSeq %d index %d, want CSeq %d", i, m.CSeq, m.Index, want[i])
		}
	}
	if call.FirstMsg().ReqResp != MethodSubscribe {
		t.Fatal("dialog creating request must be kept")
	}
	if v := call.Attribute(AttrFromName("hdr:X-First")); v != "yes" {
		t.Fatalf("header of first transaction lost: %q", v)
	}

	// Without limit everything is kept
	withSetting(t, setting.SIPMaxTransactions, "0")
	reset(t)
	for i := 1; i <= 10; i++ {
		feed(t, ts, sipMsg{a, b, "OPTIONS sip:bob@example.com SIP/2.0", "c429b", fmt.Sprintf("%d OPTIONS", i), nil, ""})
	}
	if n := FindByCallID("c429b").MsgCount(); n != 10 {
		t.Fatalf("no limit: %d messages", n)
	}
}

// dmzCall creates an INVITE dialog whose SDP addresses are not the ones the
// media really uses (both sides behind NAT, media through a DMZ)
func dmzCall(t *testing.T, callid string) *Call {
	t.Helper()
	a, b := "172.16.0.1:5060", "172.16.0.2:5060"
	feed(t, t0, sipMsg{a, b, "INVITE sip:bob@example.com SIP/2.0", callid, "1 INVITE", nil,
		sdp("192.168.1.10", "m=audio 40000 RTP/AVP 8")})
	feed(t, t0, sipMsg{b, a, "SIP/2.0 200 OK", callid, "1 INVITE", nil,
		sdp("10.10.0.20", "m=audio 50000 RTP/AVP 8")})
	feed(t, t0, sipMsg{a, b, "ACK sip:bob@example.com SIP/2.0", callid, "1 ACK", nil, ""})
	return FindByCallID(callid)
}

// #115: RTP through NAT/DMZ is matched by SDP port (rtp.portmatch)
func TestIssue115PortMatch(t *testing.T) {
	reset(t)
	call := dmzCall(t, "c115")
	fwd := mkPacket("203.0.113.5:40000", "198.51.100.7:50000", t0.Add(time.Second), rtpBytes(8, 1, 160))
	if CheckRTPPacket(fwd) != nil {
		t.Fatal("without rtp.portmatch the DMZ RTP must not match")
	}

	withSetting(t, setting.RTPPortMatch, setting.On)
	reset(t)
	call = dmzCall(t, "c115")
	for i := 0; i < 5; i++ {
		ts := t0.Add(time.Second + time.Duration(i)*20*time.Millisecond)
		fwd := mkPacket("203.0.113.5:40000", "198.51.100.7:50000", ts, rtpBytes(8, uint16(i+1), uint32(i*160)))
		s := CheckRTPPacket(fwd)
		if s == nil || s.Call() != call {
			t.Fatalf("forward packet %d not matched", i)
		}
		rev := mkPacket("198.51.100.7:50000", "203.0.113.5:40000", ts, rtpBytes(8, uint16(i+100), uint32(i*160)))
		if s := CheckRTPPacket(rev); s == nil || s.Call() != call {
			t.Fatalf("reverse packet %d not matched", i)
		}
	}
	var counts []string
	for _, s := range call.Streams {
		if s.Count() > 0 {
			counts = append(counts, fmt.Sprintf("%s->%s:%d", s.Src, s.Dst, s.Count()))
		}
	}
	got := strings.Join(counts, " ")
	if got != "203.0.113.5:40000->198.51.100.7:50000:5 198.51.100.7:50000->203.0.113.5:40000:5" {
		t.Fatalf("streams: %s", got)
	}
	// RTCP on port+1 is matched too
	rr := make([]byte, 8)
	rr[0], rr[1] = 0x80, rtcpRR
	binary.BigEndian.PutUint16(rr[2:], 1)
	if s := CheckRTPPacket(mkPacket("203.0.113.5:40001", "198.51.100.7:50001", t0.Add(2*time.Second), rr)); s == nil || s.Type != packet.RTCP {
		t.Fatal("RTCP not matched by port")
	}
	// Packets to unknown ports still do not match
	if CheckRTPPacket(mkPacket("203.0.113.5:40000", "198.51.100.7:50002", t0, rtpBytes(8, 1, 0))) != nil {
		t.Fatal("unrelated port matched")
	}
}

// #486: RTP parsing can be disabled
func TestIssue486NoRTP(t *testing.T) {
	withSetting(t, setting.RTPParse, setting.Off)
	reset(t)
	a, b := "10.0.0.1:5060", "10.0.0.2:5060"
	feed(t, t0, sipMsg{a, b, "INVITE sip:bob@example.com SIP/2.0", "c486", "1 INVITE", nil,
		sdp("10.0.0.1", "m=audio 40000 RTP/AVP 0")})
	call := FindByCallID("c486")
	if len(call.Streams) != 0 || !call.Msgs[0].HasSDP() {
		t.Fatalf("streams %d, sdp %v", len(call.Streams), call.Msgs[0].HasSDP())
	}
	if CheckRTPPacket(mkPacket("10.0.0.2:50000", "10.0.0.1:40000", t0, rtpBytes(0, 1, 0))) != nil {
		t.Fatal("RTP parsed with rtp.parse off")
	}
	setting.SetValue(setting.RTPParse, setting.On)
	reset(t)
	feed(t, t0, sipMsg{a, b, "INVITE sip:bob@example.com SIP/2.0", "c486", "1 INVITE", nil,
		sdp("10.0.0.1", "m=audio 40000 RTP/AVP 0")})
	if CheckRTPPacket(mkPacket("10.0.0.2:50000", "10.0.0.1:40000", t0, rtpBytes(0, 1, 0))) == nil {
		t.Fatal("RTP not parsed with rtp.parse on")
	}
}

func ntpAt(ts time.Time) uint32 { return ntpMiddle(ts) }

// #285, #412: RTCP reports are summarised
func TestIssue285RTCPSummary(t *testing.T) {
	reset(t)
	a, b := "10.0.0.1:5060", "10.0.0.2:5060"
	feed(t, t0, sipMsg{a, b, "INVITE sip:bob@example.com SIP/2.0", "c285", "1 INVITE", nil,
		sdp("10.0.0.1", "m=audio 40000 RTP/AVP 0")})
	feed(t, t0, sipMsg{b, a, "SIP/2.0 200 OK", "c285", "1 INVITE", nil,
		sdp("10.0.0.2", "m=audio 50000 RTP/AVP 0")})
	feed(t, t0, sipMsg{a, b, "ACK sip:bob@example.com SIP/2.0", "c285", "1 ACK", nil, ""})
	if CheckRTPPacket(mkPacket("10.0.0.1:40000", "10.0.0.2:50000", t0, rtpBytes(0, 1, 0))) == nil {
		t.Fatal("RTP not matched")
	}
	block := func(flost uint8, jitter uint32, lsr, dlsr uint32) []byte {
		blk := make([]byte, 24)
		blk[4] = flost
		blk[7] = 3
		binary.BigEndian.PutUint32(blk[8:], 1000)
		binary.BigEndian.PutUint32(blk[12:], jitter)
		binary.BigEndian.PutUint32(blk[16:], lsr)
		binary.BigEndian.PutUint32(blk[20:], dlsr)
		return blk
	}
	// SR with one report block: sender report sent 100 ms ago, held 50 ms
	arrival := t0.Add(10 * time.Second)
	sr := make([]byte, 28)
	sr[0], sr[1] = 0x81, rtcpSR
	binary.BigEndian.PutUint16(sr[2:], 12)
	binary.BigEndian.PutUint32(sr[20:], 500)
	sr = append(sr, block(26, 80, ntpAt(arrival.Add(-100*time.Millisecond)), 50*65536/1000)...)
	s := CheckRTPPacket(mkPacket("10.0.0.1:40001", "10.0.0.2:50001", arrival, sr))
	if s == nil || s.Type != packet.RTCP {
		t.Fatal("SR not matched")
	}
	rr := make([]byte, 8)
	rr[0], rr[1] = 0x81, rtcpRR
	binary.BigEndian.PutUint16(rr[2:], 7)
	rr = append(rr, block(0, 240, 0, 0)...)
	CheckRTPPacket(mkPacket("10.0.0.1:40001", "10.0.0.2:50001", arrival.Add(5*time.Second), rr))

	info := s.RTCP
	if info.SRCount != 1 || info.RRCount != 1 || info.Blocks != 2 || info.MaxFLost != 26 ||
		info.MaxJitter != 240 || info.RTTSamples != 1 {
		t.Fatalf("summary: %+v", info)
	}
	if info.RTTLast < 49 || info.RTTLast > 51 {
		t.Fatalf("RTT %.2f ms, want 50", info.RTTLast)
	}
	text := strings.Join(s.RTCPSummary(8000), "\n")
	for _, want := range []string{"(SR 1, RR 1, XR 0)", "Report blocks:       2", "max 10.2%", "max 30.00 ms",
		"Round trip (LSR):    last 50.0 ms"} {
		if !strings.Contains(text, want) {
			t.Fatalf("summary misses %q:\n%s", want, text)
		}
	}
	if rtcp := RelatedRTCPStream(FindByCallID("c285").Streams[0]); rtcp == nil {
		t.Log("no related RTCP for first stream (expected only for the sending side)")
	}
}

// #320: T.38 fax (m=image udptl t38) media is shown
func TestIssue320T38(t *testing.T) {
	reset(t)
	a, b := "10.0.0.1:5060", "10.0.0.2:5060"
	feed(t, t0, sipMsg{a, b, "INVITE sip:bob@example.com SIP/2.0", "c320", "1 INVITE", nil,
		sdp("10.0.0.1", "m=audio 40000 RTP/AVP 0")})
	feed(t, t0, sipMsg{b, a, "SIP/2.0 200 OK", "c320", "1 INVITE", nil, sdp("10.0.0.2", "m=audio 50000 RTP/AVP 0")})
	feed(t, t0, sipMsg{a, b, "ACK sip:bob@example.com SIP/2.0", "c320", "1 ACK", nil, ""})
	if CheckRTPPacket(mkPacket("10.0.0.2:50000", "10.0.0.1:40000", t0, rtpBytes(0, 1, 0))) == nil {
		t.Fatal("audio RTP not matched")
	}
	// Re-INVITE to T.38 on the same ports
	t38 := "m=image 40000 udptl t38\r\na=T38FaxVersion:0\r\na=T38FaxUdpEC:t38UDPRedundancy"
	reinv := feed(t, t0.Add(5*time.Second), sipMsg{b, a, "INVITE sip:alice@example.com SIP/2.0", "c320", "2 INVITE", nil,
		sdp("10.0.0.2", strings.Replace(t38, "40000", "50000", 1))})
	feed(t, t0.Add(5*time.Second), sipMsg{a, b, "SIP/2.0 200 OK", "c320", "2 INVITE", nil, sdp("10.0.0.1", t38)})
	if len(reinv.Medias) != 1 || reinv.Medias[0].Type != "image" || reinv.Medias[0].PreferedFormat() != "t38" ||
		!reinv.Medias[0].IsUDPTL() {
		t.Fatalf("T.38 media not parsed: %+v", reinv.Medias)
	}
	udptl := func(seq uint16) []byte {
		b := []byte{byte(seq >> 8), byte(seq), 5, 0x06, 0x80, 0x00, 0x00, 0x00, 0x00}
		return append(b, 0x00) // redundancy: no secondary packets
	}
	if !DataIsUDPTL(udptl(1)) || DataIsUDPTL([]byte{0, 1, 50, 0}) {
		t.Fatal("DataIsUDPTL")
	}
	for i := uint16(0); i < 4; i++ {
		ts := t0.Add(6*time.Second + time.Duration(i)*time.Second)
		s := CheckRTPPacket(mkPacket("10.0.0.2:50000", "10.0.0.1:40000", ts, udptl(i)))
		if s == nil || !s.UDPTL || s.Label() != "T38" || s.Format() != "t38" {
			t.Fatalf("UDPTL packet %d not matched: %+v", i, s)
		}
		if s := CheckRTPPacket(mkPacket("10.0.0.1:40000", "10.0.0.2:50000", ts, udptl(i))); s == nil || !s.UDPTL {
			t.Fatalf("reverse UDPTL packet %d not matched", i)
		}
	}
	// Audio RTP on the same ports still goes to the audio stream
	if s := CheckRTPPacket(mkPacket("10.0.0.2:50000", "10.0.0.1:40000", t0.Add(20*time.Second), rtpBytes(0, 2, 160))); s == nil || s.UDPTL {
		t.Fatal("audio RTP went to T.38 stream")
	}
	var t38streams []string
	for _, s := range FindByCallID("c320").Streams {
		if s.UDPTL && s.Count() > 0 {
			t38streams = append(t38streams, fmt.Sprintf("%s->%s:%d", s.Src, s.Dst, s.Count()))
		}
	}
	sort.Strings(t38streams)
	if strings.Join(t38streams, " ") != "10.0.0.1:40000->10.0.0.2:50000:4 10.0.0.2:50000->10.0.0.1:40000:4" {
		t.Fatalf("T.38 streams: %v", t38streams)
	}
}

// Streams starting at the same time made CallGroup.NextStream loop forever
// (the call flow hung with rtp.portmatch on a capture where both RTP
// directions start in the same tick)
func TestNextStreamSameTime(t *testing.T) {
	reset(t)
	call := dmzCall(t, "ctie")
	for i, pair := range [][2]string{{"172.16.0.1:40000", "172.16.0.2:50000"}, {"172.16.0.2:50000", "172.16.0.1:40000"}} {
		s := NewStream(call.Msgs[0].Medias[0], packet.AddressFromString(pair[1]), packet.RTP)
		s.complete(packet.AddressFromString(pair[0]))
		s.AddPacket(mkPacket(pair[0], pair[1], t0.Add(time.Second), rtpBytes(8, uint16(i), 0)))
		call.AddStream(s)
	}
	g := NewCallGroup()
	g.Add(call)
	n := 0
	for s := g.NextStream(nil); s != nil; s = g.NextStream(s) {
		if n++; n > 10 {
			t.Fatal("NextStream loops")
		}
	}
	if n != 2 {
		t.Fatalf("NextStream returned %d streams, want 2", n)
	}
}
