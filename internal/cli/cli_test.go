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

package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

func invite(callid string) []byte {
	return []byte("INVITE sip:bob@10.0.0.2 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKabc;rport\r\n" +
		"From: Alice <sip:alice@10.0.0.1>;tag=111\r\n" +
		"To: Bob <sip:bob@10.0.0.2>\r\n" +
		"Call-ID: " + callid + "\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"User-Agent: testUA\r\n" +
		"Content-Length: 0\r\n\r\n")
}

func response(callid, status, totag string) []byte {
	to := "To: Bob <sip:bob@10.0.0.2>"
	if totag != "" {
		to += ";tag=" + totag
	}
	return []byte("SIP/2.0 " + status + "\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKabc\r\n" +
		"From: Alice <sip:alice@10.0.0.1>;tag=111\r\n" +
		to + "\r\n" +
		"Call-ID: " + callid + "\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Content-Length: 0\r\n\r\n")
}

func bye(callid string) []byte {
	return []byte("BYE sip:bob@10.0.0.2 SIP/2.0\r\n" +
		"From: Alice <sip:alice@10.0.0.1>;tag=111\r\n" +
		"To: Bob <sip:bob@10.0.0.2>;tag=222\r\n" +
		"Call-ID: " + callid + "\r\n" +
		"CSeq: 2 BYE\r\n" +
		"Content-Length: 0\r\n\r\n")
}

func TestParseSIP(t *testing.T) {
	p := parseSIP(invite("call-1@host"))
	if !p.isRequest || p.method != "INVITE" {
		t.Fatalf("request parse: %+v", p)
	}
	if p.callID != "call-1@host" {
		t.Errorf("callid = %q", p.callID)
	}
	if p.cseqNum != 1 || p.cseqMethod != "INVITE" {
		t.Errorf("cseq = %d %q", p.cseqNum, p.cseqMethod)
	}
	if p.ua != "testUA" {
		t.Errorf("ua = %q", p.ua)
	}
	r := parseSIP(response("c", "200 OK", "222"))
	if r.isRequest || r.reply != 200 || r.cseqMethod != "INVITE" || !r.hasToTag {
		t.Fatalf("response parse: %+v", r)
	}
}

func TestMessageLen(t *testing.T) {
	two := append(append([]byte{}, invite("a@h")...), invite("b@h")...)
	n := messageLen(two)
	if n != len(invite("a@h")) {
		t.Fatalf("messageLen = %d, want %d", n, len(invite("a@h")))
	}
	// A body longer than what is present falls back to the whole buffer.
	body := []byte("INVITE sip:x SIP/2.0\r\nContent-Length: 500\r\n\r\nshort")
	if messageLen(body) != len(body) {
		t.Errorf("short body: got %d", messageLen(body))
	}
}

func TestMatcher(t *testing.T) {
	cases := []struct {
		name string
		o    options
		msg  []byte
		want bool
	}{
		{"no expr matches all", options{multiline: true}, invite("c"), true},
		{"expr hit", options{multiline: true, matchExpr: "INVITE"}, invite("c"), true},
		{"expr miss", options{multiline: true, matchExpr: "REGISTER"}, invite("c"), false},
		{"invert hit->miss", options{multiline: true, matchExpr: "INVITE", invert: true}, invite("c"), false},
		{"invert miss->hit", options{multiline: true, matchExpr: "REGISTER", invert: true}, invite("c"), true},
		{"case insensitive", options{multiline: true, matchExpr: "invite", ignoreCase: true}, invite("c"), true},
		{"from filter hit", options{fromFilter: "alice"}, invite("c"), true},
		{"from filter miss", options{fromFilter: "carol"}, invite("c"), false},
		{"to filter hit", options{toFilter: "bob"}, invite("c"), true},
		{"word match hit", options{multiline: true, matchExpr: "INVITE", wordMatch: true}, invite("c"), true},
	}
	for _, c := range cases {
		m, err := newMatcher(&c.o)
		if err != nil {
			t.Fatalf("%s: newMatcher: %v", c.name, err)
		}
		if got := m.match(c.msg); got != c.want {
			t.Errorf("%s: match = %v, want %v", c.name, got, c.want)
		}
	}
}

func newState(o *options) *state {
	m, _ := newMatcher(o)
	return &state{
		o:         o,
		m:         m,
		dialogs:   map[string]*dialog{},
		statTable: map[string]*statRow{},
		start:     time.Now(),
	}
}

func pkt(payload []byte, ts time.Time) *packet.Packet {
	p := packet.New(4, packet.ProtoUDP,
		packet.Address{IP: "10.0.0.1", Port: 5060},
		packet.Address{IP: "10.0.0.2", Port: 5060}, 0)
	p.Type = packet.SIPUDP
	p.AddFrame(packet.CaptureInfo{Timestamp: ts}, payload)
	p.SetPayload(payload)
	return p
}

func TestDialogFollow(t *testing.T) {
	o := &options{multiline: true, dialogMatch: true, cleanup: true, quiet: 3}
	st := newState(o)
	ts := time.Unix(1700000000, 0)

	// With no match expression every dialog message is followed.
	if pr, ab := st.process(pkt(invite("cid@h"), ts), invite("cid@h"), ts); !pr || ab {
		t.Fatalf("invite: print=%v abort=%v", pr, ab)
	}
	if st.dialogs["cid@h"] == nil {
		t.Fatal("dialog not created")
	}
	ts2 := ts.Add(time.Second)
	if pr, _ := st.process(pkt(response("cid@h", "200 OK", "222"), ts2), response("cid@h", "200 OK", "222"), ts2); !pr {
		t.Fatal("200 should print as known dialog")
	}
	if st.dialogs["cid@h"].cdrConn != ts2.Unix() {
		t.Errorf("cdrConn not set: %+v", st.dialogs["cid@h"])
	}
	ts3 := ts.Add(2 * time.Second)
	st.process(pkt(bye("cid@h"), ts3), bye("cid@h"), ts3)
	if st.dialogs["cid@h"].term != termBye {
		t.Errorf("bye term = %d", st.dialogs["cid@h"].term)
	}
}

func TestMatchExpressionStartsDialogThenFollows(t *testing.T) {
	o := &options{multiline: true, dialogMatch: true, cleanup: true, quiet: 3, matchExpr: "INVITE"}
	st := newState(o)
	ts := time.Unix(1700000000, 0)
	// A non-matching, unknown-dialog message is skipped (abort).
	reg := []byte("REGISTER sip:x SIP/2.0\r\nCall-ID: other@h\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\n")
	if pr, ab := st.process(pkt(reg, ts), reg, ts); pr || !ab {
		t.Fatalf("register: print=%v abort=%v", pr, ab)
	}
	// INVITE matches and starts the dialog.
	st.process(pkt(invite("cid@h"), ts), invite("cid@h"), ts)
	if st.dialogs["cid@h"] == nil {
		t.Fatal("dialog not created by matching INVITE")
	}
	// The 200 for that dialog does not match "INVITE" in the start line, but
	// is still printed because its Call-ID is a known dialog.
	resp := response("cid@h", "200 OK", "222")
	if pr, _ := st.process(pkt(resp, ts), resp, ts); !pr {
		t.Error("known-dialog response should print even when it doesn't match")
	}
}

func TestParseCond(t *testing.T) {
	if typ, v, ok := parseCond("duration:30"); !ok || typ != condDuration || v != 30 {
		t.Errorf("duration: %d %d %v", typ, v, ok)
	}
	if typ, v, ok := parseCond("filesize:1024"); !ok || typ != condFilesize || v != 1024 {
		t.Errorf("filesize: %d %d %v", typ, v, ok)
	}
	if _, _, ok := parseCond("bogus:1"); ok {
		t.Error("bogus should fail")
	}
}

func TestRotatedName(t *testing.T) {
	ts := time.Date(2026, 12, 3, 9, 28, 29, 0, time.UTC)
	got := rotatedName("dump.pcap", 1, ts)
	want := "dump_000001_20261203092829.pcap"
	if got != want {
		t.Errorf("rotatedName = %q, want %q", got, want)
	}
	if got := rotatedName("dump", 2, ts); !strings.HasSuffix(got, ".pcap") || !strings.Contains(got, "_000002_") {
		t.Errorf("no-ext rotatedName = %q", got)
	}
}
