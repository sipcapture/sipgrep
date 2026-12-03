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
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestURIUserAndTag(t *testing.T) {
	cases := []struct{ in, user, tag string }{
		{`"Alice" <sip:alice@10.0.0.1>;tag=111`, "alice", "111"},
		{`<sip:+4930123;user=phone@host>`, "+4930123", ""},
		{`sip:bob@example.com;tag=abc;x=y`, "bob", "abc"},
		{`<tel:+15551234;phone-context=x>`, "+15551234", ""},
		{`<sip:example.com>`, "", ""},
		{`<sips:carol:secret@host:5061>;TAG=Z`, "carol", "Z"},
	}
	for _, c := range cases {
		if got := uriUser(c.in); got != c.user {
			t.Errorf("uriUser(%q) = %q, want %q", c.in, got, c.user)
		}
		if got := headerTag(c.in); got != c.tag {
			t.Errorf("headerTag(%q) = %q, want %q", c.in, got, c.tag)
		}
	}
}

func TestJSONWriterFormats(t *testing.T) {
	var nd bytes.Buffer
	w := newJSONWriter(&nd, false)
	w.write(map[string]string{"a": "<sip:x>"})
	w.write(map[string]int{"b": 1})
	w.close()
	if nd.String() != "{\"a\":\"<sip:x>\"}\n{\"b\":1}\n" {
		t.Errorf("ndjson = %q", nd.String())
	}

	var arr bytes.Buffer
	w = newJSONWriter(&arr, true)
	w.write(map[string]int{"a": 1})
	w.write(map[string]int{"b": 2})
	w.close()
	var v []map[string]int
	if err := json.Unmarshal(arr.Bytes(), &v); err != nil || len(v) != 2 {
		t.Errorf("json array %q: %v", arr.String(), err)
	}

	var empty bytes.Buffer
	w = newJSONWriter(&empty, true)
	w.close()
	if strings.TrimSpace(empty.String()) != "[]" {
		t.Errorf("empty array = %q", empty.String())
	}
}

func TestMessageAndDialogJSON(t *testing.T) {
	o := &options{multiline: true, dialogMatch: true, cleanup: true, quiet: 3}
	st := newState(o)
	ts := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	inv := invite("cid@h")
	r := messageJSON(pkt(inv, ts), inv, false)
	if r.Type != "message" || r.Method != "INVITE" || r.RURI != "sip:bob@10.0.0.2" ||
		r.FromUser != "alice" || r.FromTag != "111" || r.ToUser != "bob" ||
		r.Transport != "udp" || r.SrcPort != 5060 || r.TS != "2026-12-03T10:00:00.000000Z" {
		t.Errorf("message record: %+v", r)
	}
	ok := response("cid@h", "200 OK", "222")
	if r := messageJSON(pkt(ok, ts), ok, true); r.Status != 200 || r.Reason != "OK" || r.Request || !r.Context {
		t.Errorf("response record: %+v", r)
	}

	// An answered call that is still open: duration runs to the last message.
	st.process(pkt(inv, ts), inv, ts)
	ring := response("cid@h", "180 Ringing", "222")
	st.process(pkt(ring, ts.Add(time.Second)), ring, ts.Add(time.Second))
	st.process(pkt(ok, ts.Add(3*time.Second)), ok, ts.Add(3*time.Second))
	ack := []byte(strings.Replace(string(inv), "INVITE sip", "ACK sip", 1))
	st.process(pkt(ack, ts.Add(10*time.Second)), ack, ts.Add(10*time.Second))

	d := dialogJSON(st.dialogs["cid@h"])
	if d.Terminated || !d.Connected || d.Reason != "NOT TERMINATED" || d.EndTS != "" {
		t.Errorf("open dialog: %+v", d)
	}
	if d.PDD == nil || *d.PDD != 1 || d.WTA == nil || *d.WTA != 3 || d.Duration == nil || *d.Duration != 7 {
		t.Errorf("open dialog timings: pdd=%v wta=%v dur=%v", d.PDD, d.WTA, d.Duration)
	}

	b := bye("cid@h")
	st.process(pkt(b, ts.Add(20*time.Second)), b, ts.Add(20*time.Second))
	d = dialogJSON(st.dialogs["cid@h"])
	if !d.Terminated || d.Reason != "BYE" || d.Status != 0 || *d.Duration != 17 {
		t.Errorf("closed dialog: %+v dur=%v", d, *d.Duration)
	}
}
