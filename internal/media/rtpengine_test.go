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

package media

import "testing"

func TestParseQuery(t *testing.T) {
	// "result": "ok", two tags with one RTP and one RTCP stream each
	stream := func(addr string, port, pkts int, flags string) string {
		return "d8:endpointd7:address" + bs(addr) + "4:porti" + itoa(port) + "ee" +
			"5:flagsl" + flags + "e" +
			"5:statsd5:bytesi" + itoa(pkts*172) + "e6:errorsi0e7:packetsi" + itoa(pkts) + "eee"
	}
	tag := func(addr string, port, pkts int) string {
		return "d6:mediasld7:streamsl" + stream(addr, port, pkts, "3:RTP10:kernelized") +
			stream(addr, port+1, 3, "4:RTCP") + "eeee"
	}
	buf := "d6:result2:ok4:tagsd" + "4:tagB" + tag("10.0.0.2", 5000, 20) + "4:tagA" + tag("10.0.0.1", 4000, 10) + "ee"
	var call RTPengineCall
	if err := ParseQuery([]byte(buf), &call); err != nil {
		t.Fatal(err)
	}
	if len(call.Legs) != 2 {
		t.Fatalf("%d legs", len(call.Legs))
	}
	a := call.Legs[0]
	if a.Tag != "tagA" || a.Address != "10.0.0.1" || a.Port != 4000 || a.Packets != 10 || a.Bytes != 1720 || !a.Kernelized {
		t.Errorf("leg A %+v", a)
	}
	if b := call.Legs[1]; b.Tag != "tagB" || b.Packets != 20 {
		t.Errorf("leg B %+v", b)
	}
}

func TestParseQueryErrors(t *testing.T) {
	for _, buf := range []string{"", "d6:result5:errore", "d6:result2:oke", "i12", "d3:abc", "l" + "l"} {
		var call RTPengineCall
		if ParseQuery([]byte(buf), &call) == nil {
			t.Errorf("%q accepted", buf)
		}
	}
	// deep nesting must not overflow the stack
	deep := ""
	for i := 0; i < 100000; i++ {
		deep += "l"
	}
	var call RTPengineCall
	if ParseQuery([]byte(deep), &call) == nil {
		t.Error("deep nesting accepted")
	}
}

func bs(s string) string { return itoa(len(s)) + ":" + s }

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for ; i > 0; i /= 10 {
		s = string(rune('0'+i%10)) + s
	}
	return s
}
