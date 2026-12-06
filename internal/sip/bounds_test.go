// sipgrep - SIP messages flow viewer
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package sip

import (
	"testing"

	"github.com/sipcapture/sipgrep/internal/packet"
)

func TestParsedIntegersDoNotWrap(t *testing.T) {
	if got := formatClockRate("opus/48000/2"); got != 48000 {
		t.Fatalf("clock rate %d", got)
	}
	if got := formatClockRate("x/4294967296"); got != 0 {
		t.Fatalf("clock rate wrapped to %d", got)
	}

	ml, ok := parseMediaLine("m=audio 40000 RTP/AVP 96")
	if !ok || ml.port != 40000 || ml.fmtCode != 96 {
		t.Fatalf("media line %+v ok=%v", ml, ok)
	}
	if _, ok := parseMediaLine("m=audio 40000 RTP/AVP 4294967296"); ok {
		t.Fatal("payload type above 2^32-1 was accepted")
	}
	if _, ok := parseMediaLine("m=audio 65536 RTP/AVP 0"); ok {
		t.Fatal("port above 65535 was accepted")
	}

	reset(t)
	msg := &Msg{}
	calls.getMsgReqResp(msg, "INVITE sip:a SIP/2.0\r\nCSeq: 4294967295 INVITE\r\n")
	if msg.CSeq != 4294967295 {
		t.Fatalf("max CSeq %d", msg.CSeq)
	}
	msg = &Msg{}
	calls.getMsgReqResp(msg, "INVITE sip:a SIP/2.0\r\nCSeq: 4294967296 INVITE\r\n")
	if msg.CSeq != 0 {
		t.Fatalf("CSeq wrapped to %d", msg.CSeq)
	}

	msg = &Msg{Call: &Call{}, Packet: mkPacket("10.0.0.1:5060", "10.0.0.2:5060", t0, nil)}
	calls.parseMsgMedia(msg, "m=audio 40000 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\na=rtcp:50001\r\n")
	if len(msg.Medias) != 1 || msg.Medias[0].Format(96) != "opus/48000/2" {
		t.Fatalf("rtpmap: %+v", msg.Medias)
	}
	var rtcp *Stream
	for _, s := range msg.Call.Streams {
		if s.Type == packet.RTCP {
			rtcp = s
		}
	}
	if rtcp == nil || rtcp.Dst.Port != 50001 {
		t.Fatalf("rtcp port %+v", rtcp)
	}

	msg = &Msg{Call: &Call{}, Packet: mkPacket("10.0.0.1:5060", "10.0.0.2:5060", t0, nil)}
	calls.parseMsgMedia(msg, "m=audio 40000 RTP/AVP 0\r\na=rtcp:65536\r\na=rtpmap:4294967296 opus/48000\r\n")
	for _, s := range msg.Call.Streams {
		if s.Type == packet.RTCP && s.Dst.Port != 40001 {
			t.Fatalf("wrapped rtcp port %d", s.Dst.Port)
		}
	}
	if len(msg.Medias) != 1 || len(msg.Medias[0].Formats) != 0 {
		t.Fatalf("oversized rtpmap stored: %+v", msg.Medias[0].Formats)
	}
}
