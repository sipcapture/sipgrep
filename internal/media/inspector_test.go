// sipgrep - SIP messages flow viewer
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package media

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

func rtpPacket(port uint16, ssrc uint32, seq uint16, ts time.Time) *packet.Packet {
	p := packet.New(4, packet.ProtoUDP, packet.Address{IP: "10.0.0.1", Port: port}, packet.Address{IP: "10.0.0.2", Port: 4000}, 0)
	p.AddFrame(packet.CaptureInfo{Timestamp: ts}, nil)
	b := make([]byte, 12+160)
	b[0], b[1] = 0x80, 0
	binary.BigEndian.PutUint16(b[2:], seq)
	binary.BigEndian.PutUint32(b[8:], ssrc)
	p.SetPayload(b)
	return p
}

// Flows are found by address and SSRC, and the least recently seen one is
// replaced when the table is full
func TestFlowsTable(t *testing.T) {
	SetEnabled(true)
	defer SetEnabled(false)
	Reset()
	defer Reset()
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < MaxFlows; i++ {
		if !Ingest(rtpPacket(uint16(10000+i), uint32(i), 1, t0.Add(time.Duration(i)*time.Millisecond))) {
			t.Fatal("RTP packet not ingested")
		}
	}
	// a second packet of every flow but the first
	for i := 1; i < MaxFlows; i++ {
		Ingest(rtpPacket(uint16(10000+i), uint32(i), 2, t0.Add(10*time.Second)))
	}
	Ingest(rtpPacket(9999, 99999, 1, t0.Add(11*time.Second)))
	if FlowCount() != MaxFlows {
		t.Fatalf("%d flows, want %d", FlowCount(), MaxFlows)
	}
	seen := map[uint32]uint64{}
	for _, f := range Snapshot() {
		seen[f.SSRC] = f.Packets
	}
	if _, ok := seen[0]; ok {
		t.Error("least recently seen flow not replaced")
	}
	if seen[99999] != 1 || seen[1] != 2 || seen[MaxFlows-1] != 2 {
		t.Errorf("wrong packet counts: new %d, flow 1 %d, last %d", seen[99999], seen[1], seen[MaxFlows-1])
	}
}
