// sipgrep - SIP messages flow viewer
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package sip

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// checkMem verifies that the list memory is the sum of its calls
func checkMem(t *testing.T) {
	t.Helper()
	var sum int64
	for _, c := range Calls() {
		sum += c.MemSize()
	}
	if sum != MemUsage() {
		t.Fatalf("memory accounting drift: calls %d, list %d", sum, MemUsage())
	}
}

func finishedCall(t *testing.T, ts time.Time, callid string) {
	t.Helper()
	a, b := "10.0.0.1:5060", "10.0.0.2:5060"
	feed(t, ts, sipMsg{a, b, "INVITE sip:bob@example.com SIP/2.0", callid, "1 INVITE", nil, sdp("10.0.0.1", "m=audio 4000 RTP/AVP 8")})
	feed(t, ts, sipMsg{b, a, "SIP/2.0 200 OK", callid, "1 INVITE", nil, sdp("10.0.0.2", "m=audio 5000 RTP/AVP 8")})
	feed(t, ts, sipMsg{a, b, "ACK sip:bob@example.com SIP/2.0", callid, "1 ACK", nil, ""})
	feed(t, ts, sipMsg{a, b, "BYE sip:bob@example.com SIP/2.0", callid, "2 BYE", nil, ""})
	feed(t, ts, sipMsg{b, a, "SIP/2.0 200 OK", callid, "2 BYE", nil, ""})
}

func activeCall(t *testing.T, ts time.Time, callid string) {
	t.Helper()
	a, b := "10.0.0.3:5060", "10.0.0.4:5060"
	feed(t, ts, sipMsg{a, b, "INVITE sip:bob@example.com SIP/2.0", callid, "1 INVITE", nil, sdp("10.0.0.3", "m=audio 4000 RTP/AVP 8")})
	feed(t, ts, sipMsg{b, a, "SIP/2.0 200 OK", callid, "1 INVITE", nil, sdp("10.0.0.4", "m=audio 5000 RTP/AVP 8")})
	feed(t, ts, sipMsg{a, b, "ACK sip:bob@example.com SIP/2.0", callid, "1 ACK", nil, ""})
}

func callIDs() []string {
	var ids []string
	for _, c := range Calls() {
		ids = append(ids, c.CallID)
	}
	return ids
}

func TestPacketMemSize(t *testing.T) {
	data := make([]byte, 1000)
	p := packet.New(4, packet.ProtoUDP, packet.Address{}, packet.Address{}, 0)
	f := p.AddFrame(packet.CaptureInfo{}, data)
	p.SetPayload(f.Data[42:])
	aliased := p.MemSize()
	p.Payload = append([]byte(nil), f.Data[42:]...)
	copied := p.MemSize()
	if aliased < 1000 || copied-aliased < 900 {
		t.Fatalf("payload slice of a frame must not be counted twice: aliased %d, copied %d", aliased, copied)
	}
}

func TestMemLimitAccounting(t *testing.T) {
	reset(t)
	SetMemLimit(0)
	if MemUsage() != 0 {
		t.Fatal("empty list has memory")
	}
	finishedCall(t, t0, "m1")
	one := MemUsage()
	if one < 5*500 {
		t.Fatalf("five messages account only %d bytes", one)
	}
	finishedCall(t, t0, "m2")
	checkMem(t)
	if MemUsage() != 2*one {
		t.Fatalf("two equal calls: %d, want %d", MemUsage(), 2*one)
	}
	// Removed transactions free their memory
	c := FindByCallID("m2")
	before := c.MemSize()
	if !c.trimTransactions(2) && c.MemSize() != before {
		t.Fatal("memory changed without trimming")
	}
	checkMem(t)
	Rotate()
	checkMem(t)
	if FindByCallID("m1") != nil || MemUsage() != c.MemSize() {
		t.Fatalf("rotate did not free the call memory: %d", MemUsage())
	}
	Clear()
	if MemUsage() != 0 {
		t.Fatalf("Clear left %d bytes", MemUsage())
	}
	// A call removed from the list does not count its new packets
	c.AddRTPPacket(mkPacket("10.0.0.1:4000", "10.0.0.2:5000", t0, rtpBytes(8, 1, 0)))
	if MemUsage() != 0 {
		t.Fatal("packets of a removed call accounted")
	}
}

// Old finished calls are removed before active ones, locked calls and the
// call being updated never
func TestMemLimitEviction(t *testing.T) {
	reset(t)
	t.Cleanup(func() { SetMemLimit(0) })
	finishedCall(t, t0, "probe")
	per := MemUsage()
	reset(t)

	SetMemLimit(per*6 + per/2)
	activeCall(t, t0, "a1") // oldest, but still in a call
	finishedCall(t, t0, "f1")
	finishedCall(t, t0, "f2")
	FindByCallID("f1").Locked = true
	finishedCall(t, t0, "f3")
	finishedCall(t, t0, "f4")
	finishedCall(t, t0, "f5")
	if MemEvicted() != 0 || Count() != 6 {
		t.Fatalf("under the limit: %d evicted, %d calls %v", MemEvicted(), Count(), callIDs())
	}
	// The 7th call passes the limit: f2, the oldest unlocked finished
	// call, is removed, which is enough to go under 90% of the limit
	finishedCall(t, t0, "f6")
	checkMem(t)
	if MemUsage() > per*6+per/2 {
		t.Fatalf("memory %d over limit %d", MemUsage(), per*6+per/2)
	}
	for _, id := range []string{"a1", "f1", "f3", "f4", "f5", "f6"} {
		if FindByCallID(id) == nil {
			t.Fatalf("%s removed, calls %v", id, callIDs())
		}
	}
	for _, id := range []string{"f2"} {
		if FindByCallID(id) != nil {
			t.Fatalf("%s kept, calls %v", id, callIDs())
		}
	}
	if MemEvicted() != 1 || len(ActiveCalls()) == 0 || ActiveCalls()[0].CallID != "a1" {
		t.Fatalf("evicted %d, active %d", MemEvicted(), len(ActiveCalls()))
	}
	// Messages of an evicted dialog start a new call
	feed(t, t0, sipMsg{"10.0.0.1:5060", "10.0.0.2:5060", "OPTIONS sip:bob@example.com SIP/2.0", "f2", "3 OPTIONS", nil, ""})
	if c := FindByCallID("f2"); c == nil || c.MsgCount() != 1 {
		t.Fatal("evicted Call-ID not stored again")
	}
	checkMem(t)
}

// Captured RTP counts against the limit too
func TestMemLimitRTP(t *testing.T) {
	reset(t)
	t.Cleanup(func() { SetMemLimit(0) })
	for i := 0; i < 3; i++ {
		finishedCall(t, t0, fmt.Sprint("r", i))
	}
	SetMemLimit(MemUsage() + 50*1024)
	c := FindByCallID("r2")
	for i := 0; i < 1000 && FindByCallID("r0") != nil; i++ {
		c.AddRTPPacket(mkPacket("10.0.0.1:4000", "10.0.0.2:5000", t0, rtpBytes(8, uint16(i), uint32(i*160))))
	}
	checkMem(t)
	if FindByCallID("r0") != nil || FindByCallID("r2") == nil {
		t.Fatalf("RTP did not evict the oldest call: %v", callIDs())
	}
}

// The estimate follows the real Go heap of stored calls (packets with the
// payload inside the frame, as the capture stores them, and RTP)
func TestMemLimitHeapEstimate(t *testing.T) {
	Init(100000, false, false)
	t.Cleanup(func() { reset(t) })
	store := func(m sipMsg) *packet.Packet {
		raw := append(make([]byte, 42), m.bytes()...)
		p := packet.New(4, packet.ProtoUDP, packet.AddressFromString(m.src), packet.AddressFromString(m.dst), 0)
		f := p.AddFrame(packet.CaptureInfo{Timestamp: t0}, raw)
		p.SetPayload(f.Data[42:])
		return p
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 3000; i++ {
		id := fmt.Sprint("h", i)
		a, b := "10.0.0.1:5060", "10.0.0.2:5060"
		for _, m := range []sipMsg{
			{a, b, "INVITE sip:bob@example.com SIP/2.0", id, "1 INVITE", nil, sdp("10.0.0.1", "m=audio 4000 RTP/AVP 8")},
			{b, a, "SIP/2.0 200 OK", id, "1 INVITE", nil, sdp("10.0.0.2", "m=audio 5000 RTP/AVP 8")},
			{a, b, "ACK sip:bob@example.com SIP/2.0", id, "1 ACK", nil, ""},
			{a, b, "BYE sip:bob@example.com SIP/2.0", id, "2 BYE", nil, ""},
			{b, a, "SIP/2.0 200 OK", id, "2 BYE", nil, ""},
		} {
			CheckPacket(store(m))
		}
		c := FindByCallID(id)
		for j := 0; j < 10; j++ {
			p := packet.New(4, packet.ProtoUDP, packet.AddressFromString("10.0.0.1:4000"), packet.AddressFromString("10.0.0.2:5000"), 0)
			f := p.AddFrame(packet.CaptureInfo{Timestamp: t0}, append(make([]byte, 42), rtpBytes(8, uint16(j), 0)...))
			p.SetPayload(f.Data[42:])
			c.AddRTPPacket(p)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	heap := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	ratio := float64(MemUsage()) / float64(heap)
	t.Logf("heap %d KB, estimate %d KB (%.2f)", heap>>10, MemUsage()>>10, ratio)
	if ratio < 0.7 || ratio > 1.4 {
		t.Fatalf("estimate %d is far from the heap %d", MemUsage(), heap)
	}
}
