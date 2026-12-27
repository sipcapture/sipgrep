package capture

import (
	"testing"
	"time"

	"github.com/google/gopacket/layers"
)

// A segment exactly 2^31 bytes away from the expected one is neither before
// nor after it: it must not crash the reassembly
func TestTCPReassemblyHalfSequenceSpace(t *testing.T) {
	m := []byte(sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "half@x", "1 INVITE", "", ""))
	const seq = uint32(1000)
	next := seq + 100
	frame := func(i int, seq uint32, data []byte) testFrame {
		return testFrame{t0.Add(time.Duration(i) * time.Millisecond),
			ethIPv4(t, "10.0.0.1", "10.0.0.2", uint16(i), 0, 0, layers.IPProtocolTCP, tcpBytes(40000, 5060, seq, data))}
	}
	for name, frames := range map[string][]testFrame{
		// tcpAppend
		"segment": {frame(0, seq, m[:100]), frame(1, next+1<<31, []byte("AAAA")), frame(2, next, m[100:])},
		// tcpDrain: held for a gap, then 2^31 away of a new message
		"held": {frame(0, seq, m[:100]), frame(1, next+1000, []byte("AAAA")), frame(2, next, m[100:]),
			frame(3, next+1000-1<<31-50, m[:50])},
	} {
		calls := runFiles(t, "", writePcap(t, frames))
		if len(calls) != 1 || calls[0].Msgs[0].Payload() != string(m) {
			t.Errorf("%s: message not reassembled (%d calls)", name, len(calls))
		}
	}
}
