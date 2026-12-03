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

//go:build linux && !libpcap

package capture

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRingLayout(t *testing.T) {
	for _, buf := range []int{defaultBufferBytes, minBufferBytes, 64 << 20, bufferBytes(4096)} {
		bs, n, fs := ringLayout(buf)
		if bs%4096 != 0 || fs%16 != 0 || fs > bs || n < 2 || bs*n > buf && n > 2 {
			t.Errorf("buffer %d: block %d x %d, frame %d", buf, bs, n, fs)
		}
		if buf >= 2*1024*1024 && fs < MaximumSnaplen {
			t.Errorf("buffer %d: frame %d smaller than the snaplen", buf, fs)
		}
	}
}

// readUntil reads packets until one holds want, or the timeout
func readUntil(t *testing.T, h *afHandle, want string, timeout time.Duration) ([]byte, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, ci, err := h.ReadPacketData()
		if isTimeout(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if ci.CaptureLength != len(data) || ci.Timestamp.IsZero() {
			t.Fatalf("bad capture info %+v", ci)
		}
		if bytes.Contains(data, []byte(want)) {
			return data, true
		}
	}
	return nil, false
}

// Live capture on the loopback device, and on "any", with a filter.
// Needs root or CAP_NET_RAW.
func TestAFPacketLoopback(t *testing.T) {
	for _, dev := range []string{"lo", "any"} {
		h, link, err := openLive(dev, 1)
		if err != nil {
			if strings.Contains(err.Error(), "CAP_NET_RAW") || strings.Contains(err.Error(), "no such") {
				t.Skip(err)
			}
			t.Fatal(err)
		}
		wantLink := dltEN10MB
		if dev == "any" {
			wantLink = dltLinuxSLL
		}
		if link != wantLink {
			t.Errorf("%s: link %d", dev, link)
		}
		if err := h.SetBPFFilter(withFragments("udp port 50600")); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("udp", "127.0.0.1:50600")
		if err != nil {
			t.Fatal(err)
		}
		other, err := net.Dial("udp", "127.0.0.1:50601")
		if err != nil {
			t.Fatal(err)
		}
		tag := fmt.Sprintf("INVITE-%s-%d", dev, time.Now().UnixNano())
		go func() {
			for i := 0; i < 20; i++ {
				other.Write([]byte("filtered-" + tag))
				c.Write([]byte(tag))
				time.Sleep(20 * time.Millisecond)
			}
		}()
		data, ok := readUntil(t, h, tag, 3*time.Second)
		if !ok {
			t.Fatalf("%s: packet not captured", dev)
		}
		if dev == "any" && (len(data) < 16 || data[14] != 0x08 || data[15] != 0x00) {
			t.Errorf("any: bad cooked header % x", data[:16])
		}
		if _, ok := readUntil(t, h, "filtered-"+tag, 500*time.Millisecond); ok {
			t.Errorf("%s: filtered packet captured", dev)
		}
		// the kernel counted at least the packets we read
		if recv, drop, ok := h.captureStats(); !ok || recv == 0 || drop > recv {
			t.Errorf("%s: kernel stats recv %d drop %d ok %v", dev, recv, drop, ok)
		}
		c.Close()
		other.Close()
		h.Close()
		if _, _, err := h.ReadPacketData(); err != io.EOF {
			t.Errorf("read after close: %v", err)
		}
	}
}
