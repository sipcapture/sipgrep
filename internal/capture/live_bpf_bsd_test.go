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

//go:build (darwin || freebsd || openbsd || netbsd || dragonfly) && (!cgo || nolibpcap)

package capture

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

func bpfReadUntil(t *testing.T, h *bpfHandle, want string, timeout time.Duration) ([]byte, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, ci, err := h.ReadPacketData()
		if isTimeout(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if ci.CaptureLength != len(data) || ci.Timestamp.IsZero() || time.Since(ci.Timestamp) > time.Minute {
			t.Fatalf("bad capture info %+v", ci)
		}
		if bytes.Contains(data, []byte(want)) {
			return data, true
		}
	}
	return nil, false
}

// Live capture on the loopback device with a filter. Needs root or read
// access to /dev/bpf*. SIPGREP_TEST_DEV selects another device, with
// packets sent to SIPGREP_TEST_ADDR.
func TestBPFLoopback(t *testing.T) {
	dev := "lo0"
	h, link, err := openOne(dev, 1)
	if err != nil {
		if strings.Contains(err.Error(), "needs root") {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer h.Close()
	// DLT_NULL on macOS and FreeBSD, DLT_LOOP on OpenBSD
	if link != dltNull && link != dltLoop {
		t.Errorf("%s: link %d", dev, link)
	}
	if err := h.SetBPFFilter(withFragments("udp port 50600")); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", "127.0.0.1:50600")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	other, err := net.Dial("udp", "127.0.0.1:50601")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tag := fmt.Sprintf("INVITE-%s-%d", runtime.GOOS, time.Now().UnixNano())
	go func() {
		for i := 0; i < 20; i++ {
			other.Write([]byte("filtered-" + tag))
			c.Write([]byte(tag))
			time.Sleep(20 * time.Millisecond)
		}
	}()
	data, ok := bpfReadUntil(t, h, tag, 3*time.Second)
	if !ok {
		t.Fatal("packet not captured")
	}
	if len(data) < 5 || data[4]>>4 != 4 {
		t.Errorf("no IPv4 header after the loopback header: % x", data[:8])
	}
	if _, ok := bpfReadUntil(t, h, "filtered-"+tag, 500*time.Millisecond); ok {
		t.Error("filtered packet captured")
	}
	h.Close()
	if _, _, err := h.ReadPacketData(); err != io.EOF {
		t.Errorf("read after close: %v", err)
	}
}

// "any" opens every interface that is up and gives Linux cooked frames
func TestBPFAny(t *testing.T) {
	h, link, err := openLive("any", 1)
	if err != nil {
		if strings.Contains(err.Error(), "needs root") {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer h.Close()
	if link != dltLinuxSLL {
		t.Fatalf("link %d", link)
	}
	if err := h.SetBPFFilter("udp port 50602"); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", "127.0.0.1:50602")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tag := fmt.Sprintf("INVITE-any-%d", time.Now().UnixNano())
	go func() {
		for i := 0; i < 20; i++ {
			c.Write([]byte(tag))
			time.Sleep(20 * time.Millisecond)
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, _, err := h.ReadPacketData()
		if isTimeout(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(tag)) {
			if len(data) < 17 || data[14] != 0x08 || data[15] != 0 || data[16]>>4 != 4 {
				t.Errorf("bad cooked frame % x", data[:20])
			}
			return
		}
	}
	t.Fatal("packet not captured on any")
}
