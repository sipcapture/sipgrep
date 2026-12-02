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

//go:build windows && (amd64 || 386)

package capture

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/pcap"
)

func npcapReadUntil(t *testing.T, h liveHandle, want string, timeout time.Duration) ([]byte, bool) {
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

// needNpcap skips the test when Npcap is not installed, unless
// SIPGREP_TEST_NPCAP=1 says it must be
func needNpcap(t *testing.T) {
	if err := loadPcap(); err != nil {
		if os.Getenv("SIPGREP_TEST_NPCAP") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
}

// Without Npcap live capture fails with a clear message, and filters of
// capture files are compiled without libpcap
func TestNoNpcap(t *testing.T) {
	if loadPcap() == nil {
		t.Skip("Npcap is installed")
	}
	for _, dev := range []string{"any", "Ethernet"} {
		_, _, err := openLive(dev, 1)
		if err == nil || !strings.Contains(err.Error(), "Npcap is not installed") {
			t.Errorf("%s: %v", dev, err)
		}
	}
	m, err := compileBPF(dltEN10MB, "udp port 5060")
	if err != nil || m == nil {
		t.Fatalf("compileBPF: %v", err)
	}
	if !strings.Contains(Features(), "Npcap not installed") {
		t.Errorf("features: %q", Features())
	}
}

func TestFindDevice(t *testing.T) {
	devs := []npcapDevice{
		{Interface: pcap.Interface{Name: `\Device\NPF_Loopback`, Description: "Adapter for loopback traffic capture", Flags: pcapIfLoopback}, friendly: "loopback"},
		{Interface: pcap.Interface{Name: `\Device\NPF_{0D2B7E3A-1111-2222-3333-444455556666}`, Description: "Intel(R) Ethernet Connection",
			Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.168.1.10")}}}, friendly: "Ethernet"},
		{Interface: pcap.Interface{Name: `\Device\NPF_{AAAAAAAA-1111-2222-3333-444455556666}`, Description: "Wi-Fi adapter"}, friendly: "Wi-Fi"},
	}
	for in, want := range map[string]int{
		"lo": 0, "Loopback": 0, `\device\npf_loopback`: 0, "1": 0,
		"ethernet": 1, "192.168.1.10": 1, "2": 1, "Intel(R) Ethernet Connection": 1,
		"{0d2b7e3a-1111-2222-3333-444455556666}": 1, "0D2B7E3A-1111-2222-3333-444455556666": 1,
		"Wi-Fi": 2, "3": 2,
		"4": -1, "eth0": -1, "10.0.0.1": -1,
	} {
		d := findDevice(devs, in)
		switch {
		case want < 0 && d != nil:
			t.Errorf("%q: found %s", in, d.Name)
		case want >= 0 && (d == nil || d.Name != devs[want].Name):
			t.Errorf("%q: got %v, want %s", in, d, devs[want].Name)
		}
	}
	if l := listDevices(devs); !strings.Contains(l, "2. \\Device\\NPF_{0D2B7E3A") || !strings.Contains(l, "Ethernet (Intel(R) Ethernet Connection) [192.168.1.10]") {
		t.Errorf("list: %s", l)
	}
}

func sendUDP(t *testing.T, port int, payload string) {
	t.Helper()
	c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer c.Close()
		for i := 0; i < 30; i++ {
			c.Write([]byte(payload))
			time.Sleep(30 * time.Millisecond)
		}
	}()
}

// Live capture with Npcap on its loopback adapter, with a filter
func TestNpcapLoopback(t *testing.T) {
	needNpcap(t)
	h, link, err := openLive("loopback", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if link != dltNull && link != dltLoop && link != dltEN10MB {
		t.Errorf("loopback link %d", link)
	}
	if err := h.SetBPFFilter(withFragments("udp port 50610")); err != nil {
		t.Fatal(err)
	}
	tag := fmt.Sprintf("INVITE-npcap-%d", time.Now().UnixNano())
	sendUDP(t, 50611, "filtered-"+tag)
	sendUDP(t, 50610, tag)
	if _, ok := npcapReadUntil(t, h, tag, 5*time.Second); !ok {
		t.Fatal("packet not captured")
	}
	if _, ok := npcapReadUntil(t, h, "filtered-"+tag, 500*time.Millisecond); ok {
		t.Error("filtered packet captured")
	}
}

// "any" merges the adapters into Linux cooked frames
func TestNpcapAny(t *testing.T) {
	needNpcap(t)
	h, link, err := openLive("any", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if link != dltLinuxSLL {
		t.Fatalf("link %d", link)
	}
	if err := h.SetBPFFilter("udp port 50612"); err != nil {
		t.Fatal(err)
	}
	tag := fmt.Sprintf("INVITE-npcap-any-%d", time.Now().UnixNano())
	sendUDP(t, 50612, tag)
	if _, ok := npcapReadUntil(t, h, tag, 5*time.Second); !ok {
		t.Fatal("packet not captured")
	}
}
