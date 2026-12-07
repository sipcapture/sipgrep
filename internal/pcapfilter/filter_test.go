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

package pcapfilter

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/bpf"
)

func sipPacket(t *testing.T, six bool, frag bool) []byte {
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC: net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}, EthernetType: layers.EthernetTypeIPv4}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5080}
	var ip gopacket.SerializableLayer
	if six {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP,
			SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
		udp.SetNetworkLayerForChecksum(ip6)
		ip = ip6
	} else {
		ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
			SrcIP: net.ParseIP("10.0.0.1").To4(), DstIP: net.ParseIP("10.0.0.2").To4()}
		if frag {
			ip4.FragOffset = 100
		}
		udp.SetNetworkLayerForChecksum(ip4)
		ip = ip4
	}
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		eth, ip, udp, gopacket.Payload("INVITE sip:b@x SIP/2.0\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMatch(t *testing.T) {
	v4, v6, frag := sipPacket(t, false, false), sipPacket(t, true, false), sipPacket(t, false, true)
	for _, c := range []struct {
		expr         string
		v4, v6, frag bool
	}{
		{"", true, true, true},
		{"port 5060", true, true, false},
		{"udp port 5080", true, true, false},
		{"tcp port 5060", false, false, false},
		{"src port 5080", false, false, false},
		{"dst port 5080", true, true, false},
		{"port 1 or 2 or 5080", true, true, false},
		{"portrange 5000-5070", true, true, false},
		{"portrange 5060", true, true, false},
		{"host 10.0.0.1", true, false, true},
		{"src host 10.0.0.2", false, false, false},
		{"host 2001:db8::2", false, true, false},
		{"net 10.0.0.0/24", true, false, true},
		{"net 10.1", false, false, false},
		{"net 2001:db8::/32", false, true, false},
		{"ip", true, false, true},
		{"ip6", false, true, false},
		{"not ip", false, true, false},
		{"udp", true, true, true},
		{"port 5060 or (ip[6:2] & 0x1fff != 0) or (ip6[6] = 44)", true, true, true},
		{"udp[8:4] = 0x494e5649", true, false, false},
		{"len > 1000", false, false, false},
		{"greater 60", true, true, true},
		{"port 9 or port 5060 and host 10.0.0.9", false, false, false},
		{"ether src 00:11:22:33:44:55", true, true, true},
		{"vlan", false, false, false},
		{"ip proto udp", true, false, true},
		{"ip6 proto 17", false, true, false},
	} {
		m, err := NewMatcher(c.expr, Link{kind: kEther, netOff: 14})
		if err != nil {
			t.Errorf("%q: %v", c.expr, err)
			continue
		}
		if got := m.Match(v4); got != c.v4 {
			t.Errorf("%q on IPv4: got %v", c.expr, got)
		}
		if got := m.Match(v6); got != c.v6 {
			t.Errorf("%q on IPv6: got %v", c.expr, got)
		}
		if got := m.Match(frag); got != c.frag {
			t.Errorf("%q on a fragment: got %v", c.expr, got)
		}
	}
}

func TestErrors(t *testing.T) {
	lookupIP = func(host string) ([]net.IP, error) { return nil, fmt.Errorf("not found") }
	defer func() { lookupIP = net.LookupIP }()
	for _, expr := range []string{
		"port", "host", "5060", "10.0.0.1", "INVITE", "port 70000", "port nosuchport", "host nosuchhost",
		"net 10.0.0.1/8", "net 10.0.0.0/33", "ip[1:3] = 1", "(port 5060", "port 5060)", "port 5060 and",
		"tcp[1 = 2", "1 / 0 = 1", "len", "udp host 10.0.0.1", "gateway x", "broadcast", "port 5060 $",
		"vlan 5000", "src", "not",
	} {
		if _, err := Compile(expr, Link{kind: kEther, netOff: 14}); err == nil {
			t.Errorf("%q compiled", expr)
		}
	}
	if _, err := Compile("ether host 00:11:22:33:44:55", KernelCooked()); err == nil {
		t.Error("ether host compiled on a cooked socket")
	}
}

func TestHostNames(t *testing.T) {
	lookupIP = func(host string) ([]net.IP, error) {
		if host == "sip.example.com" {
			return []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("2001:db8::9")}, nil
		}
		return nil, fmt.Errorf("not found")
	}
	defer func() { lookupIP = net.LookupIP }()
	m, err := NewMatcher("host sip.example.com", Link{kind: kEther, netOff: 14})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Match(sipPacket(t, false, false)) || m.Match(sipPacket(t, true, false)) {
		t.Error("host name doesn't match its addresses")
	}
}

// Many alternatives make jumps farther than a conditional jump reaches
func TestLongFilter(t *testing.T) {
	var parts []string
	for i := 0; i < 100; i++ {
		parts = append(parts, fmt.Sprintf("ip host 192.168.0.%d", i+1))
	}
	expr := strings.Join(parts, " or ")
	for _, last := range []string{"10.0.0.1", "10.0.0.99"} {
		e := expr + " or host " + last
		m, err := NewMatcher(e, Link{kind: kEther, netOff: 14})
		if err != nil {
			t.Fatal(err)
		}
		if got := m.Match(sipPacket(t, false, false)); got != (last == "10.0.0.1") {
			t.Errorf("last host %s: got %v", last, got)
		}
		m, err = NewMatcher("not ("+e+")", Link{kind: kEther, netOff: 14})
		if err != nil {
			t.Fatal(err)
		}
		if got := m.Match(sipPacket(t, false, false)); got == (last == "10.0.0.1") {
			t.Errorf("not, last host %s: got %v", last, got)
		}
	}
}

// cookedForVM turns a filter for a SOCK_DGRAM socket into one that runs
// on the same packets with a Linux cooked header in front, so it can be
// checked in user space
func cookedForVM(t *testing.T, prog []bpf.Instruction) []bpf.Instruction {
	out := make([]bpf.Instruction, len(prog))
	for i, in := range prog {
		switch in := in.(type) {
		case bpf.LoadExtension:
			if in.Num != bpf.ExtProto {
				t.Fatalf("unexpected extension %v", in)
			}
			out[i] = bpf.LoadAbsolute{Off: 14, Size: 2}
		case bpf.LoadAbsolute:
			in.Off += 16
			out[i] = in
		case bpf.LoadIndirect:
			in.Off += 16
			out[i] = in
		case bpf.LoadMemShift:
			in.Off += 16
			out[i] = in
		default:
			out[i] = in
		}
	}
	return out
}

func TestKernelCooked(t *testing.T) {
	pkts := corpus(t)
	pkts = append(pkts, mutate(pkts, 5)...)
	for _, expr := range []string{"port 5060", "host 10.0.0.1 or arp", "udp and not net 10.0.0.0/24",
		"(udp port 5060) or (ip[6:2] & 0x1fff != 0) or (ip6[6] = 44)", "tcp[tcpflags] & tcp-syn != 0", "ip6 net 2001:db8::/32"} {
		kprog, err := Compile(expr, KernelCooked())
		if err != nil {
			t.Fatal(err)
		}
		kvm, err := bpf.NewVM(cookedForVM(t, kprog))
		if err != nil {
			t.Fatal(err)
		}
		m, err := NewMatcher(expr, Link{kind: kSLL, netOff: 16})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range pkts {
			sll := toSLL(e)
			if sll == nil {
				continue
			}
			n, _ := kvm.Run(sll)
			if (n > 0) != m.Match(sll) {
				t.Errorf("%q: kernel filter %v, user space %v on % x", expr, n > 0, m.Match(sll), sll)
				break
			}
		}
	}
}

func TestKernelVLAN(t *testing.T) {
	prog, err := Compile("vlan 100 and port 5060", KernelEther())
	if err != nil {
		t.Fatal(err)
	}
	var tag bool
	for _, in := range prog {
		if le, ok := in.(bpf.LoadExtension); ok && le.Num == bpf.ExtVLANTagPresent {
			tag = true
		}
		// the tag was removed by the kernel: offsets don't move
		if la, ok := in.(bpf.LoadAbsolute); ok && la.Off == 16 {
			t.Errorf("offset moved by vlan: %v", prog)
		}
	}
	if !tag {
		t.Errorf("no VLAN tag test: %v", prog)
	}
}
