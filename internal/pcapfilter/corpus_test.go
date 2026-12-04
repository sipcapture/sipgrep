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
	"math/rand"
	"net"
	"os"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// corpus returns Ethernet packets of many kinds
func corpus(t *testing.T) [][]byte {
	var out [][]byte
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	ser := func(ls ...gopacket.SerializableLayer) {
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
			t.Fatal(err)
		}
		out = append(out, append([]byte(nil), buf.Bytes()...))
	}
	macA := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	macB := []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}
	v4 := []string{"10.0.0.1", "10.0.0.2", "10.0.1.5", "192.168.1.10", "172.16.0.1"}
	v6 := []string{"2001:db8::1", "2001:db8::2", "2001:db8:0:1::5", "fe80::1"}
	ports := []uint16{5060, 5061, 5080, 15000, 80, 1025}
	payload := gopacket.Payload([]byte("INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP x\r\n\r\n"))
	r := rand.New(rand.NewSource(1))
	pick4 := func() []byte { return parseIP(v4[r.Intn(len(v4))]) }
	pick6 := func() []byte { return parseIP(v6[r.Intn(len(v6))]) }
	port := func() uint16 { return ports[r.Intn(len(ports))] }
	for _, vlan := range []bool{false, true} {
		for i := 0; i < 60; i++ {
			eth := &layers.Ethernet{SrcMAC: macA, DstMAC: macB}
			if r.Intn(2) == 0 {
				eth.SrcMAC, eth.DstMAC = macB, macA
			}
			var ls []gopacket.SerializableLayer
			ls = append(ls, eth)
			var netType layers.EthernetType
			six := r.Intn(2) == 0
			if six {
				netType = layers.EthernetTypeIPv6
			} else {
				netType = layers.EthernetTypeIPv4
			}
			if vlan {
				eth.EthernetType = layers.EthernetTypeDot1Q
				id := uint16(100)
				if r.Intn(2) == 0 {
					id = 200
				}
				ls = append(ls, &layers.Dot1Q{VLANIdentifier: id, Type: netType})
			} else {
				eth.EthernetType = netType
			}
			var proto layers.IPProtocol
			var tl []gopacket.SerializableLayer
			switch r.Intn(5) {
			case 0, 1:
				proto = layers.IPProtocolUDP
				tl = []gopacket.SerializableLayer{&layers.UDP{SrcPort: layers.UDPPort(port()), DstPort: layers.UDPPort(port())}, payload}
			case 2:
				proto = layers.IPProtocolTCP
				tcp := &layers.TCP{SrcPort: layers.TCPPort(port()), DstPort: layers.TCPPort(port()), DataOffset: 5,
					SYN: r.Intn(2) == 0, ACK: r.Intn(2) == 0, FIN: r.Intn(4) == 0}
				tl = []gopacket.SerializableLayer{tcp, payload}
			case 3:
				proto = layers.IPProtocolSCTP
				tl = []gopacket.SerializableLayer{&layers.SCTP{SrcPort: layers.SCTPPort(port()), DstPort: layers.SCTPPort(port())}, payload}
			case 4:
				if six {
					proto = layers.IPProtocolICMPv6
					tl = []gopacket.SerializableLayer{&layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(128, 0)}, payload}
				} else {
					proto = layers.IPProtocolICMPv4
					tl = []gopacket.SerializableLayer{&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(uint8(r.Intn(2)*8), 0)}, payload}
				}
			}
			if six {
				ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: pick6(), DstIP: pick6(), NextHeader: proto}
				if r.Intn(5) == 0 {
					// fragment header
					ip.NextHeader = layers.IPProtocolIPv6Fragment
					ls = append(ls, ip, gopacket.Payload(append([]byte{byte(proto), 0, 0, 1, 0, 0, 0, 1}, make([]byte, 16)...)))
					ser(ls...)
					continue
				}
				if pc, ok := tl[0].(*layers.ICMPv6); ok {
					pc.SetNetworkLayerForChecksum(ip)
				}
				if tc, ok := tl[0].(*layers.TCP); ok {
					tc.SetNetworkLayerForChecksum(ip)
				}
				if uc, ok := tl[0].(*layers.UDP); ok {
					uc.SetNetworkLayerForChecksum(ip)
				}
				ls = append(ls, ip)
			} else {
				ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: pick4(), DstIP: pick4(), Protocol: proto}
				if r.Intn(3) == 0 {
					ip.Options = []layers.IPv4Option{{OptionType: 1}, {OptionType: 1}, {OptionType: 1}, {OptionType: 0}}
				}
				if r.Intn(5) == 0 {
					ip.Flags = layers.IPv4MoreFragments
					if r.Intn(2) == 0 {
						ip.FragOffset = 185
					}
				}
				if tc, ok := tl[0].(*layers.TCP); ok {
					tc.SetNetworkLayerForChecksum(ip)
				}
				if uc, ok := tl[0].(*layers.UDP); ok {
					uc.SetNetworkLayerForChecksum(ip)
				}
				ls = append(ls, ip)
			}
			ls = append(ls, tl...)
			ser(ls...)
		}
	}
	for _, op := range []uint16{1, 2} {
		ser(&layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeARP},
			&layers.ARP{AddrType: 1, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: op,
				SourceHwAddress: macA, SourceProtAddress: parseIP("10.0.0.1"), DstHwAddress: macB, DstProtAddress: parseIP("10.0.0.2")})
	}
	// all Ethernet packets of the test captures
	for _, name := range []string{"aaa", "esp", "ipip", "ipv6frag", "rtp", "tcp", "tls", "vlan", "ws"} {
		f, err := os.Open("../../testdata/" + name + ".pcap")
		if err != nil {
			t.Fatal(err)
		}
		r, err := pcapgo.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		if r.LinkType() == layers.LinkTypeEthernet {
			for {
				data, _, err := r.ReadPacketData()
				if err != nil {
					break
				}
				out = append(out, data)
			}
		}
		f.Close()
	}
	return out
}

func parseIP(s string) []byte {
	ip := net.ParseIP(s)
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

// mutate returns copies of the packets with some random bytes changed
func mutate(pkts [][]byte, n int) [][]byte {
	r := rand.New(rand.NewSource(2))
	var out [][]byte
	for _, p := range pkts {
		for i := 0; i < n; i++ {
			c := append([]byte(nil), p...)
			for j := 0; j < 1+r.Intn(3); j++ {
				k := r.Intn(len(c))
				// mostly in the headers
				if r.Intn(4) != 0 && len(c) > 80 {
					k = r.Intn(80)
				}
				c[k] = byte(r.Intn(256))
			}
			out = append(out, c)
		}
	}
	return out
}

// toSLL turns an Ethernet frame into a Linux cooked one
func toSLL(e []byte) []byte {
	if len(e) < 14 {
		return nil
	}
	h := []byte{0, 0, 0, 1, 0, 6, e[6], e[7], e[8], e[9], e[10], e[11], 0, 0, e[12], e[13]}
	return append(h, e[14:]...)
}

func toSLL2(e []byte) []byte {
	if len(e) < 14 {
		return nil
	}
	h := []byte{e[12], e[13], 0, 0, 0, 0, 0, 2, 0, 1, 0, 6, e[6], e[7], e[8], e[9], e[10], e[11], 0, 0}
	return append(h, e[14:]...)
}

func toRaw(e []byte) []byte {
	if len(e) < 14 || (e[12] != 0x08 || e[13] != 0x00) && (e[12] != 0x86 || e[13] != 0xdd) {
		return nil
	}
	return e[14:]
}
