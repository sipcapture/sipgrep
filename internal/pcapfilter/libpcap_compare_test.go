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

//go:build pcapcompare

// Compares the filters compiled by this package with libpcap's on many
// packets. Needs cgo and libpcap-dev:
//
//	go test -tags pcapcompare ./internal/pcapfilter/
package pcapfilter

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func TestSameAsLibpcap(t *testing.T) {
	ether := corpus(t)
	mutated := mutate(ether, 20)
	type linkCase struct {
		dlt     int
		hdrLen  int
		convert func([]byte) []byte
	}
	links := []linkCase{
		{dltEN10MB, 14, func(b []byte) []byte { return b }},
		{dltLinuxSLL, 16, toSLL},
		// gopacket can't pass DLT_LINUX_SLL2 (276) to libpcap
		{12, 0, toRaw},
	}
	for _, expr := range compareFilters {
		for _, lc := range links {
			lp, err := pcap.NewBPF(layers.LinkType(lc.dlt), Snaplen, expr)
			if err != nil {
				t.Logf("libpcap can't compile %q on %d: %v", expr, lc.dlt, err)
				continue
			}
			link, _ := ForDLT(lc.dlt, lc.hdrLen)
			m, err := NewMatcher(expr, link)
			if err != nil {
				t.Errorf("can't compile %q on %d: %v", expr, lc.dlt, err)
				continue
			}
			bad := 0
			for i, pkts := range [][][]byte{ether, mutated} {
				for _, e := range pkts {
					data := lc.convert(e)
					if data == nil {
						continue
					}
					ci := gopacket.CaptureInfo{CaptureLength: len(data), Length: len(data)}
					want := lp.Matches(ci, data)
					if got := m.Match(data); got != want {
						if bad++; bad <= 3 {
							t.Errorf("%q on link %d (mutated %v): got %v, libpcap %v for % x", expr, lc.dlt, i == 1, got, want, data)
						}
					}
				}
			}
		}
	}
}

var compareFilters = []string{
	"", "ip", "ip6", "arp", "rarp", "tcp", "udp", "sctp", "icmp", "icmp6", "igmp",
	"port 5060", "udp port 5060", "tcp port 5060", "sctp port 5060", "src port 5060", "dst port 5060",
	"port 5060 or 5061", "port 5060 or port 5080", "portrange 5060-5070", "tcp portrange 10000-20000",
	"src or dst port 5060", "src and dst port 5060", "udp src port 5060 and dst port 5080",
	"host 10.0.0.1", "src host 10.0.0.1", "dst host 10.0.0.2", "host 10.0.0.1 and host 10.0.0.2",
	"host 10.0.0.1 or 10.0.0.2", "ip host 10.0.0.1", "arp host 10.0.0.1", "host 2001:db8::1",
	"src host 2001:db8::2", "ip6 dst host 2001:db8::1",
	"net 10.0.0.0/8", "net 10", "net 192.168.1.0/24", "src net 10.0.0.0/24", "net 10.0.0.0 mask 255.255.255.0",
	"net 2001:db8::/32", "dst net 2001:db8::/64", "ip6 net 2001:db8::/48",
	"not port 5060", "!tcp", "port 5060 and not host 10.0.0.1", "(port 5060 or port 5061) and udp",
	"port 5060 || port 5061 && host 10.0.0.2", "udp and (src host 10.0.0.1 or dst host 10.0.0.1)",
	"ip proto 47", "ip proto gre", "ip6 proto 17", "proto 6", "ip proto \\udp", "ether proto 0x86dd", "ether proto arp",
	"ether host 00:11:22:33:44:55", "ether src 00:11:22:33:44:55", "ether dst 66:77:88:99:aa:bb",
	"less 100", "greater 200", "len > 1000", "len <= 60",
	"ip[6:2] & 0x1fff != 0", "ip6[6] = 44", "(port 5060) or (ip[6:2] & 0x1fff != 0) or (ip6[6] = 44)",
	"(udp port 5060) or (ip[6:2] & 0x1fff != 0) or (ip6[6] = 44)",
	"tcp[tcpflags] & tcp-syn != 0", "tcp[13] & (tcp-syn|tcp-fin) != 0", "tcp[tcpflags] == tcp-ack",
	"udp[0:2] = 5060", "udp[2:2] > 1024", "icmp[icmptype] = icmp-echo", "icmp6[icmp6type] = icmp6-echo",
	"ip[0] & 0xf > 5", "ip[2:2] - ((ip[0]&0xf)<<2) > 100", "ip[9] = 17 and udp[8] = 0x49",
	"ip[2:2] / 4 * 4 = ip[2:2]", "ip[8] >= 64", "ip[ip[0] & 0x3] = 0x45", "tcp[(tcp[12] >> 4) * 4] = 0x49",
	"udp[8:4] = 0x494e5649", "1 = 1", "2 > 3 or ip", "-1 = 0xffffffff", "ip[16] ^ 10 = 0",
	"vlan", "vlan 100", "vlan and port 5060", "vlan 100 and host 10.0.0.1", "port 5060 or (vlan and port 5060)",
	"src port sip", "port sip-tls", "tcp dst portrange 5060-5061 and not src net 10.0.0.0/16",
	"not (host 10.0.0.1 or host 10.0.0.2)", "not not udp", "host 10.0.0.1 and not 10.0.0.2",
	"host 10.0.0.1 or 10.0.0.2 and port 5060", "not host 10.0.0.1 and port 5060", "tcp or udp", "icmp or arp",
	"net 10.0.0.0/8 and not net 10.0.1.0/24", "ip6 and udp port 5060", "src net 2001:db8::/32 or dst port 80",
	"udp port 5060 and not src host 10.0.0.1 or tcp", "port 5060 and (ip[8] < 100 or ip6)",
}

