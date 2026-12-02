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

// Package pcapfilter compiles capture filters written in the tcpdump
// (pcap-filter) syntax to classic BPF, without libpcap.
//
// Supported: host, net (a.b.c.d/len, partial "net 10.1", "mask"), port,
// portrange, with src/dst/"src or dst"/"src and dst" and the ip, ip6,
// arp, rarp, tcp, udp, sctp, ether qualifiers; the protocols ip, ip6, arp,
// rarp, tcp, udp, sctp, icmp, icmp6, igmp; "ip proto", "ip6 proto",
// "proto", "ether proto"; ether host/src/dst; vlan [id]; less, greater;
// and, or, not (&&, ||, !) with parentheses, and a following bare value
// that reuses the last qualifiers ("port 5060 or 5061"); relations with
// packet data and arithmetic, as in "ip[6:2] & 0x1fff != 0" or
// "tcp[tcpflags] & (tcp-syn|tcp-fin) != 0".
//
// tcp, udp, sctp, icmp and igmp data (tcp[13]) is IPv4 only, as in
// libpcap. Not supported: gateway, broadcast, multicast, mpls, pppoes,
// geneve, wlan/fddi/tr qualifiers, decnet, iso, atalk and others.
package pcapfilter

import (
	"fmt"

	"golang.org/x/net/bpf"
)

// Snaplen is the value a filter returns for an accepted packet
const Snaplen = 262144

type linkKind int

const (
	kEther     linkKind = iota // Ethernet: ethertype at 12
	kSLL                       // Linux cooked v1: protocol at 14
	kSLL2                      // Linux cooked v2: protocol at 0
	kIPVersion                 // no protocol field: IP version in the network header
	kIPv4                      // only IPv4
	kIPv6                      // only IPv6
	kCooked                    // Linux SOCK_DGRAM socket: network header at 0, protocol in skb
)

// Link tells a filter where the headers are in the packets it runs on
type Link struct {
	kind   linkKind
	netOff uint32
	kernel bool // runs in the Linux kernel, where ancillary loads work
}

// pcap datalink types
const (
	dltNull     = 0
	dltEN10MB   = 1
	dltLinuxSLL = 113
	dltSLL2     = 276
	ltIPv4      = 228
	ltIPv6      = 229
	dltNFLog    = 239
)

// ForDLT returns the Link of packets of pcap datalink type dlt, whose link
// layer header has hdrLen bytes
func ForDLT(dlt, hdrLen int) (Link, error) {
	switch dlt {
	case dltEN10MB:
		return Link{kind: kEther, netOff: 14}, nil
	case dltLinuxSLL:
		return Link{kind: kSLL, netOff: 16}, nil
	case dltSLL2:
		return Link{kind: kSLL2, netOff: 20}, nil
	case ltIPv4:
		return Link{kind: kIPv4}, nil
	case ltIPv6:
		return Link{kind: kIPv6}, nil
	case dltNFLog:
	default:
		if hdrLen >= 0 {
			return Link{kind: kIPVersion, netOff: uint32(hdrLen)}, nil
		}
	}
	return Link{}, fmt.Errorf("capture filters are not supported on link type %d", dlt)
}

// KernelEther is the Link of a Linux packet socket of type SOCK_RAW on an
// Ethernet device. The kernel removes VLAN tags before the filter runs.
func KernelEther() Link { return Link{kind: kEther, netOff: 14, kernel: true} }

// KernelCooked is the Link of a Linux packet socket of type SOCK_DGRAM
func KernelCooked() Link { return Link{kind: kCooked, kernel: true} }

// Compile compiles a filter expression. An empty expression accepts every
// packet.
func Compile(expr string, link Link) ([]bpf.Instruction, error) {
	toks, err := lex(expr)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks, link: link}
	root := node(nTrue)
	if toks[0].kind != tEOF {
		if root, err = p.parseExpr(); err != nil {
			return nil, err
		}
		if t := p.peek(); t.kind != tEOF {
			return nil, fmt.Errorf("syntax error at %s", t)
		}
	}
	return assemble(root, Snaplen)
}

// Matcher runs a compiled filter on packets in user space
type Matcher struct {
	vm *bpf.VM
}

// NewMatcher compiles a filter for packets of the given link. A kernel
// link can't be used.
func NewMatcher(expr string, link Link) (*Matcher, error) {
	if link.kernel {
		return nil, fmt.Errorf("kernel filters can't run in user space")
	}
	prog, err := Compile(expr, link)
	if err != nil {
		return nil, err
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		return nil, err
	}
	return &Matcher{vm: vm}, nil
}

// Match tells if the filter accepts the packet
func (m *Matcher) Match(data []byte) bool {
	n, err := m.vm.Run(data)
	return err == nil && n > 0
}
