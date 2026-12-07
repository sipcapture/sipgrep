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

package capture

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/gopacket/layers"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// toLink turns an Ethernet frame into a frame of another link type. With
// vlan the frame keeps an 802.1Q tag where the link type can carry one.
func toLink(t *testing.T, eth []byte, link int, vlan bool) []byte {
	t.Helper()
	etype := eth[12:14]
	ip := eth[14:]
	tag := []byte{0x81, 0x00, 0x00, 0x64}
	var hdr []byte
	switch link {
	case dltEN10MB:
		hdr = append([]byte(nil), eth[:12]...)
		if vlan {
			hdr = append(hdr, tag...)
		}
		hdr = append(hdr, etype...)
	case dltLinuxSLL:
		hdr = []byte{0, 0, 0, 1, 0, 6, 0, 1, 2, 3, 4, 5, 0, 0}
		if vlan {
			hdr = append(hdr, tag...)
		}
		hdr = append(hdr, etype...)
	case dltLinuxSLL2:
		// protocol, reserved, ifindex, hatype, pkttype, addrlen, addr
		hdr = []byte{0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 6, 0, 1, 2, 3, 4, 5, 0, 0}
		if vlan {
			hdr[0], hdr[1] = 0x81, 0x00
			hdr = append(hdr, tag[2:]...)
		}
		hdr = append(hdr, etype...)
		if !vlan {
			copy(hdr[0:2], etype)
			hdr = hdr[:20]
		}
	case dltRaw, ltRaw, ltIPv4:
	case dltNull:
		hdr = []byte{2, 0, 0, 0} // AF_INET, host byte order (little endian)
	case dltLoop:
		hdr = []byte{0, 0, 0, 2} // AF_INET, network byte order
	default:
		t.Fatalf("no frame for link type %d", link)
	}
	return append(hdr, ip...)
}

// writeRawPcap writes a classic pcap file without gopacket, whose
// layers.LinkType can't hold link types above 255
func writeRawPcap(t *testing.T, link int, frames []testFrame) string {
	t.Helper()
	var b bytes.Buffer
	if err := writePcapHeader(&b, 65535, link); err != nil {
		t.Fatal(err)
	}
	for _, f := range frames {
		var h [16]byte
		binary.LittleEndian.PutUint32(h[0:], uint32(f.ts.Unix()))
		binary.LittleEndian.PutUint32(h[4:], uint32(f.ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(h[8:], uint32(len(f.data)))
		binary.LittleEndian.PutUint32(h[12:], uint32(len(f.data)))
		b.Write(h[:])
		b.Write(f.data)
	}
	path := filepath.Join(t.TempDir(), fmt.Sprintf("l%d.pcap", link))
	if err := os.WriteFile(path, b.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeRawPcapng writes a pcapng file with one interface per link type;
// frame i goes to interface iface[i]
func writeRawPcapng(t *testing.T, links []int, iface []int, frames []testFrame) string {
	t.Helper()
	le := binary.LittleEndian
	var b bytes.Buffer
	block := func(typ uint32, body []byte) {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		total := uint32(12 + len(body))
		var h [8]byte
		le.PutUint32(h[0:], typ)
		le.PutUint32(h[4:], total)
		b.Write(h[:])
		b.Write(body)
		var tl [4]byte
		le.PutUint32(tl[:], total)
		b.Write(tl[:])
	}
	shb := make([]byte, 16)
	le.PutUint32(shb[0:], 0x1a2b3c4d)
	le.PutUint16(shb[4:], 1)
	le.PutUint64(shb[8:], ^uint64(0))
	block(ngBlockSHB, shb)
	for _, l := range links {
		idb := make([]byte, 8)
		le.PutUint16(idb[0:], uint16(l))
		le.PutUint32(idb[4:], 65535)
		block(ngBlockIDB, idb)
	}
	for i, f := range frames {
		epb := make([]byte, 20)
		le.PutUint32(epb[0:], uint32(iface[i]))
		us := uint64(f.ts.UnixMicro())
		le.PutUint32(epb[4:], uint32(us>>32))
		le.PutUint32(epb[8:], uint32(us))
		le.PutUint32(epb[12:], uint32(len(f.data)))
		le.PutUint32(epb[16:], uint32(len(f.data)))
		block(6, append(epb, f.data...))
	}
	path := filepath.Join(t.TempDir(), "mixed.pcapng")
	if err := os.WriteFile(path, b.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

// sipDialog returns an INVITE and its 200 OK as Ethernet frames
func sipDialog(t *testing.T) []testFrame {
	inv := sipMsg("INVITE sip:b@10.0.0.2 SIP/2.0", "link@x", "1 INVITE", "", "")
	ok := sipMsg("SIP/2.0 200 OK", "link@x", "1 INVITE", "", "")
	return []testFrame{
		{t0, ethIPv4(t, "10.0.0.1", "10.0.0.2", 1, 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(inv)))},
		{t0.Add(1e6), ethIPv4(t, "10.0.0.2", "10.0.0.1", 2, 0, 0, layers.IPProtocolUDP, udpBytes(5060, 5060, []byte(ok)))},
	}
}

// Files of every common link type are read, with and without a capture
// filter. LINKTYPE_LINUX_SLL2 (276, what tcpdump -i any writes since
// libpcap 1.10) failed with "Unable to handle linktype 20" because gopacket
// keeps link types in a uint8.
func TestFileLinkTypes(t *testing.T) {
	links := []struct {
		name string
		link int
		vlan bool
	}{
		{"ethernet", dltEN10MB, false},
		{"ethernet vlan", dltEN10MB, true},
		{"sll", dltLinuxSLL, false},
		{"sll vlan", dltLinuxSLL, true},
		{"sll2", dltLinuxSLL2, false},
		{"sll2 vlan", dltLinuxSLL2, true},
		{"raw 12", dltRaw, false},
		{"raw 101", ltRaw, false},
		{"ipv4 228", ltIPv4, false},
		{"null", dltNull, false},
		{"loop", dltLoop, false},
	}
	for _, tc := range links {
		var frames []testFrame
		for _, f := range sipDialog(t) {
			frames = append(frames, testFrame{f.ts, toLink(t, f.data, tc.link, tc.vlan)})
		}
		file := writeRawPcap(t, tc.link, frames)
		for _, filter := range []string{"", "udp port 5060", "host 10.0.0.1"} {
			if tc.vlan && filter != "" {
				filter = "vlan 100 and " + filter
			}
			t.Run(tc.name+"/"+filter, func(t *testing.T) {
				calls := runFiles(t, filter, file)
				if len(calls) != 1 || calls[0].MsgCount() != 2 {
					t.Fatalf("calls=%d, want 1 call with 2 messages", len(calls))
				}
				if LinkType() != tc.link {
					t.Errorf("link type %d, want %d", LinkType(), tc.link)
				}
			})
		}
	}
}

// pcapng files keep the link type of every interface: SLL2 and Ethernet
// interfaces mixed in one file are both read
func TestPcapngSLL2(t *testing.T) {
	d := sipDialog(t)
	frames := []testFrame{{d[0].ts, toLink(t, d[0].data, dltLinuxSLL2, false)}, d[1]}
	file := writeRawPcapng(t, []int{dltLinuxSLL2, dltEN10MB}, []int{0, 1}, frames)
	calls := runFiles(t, "", file)
	if len(calls) != 1 || calls[0].MsgCount() != 2 {
		t.Fatalf("calls=%d, want 1 call with 2 messages", len(calls))
	}
	if LinkType() != dltLinuxSLL2 {
		t.Errorf("link type %d, want %d", LinkType(), dltLinuxSLL2)
	}
}

// Messages read from an SLL2 file are saved with link type 276 and the
// saved file can be read again
func TestSaveSLL2(t *testing.T) {
	var frames []testFrame
	for _, f := range sipDialog(t) {
		frames = append(frames, testFrame{f.ts, toLink(t, f.data, dltLinuxSLL2, false)})
	}
	calls := runFiles(t, "", writeRawPcap(t, dltLinuxSLL2, frames))
	if len(calls) != 1 {
		t.Fatalf("calls=%d", len(calls))
	}
	out := filepath.Join(t.TempDir(), "out.pcap")
	d, err := OpenDumper(out, LinkType())
	if err != nil {
		t.Fatal(err)
	}
	packet.Lock()
	for _, m := range calls[0].Msgs {
		d.WritePacket(m.Packet)
	}
	packet.Unlock()
	d.Close()
	Close()
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if l := pcapLinkType(b); l != dltLinuxSLL2 {
		t.Fatalf("saved link type %d, want %d", l, dltLinuxSLL2)
	}
	again := runFiles(t, "", out)
	if len(again) != 1 || again[0].MsgCount() != 2 {
		t.Fatalf("saved file: calls=%d", len(again))
	}
}

func TestUntruncLinkType(t *testing.T) {
	if untruncLinkType(20) != dltLinuxSLL2 || untruncLinkType(dltEN10MB) != dltEN10MB {
		t.Error("untruncLinkType")
	}
}
