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
	"testing"
)

func TestCookedFrame(t *testing.T) {
	ip := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}
	mac := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	eth := append(append(append([]byte{}, mac...), 0x08, 0x00), ip...)
	vlan := append(append(append([]byte{}, mac...), 0x81, 0x00, 0, 100, 0x08, 0x00), ip...)
	null := append([]byte{2, 0, 0, 0}, ip...)
	for name, c := range map[string]struct {
		link   int
		data   []byte
		hatype byte
	}{"ether": {dltEN10MB, eth, 1}, "vlan": {dltEN10MB, vlan, 1}, "null": {dltNull, null, 0x04}} {
		out, wire := cookedFrame(c.link, c.data, len(c.data))
		if out == nil || wire != len(out) || !bytes.Equal(out[16:], ip) || out[14] != 0x08 || out[15] != 0 || out[3] != c.hatype {
			t.Errorf("%s: % x (%d)", name, out, wire)
		}
		if c.link == dltEN10MB && !bytes.Equal(out[6:12], mac[6:12]) {
			t.Errorf("%s: source address % x", name, out[6:12])
		}
	}
	if out, _ := cookedFrame(dltEN10MB, append(mac, 0x88, 0xcc), 14); out == nil || out[14] != 0x88 {
		t.Errorf("non IP ethertype: % x", out)
	}
	if out, _ := cookedFrame(dltNull, []byte{2, 0, 0, 0, 0x10}, 5); out != nil {
		t.Errorf("not IP after the loopback header: % x", out)
	}
}

// libpcap's "any" frames keep the VLAN tag of the parent interface: the
// duplicate filter compares from the IP header on
func TestNetworkOffset(t *testing.T) {
	ip := []byte{0x45, 0, 0, 20}
	sll := append([]byte{0, 0, 0, 1, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0, 0x08, 0x00}, ip...)
	sllTag := append([]byte{0, 0, 0, 1, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0, 0x81, 0x00, 0, 100, 0x08, 0x00}, ip...)
	eth := append(make([]byte, 12), 0x88, 0xa8, 0, 1, 0x81, 0x00, 0, 100, 0x08, 0x00)
	eth = append(eth, ip...)
	for name, c := range map[string]struct {
		raw        []byte
		link, want int
	}{"sll": {sll, dltLinuxSLL, 16}, "sll vlan": {sllTag, dltLinuxSLL, 20}, "qinq": {eth, dltEN10MB, 22}} {
		if got := networkOffset(c.raw, c.link, DatalinkSize(c.link)); got != c.want || !bytes.Equal(c.raw[got:], ip) {
			t.Errorf("%s: %d", name, got)
		}
	}
}
