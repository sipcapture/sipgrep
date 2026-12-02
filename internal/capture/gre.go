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

// GRE (RFC 2784/2890) and ERSPAN decapsulation (sngrep #245): traffic
// mirrored to a remote analyzer by switches and routers (Cisco ERSPAN,
// Linux gretap, cloud traffic mirroring) arrives wrapped in GRE.

// GRE protocol types
const (
	greProtoIPv4     = 0x0800
	greProtoIPv6     = 0x86dd
	greProtoTEB      = 0x6558 // transparent Ethernet bridging (gretap)
	greProtoERSPAN2  = 0x88be // ERSPAN type I and II
	greProtoERSPAN3  = 0x22eb // ERSPAN type III
	greFlagChecksum  = 0x8000
	greFlagRouting   = 0x4000
	greFlagKey       = 0x2000
	greFlagSeq       = 0x1000
	greVersionMask   = 0x0007
	erspan2HeaderLen = 8
	erspan3HeaderLen = 12
	ethHeaderLen     = 14
)

// greInner returns the offset in a GRE packet of the encapsulated IPv4 or
// IPv6 header, or false when the packet carries something else
func greInner(b []byte) (int, bool) {
	if len(b) < 4 {
		return 0, false
	}
	flags := be16(b)
	proto := be16(b[2:])
	if flags&(greFlagRouting|greVersionMask) != 0 {
		// Source routing (deprecated) or enhanced GRE (PPTP)
		return 0, false
	}
	off := 4
	if flags&greFlagChecksum != 0 {
		off += 4
	}
	if flags&greFlagKey != 0 {
		off += 4
	}
	if flags&greFlagSeq != 0 {
		off += 4
	}
	switch proto {
	case greProtoIPv4, greProtoIPv6:
		return off, off < len(b)
	case greProtoTEB:
		return etherInner(b, off)
	case greProtoERSPAN2:
		// Type I has no sequence number and no ERSPAN header
		if flags&greFlagSeq != 0 {
			off += erspan2HeaderLen
		}
		return etherInner(b, off)
	case greProtoERSPAN3:
		if off+erspan3HeaderLen > len(b) {
			return 0, false
		}
		// O flag: an optional platform specific subheader follows
		o := b[off+erspan3HeaderLen-1]&0x01 != 0
		off += erspan3HeaderLen
		if o {
			off += 8
		}
		return etherInner(b, off)
	}
	return 0, false
}

// etherInner skips an Ethernet header (and its VLAN tags) at off and
// returns the offset of the IP header that follows
func etherInner(b []byte, off int) (int, bool) {
	if off+ethHeaderLen > len(b) {
		return 0, false
	}
	off += ethHeaderLen
	et := be16(b[off-2:])
	for et == 0x8100 || et == 0x88a8 || et == 0x9100 {
		if off+4 > len(b) {
			return 0, false
		}
		et = be16(b[off+2:])
		off += 4
	}
	if et != greProtoIPv4 && et != greProtoIPv6 {
		return 0, false
	}
	return off, off < len(b)
}
