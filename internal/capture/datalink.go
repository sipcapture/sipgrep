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

package capture

import "encoding/binary"

// Datalink types (pcap DLT_* and file LINKTYPE_* values)
const (
	dltNull      = 0
	dltEN10MB    = 1
	dltIEEE802   = 6
	dltSLIP      = 8
	dltPPP       = 9
	dltFDDI      = 10
	dltRaw       = 12 // DLT_RAW on most platforms
	dltRawAlt    = 14 // DLT_RAW on OpenBSD
	dltSLIPBSDOS = 15
	dltPPPBSDOS  = 16
	dltPPPSerial = 50
	dltPPPEther  = 51
	ltRaw        = 101 // LINKTYPE_RAW (files)
	ltSLIPBSDOS  = 102
	ltPPPBSDOS   = 103
	dltLoop      = 108
	dltENC       = 109
	dltLinuxSLL  = 113
	dltIPNet     = 226
	ltIPv4       = 228
	ltIPv6       = 229
	dltNFLog     = 239
	dltLinuxSLL2 = 276
)

// DatalinkSize returns the link layer header size for a datalink, or -1
// when the datalink is not supported.
func DatalinkSize(link int) int {
	switch link {
	case dltEN10MB:
		return 14
	case dltIEEE802:
		return 22
	case dltLoop, dltNull:
		return 4
	case dltSLIP, dltSLIPBSDOS, ltSLIPBSDOS:
		return 16
	case dltPPP, dltPPPBSDOS, ltPPPBSDOS, dltPPPSerial, dltPPPEther:
		return 4
	case dltRaw, dltRawAlt, ltRaw, ltIPv4, ltIPv6:
		return 0
	case dltFDDI:
		return 21
	case dltENC:
		return 12
	case dltNFLog:
		return 4
	case dltLinuxSLL:
		return 16
	case dltLinuxSLL2:
		return 20
	case dltIPNet:
		return 24
	}
	return -1
}

// pcapLinkType returns the link type of a classic pcap file header (24
// bytes), or -1 when it isn't one. gopacket keeps link types in a uint8, so
// LINKTYPE_LINUX_SLL2 (276) reads as 20 through it: the header is read here.
func pcapLinkType(hdr []byte) int {
	if len(hdr) < 24 {
		return -1
	}
	var order binary.ByteOrder
	switch binary.LittleEndian.Uint32(hdr) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		order = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		order = binary.BigEndian
	default:
		return -1
	}
	// the upper bits hold the FCS length, the link type is the lower 16 bits
	return int(order.Uint32(hdr[20:]) & 0xffff)
}

// untruncLinkType restores a link type that went through gopacket's uint8
// layers.LinkType. 20 is not an assigned link type: it is 276
// (LINKTYPE_LINUX_SLL2) truncated.
func untruncLinkType(link int) int {
	if link == dltLinuxSLL2&0xff {
		return dltLinuxSLL2
	}
	return link
}
