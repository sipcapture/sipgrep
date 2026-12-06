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

// Package packet contains the captured packet and address structures shared
// by capture, SIP and RTP parsers.
package packet

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// Type of a stored packet
type Type int

// Stored packet types
const (
	SIPUDP Type = iota
	SIPTCP
	SIPTLS
	SIPWS
	SIPWSS
	RTP
	RTCP
	SIPSCTP
)

// IP protocol numbers
const (
	ProtoIPIP     = 4
	ProtoTCP      = 6
	ProtoUDP      = 17
	ProtoIPv6     = 41
	ProtoFragment = 44
	ProtoGRE      = 47
	ProtoESP      = 50
	ProtoSCTP     = 132
)

// Address is an IP address and port pair
type Address struct {
	IP   string
	Port uint16
}

// Equals compares address and port
func (a Address) Equals(b Address) bool {
	return a.Port == b.Port && a.IP == b.IP
}

// IPEquals compares only the IP address
func (a Address) IPEquals(b Address) bool {
	return a.IP == b.IP
}

// String returns ip:port representation
func (a Address) String() string {
	if strings.Contains(a.IP, ":") {
		return fmt.Sprintf("[%s]:%d", a.IP, a.Port)
	}
	return fmt.Sprintf("%s:%d", a.IP, a.Port)
}

// AddressFromString parses an ip:port string
func AddressFromString(ipport string) Address {
	var ret Address
	if ipport == "" || len(ipport) > 46+6 {
		return ret
	}
	i := strings.IndexByte(ipport, ':')
	if i <= 0 {
		return ret
	}
	port, err := strconv.ParseUint(ipport[i+1:], 10, 16)
	if err != nil {
		return ret
	}
	ret.IP = ipport[:i]
	ret.Port = uint16(port)
	return ret
}

// CaptureInfo is the per frame capture information (pcap packet header)
type CaptureInfo struct {
	Timestamp time.Time
	CapLen    int
	Len       int
}

// Frame stores a captured frame (as received by the capture device)
type Frame struct {
	Header CaptureInfo
	Data   []byte
}

// Packet is a (possibly reassembled) captured packet
type Packet struct {
	IPVersion uint8
	Proto     uint8
	Type      Type
	Src       Address
	Dst       Address
	IPID      uint32
	IPCapLen  uint32
	IPExpLen  uint32
	TCPSeq    uint32
	Payload   []byte
	Frames    []*Frame
	// LinkType of the frames data (pcap DLT)
	LinkType int
	// Decrypted is true when Payload is the decrypted SRTP/SRTCP packet
	// carried by the frames
	Decrypted bool
}

// New creates a new packet
func New(ipVer, proto uint8, src, dst Address, id uint32) *Packet {
	return &Packet{IPVersion: ipVer, Proto: proto, Src: src, Dst: dst, IPID: id}
}

// Clone returns a copy of the packet with the same frames
func (p *Packet) Clone() *Packet {
	c := New(p.IPVersion, p.Proto, p.Src, p.Dst, p.IPID)
	c.TCPSeq = p.TCPSeq
	c.Type = p.Type
	c.LinkType = p.LinkType
	for _, f := range p.Frames {
		c.AddFrame(f.Header, f.Data)
	}
	return c
}

// ShareFrames returns a copy of the packet that points to the same frames.
// It is used for several messages carried in one frame (SCTP chunks, RTP
// over TCP), so the frame is written once to a dump file.
func (p *Packet) ShareFrames() *Packet {
	c := New(p.IPVersion, p.Proto, p.Src, p.Dst, p.IPID)
	c.TCPSeq = p.TCPSeq
	c.Type = p.Type
	c.LinkType = p.LinkType
	c.Frames = append([]*Frame(nil), p.Frames...)
	return c
}

// AddFrame appends a copy of a frame to the packet
func (p *Packet) AddFrame(h CaptureInfo, data []byte) *Frame {
	d := make([]byte, len(data))
	copy(d, data)
	f := &Frame{Header: h, Data: d}
	p.Frames = append(p.Frames, f)
	return f
}

// FreeFrames releases frame data (keeping headers)
func (p *Packet) FreeFrames() {
	for _, f := range p.Frames {
		f.Data = nil
	}
}

// SetPayload stores the payload. A payload inside the data of one of the
// packet frames (which are copies owned by the packet) is kept as a slice
// of it, any other is copied: most packets are a single frame, and this
// saves a second copy of every message.
func (p *Packet) SetPayload(payload []byte) {
	if payload == nil {
		p.Payload = nil
		return
	}
	for _, f := range p.Frames {
		if within(payload, f.Data) {
			p.Payload = payload[:len(payload):len(payload)]
			return
		}
	}
	p.Payload = append([]byte(nil), payload...)
}

// within tells if b lies inside the memory of buf
func within(b, buf []byte) bool {
	if len(b) == 0 || len(buf) == 0 {
		return false
	}
	start := uintptr(unsafe.Pointer(unsafe.SliceData(buf)))
	p := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	return p >= start && p+uintptr(len(b)) <= start+uintptr(len(buf))
}

// Time returns the timestamp of the first frame of the packet
func (p *Packet) Time() time.Time {
	if p != nil && len(p.Frames) > 0 {
		return p.Frames[0].Header.Timestamp
	}
	return time.Time{}
}

// TransportString returns the transport name of a SIP packet type
func TransportString(t Type) string {
	switch t {
	case SIPUDP:
		return "UDP"
	case SIPTCP:
		return "TCP"
	case SIPTLS:
		return "TLS"
	case SIPWS:
		return "WS"
	case SIPWSS:
		return "WSS"
	case SIPSCTP:
		return "SCTP"
	}
	return ""
}

// captureLock is the global lock protecting the call storage and capture
// state shared between capture goroutines and the user interface.
var captureLock sync.Mutex

// Lock acquires the global capture lock
func Lock() { captureLock.Lock() }

// Unlock releases the global capture lock
func Unlock() { captureLock.Unlock() }

// Estimated bookkeeping of a stored packet besides its bytes: the Packet
// and Frame structures and the slices that hold them
const (
	packetOverhead = int64(unsafe.Sizeof(Packet{}))
	frameOverhead  = int64(unsafe.Sizeof(Frame{})) + 8
)

// MemSize estimates the memory held by the packet: its frames and, when it
// is not a slice of one of them (TCP reassembly, TLS or SRTP decryption),
// its payload.
func (p *Packet) MemSize() int64 {
	n := packetOverhead
	aliased := false
	for _, f := range p.Frames {
		n += frameOverhead + int64(cap(f.Data))
		aliased = aliased || within(p.Payload, f.Data)
	}
	if !aliased {
		n += int64(cap(p.Payload))
	}
	return n
}
