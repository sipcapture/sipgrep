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

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sipcapture/sipgrep/internal/metrics"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
)

// HEP/EEP constants
const (
	eepTCPMaxClients = 64
	hepCtrlLen       = 6
	hepChunkLen      = 6
	afInet           = 2
	afInet6          = 10
)

// HEPv3 chunk types
const (
	chunkInvalid       = 0
	chunkFamily        = 1
	chunkProto         = 2
	chunkSrcIP4        = 3
	chunkDstIP4        = 4
	chunkSrcIP6        = 5
	chunkDstIP6        = 6
	chunkSrcPort       = 7
	chunkDstPort       = 8
	chunkTsSec         = 9
	chunkTsUsec        = 10
	chunkProtoType     = 11
	chunkCaptID        = 12
	chunkKeepTm        = 13
	chunkAuthKey       = 14
	chunkPayload       = 15
	chunkCorrelationID = 17
)

var eep struct {
	// client
	version  int
	host     string
	port     string
	password string
	captID   uint32
	tcp      bool
	sending  atomic.Bool
	// conn is nil while a lost TCP connection is dialed again
	conn      net.Conn
	sendLock  sync.Mutex
	redialing bool
	closed    bool
	// server
	srvVersion  int
	srvHost     string
	srvPort     string
	srvPassword string
	srvTCP      bool
	udpConn     net.PacketConn
	listener    net.Listener
}

// EEPInit initializes HEP sending and listening using current settings
func EEPInit() error {
	if setting.Enabled(setting.EEPSend) {
		eep.version = setting.IntValue(setting.EEPSendVer)
		eep.host = setting.Value(setting.EEPSendAddr)
		eep.port = setting.Value(setting.EEPSendPort)
		eep.password = setting.Value(setting.EEPSendPass)
		id, err := parseCaptID(setting.Value(setting.EEPSendID), eep.version)
		if err != nil {
			return err
		}
		eep.captID = id
		eep.tcp = setting.HasValue(setting.EEPSendProto, "tcp")
		if eep.tcp && eep.version != 3 {
			return errors.New("EEP client: TCP send requires HEP version 3")
		}
		network := "udp"
		if eep.tcp {
			network = "tcp"
		}
		conn, err := net.DialTimeout(network, net.JoinHostPort(eep.host, eep.port), 5*time.Second)
		if err != nil {
			return fmt.Errorf("Sender socket connection failed: %v", err)
		}
		eep.sendLock.Lock()
		eep.conn, eep.closed = conn, false
		eep.sending.Store(true)
		eep.sendLock.Unlock()
	}
	if setting.Enabled(setting.EEPListen) {
		eep.srvVersion = setting.IntValue(setting.EEPListenVer)
		eep.srvHost = setting.Value(setting.EEPListenAddr)
		eep.srvPort = setting.Value(setting.EEPListenPort)
		eep.srvPassword = setting.Value(setting.EEPListenPass)
		eep.srvTCP = setting.HasValue(setting.EEPListenProto, "tcp")
		if eep.srvTCP && eep.srvVersion != 3 {
			return errors.New("EEP server: TCP listen requires HEP version 3")
		}
		addr := net.JoinHostPort(eep.srvHost, eep.srvPort)
		var err error
		if eep.srvTCP {
			eep.listener, err = net.Listen("tcp", addr)
		} else {
			eep.udpConn, err = net.ListenPacket("udp", addr)
		}
		if err != nil {
			return fmt.Errorf("Error binding address: %v", err)
		}
		s := newSource()
		s.isPcap = false
		s.link = dltEN10MB
		s.linkHL = DatalinkSize(dltEN10MB)
		s.run = eepServe
		addSource(s)
	}
	return nil
}

func eepDeinit() {
	eep.sendLock.Lock()
	if eep.conn != nil {
		eep.conn.Close()
		eep.conn = nil
	}
	eep.closed = true
	eep.sending.Store(false)
	eep.sendLock.Unlock()
	if eep.udpConn != nil {
		eep.udpConn.Close()
	}
	if eep.listener != nil {
		eep.listener.Close()
	}
}

// EEPSendPort returns the HEP send port ("" when disabled)
func EEPSendPort() string {
	if !eep.sending.Load() {
		return ""
	}
	return eep.port
}

// EEPListenPort returns the HEP listen port ("" when disabled)
func EEPListenPort() string {
	if eep.udpConn == nil && eep.listener == nil {
		return ""
	}
	return eep.srvPort
}

func eepParsePacket(pkt *packet.Packet) {
	if hepDuplicate(pkt) {
		return
	}
	packet.Lock()
	if packetHandler != nil {
		// the cli grep mode takes over parsing, as for captured packets
		packetHandler(pkt)
	} else if parse(pkt) {
		dumpPacket(pkt)
	}
	packet.Unlock()
}

func eepServe(s *Source) {
	if eep.srvTCP {
		eepTCPLoop()
		return
	}
	buf := make([]byte, MaxCaptureLen)
	for {
		n, _, err := eep.udpConn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		mHEPPackets.Inc()
		mHEPBytes.Add(uint64(n))
		var pkt *packet.Packet
		switch eep.srvVersion {
		case 2:
			pkt = eepReceiveV2(buf[:n])
		case 3:
			pkt = eepReceiveV3(buf[:n])
		}
		if pkt != nil {
			eepParsePacket(pkt)
		} else {
			metrics.HEPInvalid.Inc()
		}
	}
}

func eepTCPLoop() {
	sem := make(chan struct{}, eepTCPMaxClients)
	for {
		conn, err := eep.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer func() { c.Close(); <-sem }()
			eepTCPClient(c)
		}(conn)
	}
}

func eepTCPClient(c net.Conn) {
	// A HEP packet is at most 64 KB (16 bits length)
	buf := make([]byte, 2*0x10000)
	n := 0
	for {
		r, err := c.Read(buf[n:])
		n += r
		// parse the complete packets, then move the rest to the start
		pos := 0
		for n-pos >= hepCtrlLen {
			p := buf[pos:n]
			if string(p[:4]) != "HEP3" {
				metrics.HEPInvalid.Inc()
				return
			}
			l := int(binary.BigEndian.Uint16(p[4:]))
			if l < hepCtrlLen {
				metrics.HEPInvalid.Inc()
				return
			}
			if len(p) < l {
				break
			}
			mHEPPackets.Inc()
			mHEPBytes.Add(uint64(l))
			if pkt := eepReceiveV3(p[:l]); pkt != nil {
				eepParsePacket(pkt)
			} else {
				metrics.HEPInvalid.Inc()
			}
			pos += l
		}
		n = copy(buf, buf[pos:n])
		if err != nil {
			return
		}
	}
}

// buildFrame builds a fake Ethernet/IP/UDP frame for a HEP payload
func buildFrame(ts time.Time, payload []byte, src, dst packet.Address) (packet.CaptureInfo, []byte) {
	frame := append(ethHeader(src, dst), buildIP(packet.ProtoUDP, 0, payload, src, dst)...)
	return packet.CaptureInfo{Timestamp: ts, CapLen: len(frame), Len: len(frame)}, frame
}

func isIPv6Pair(src, dst packet.Address) bool {
	sip, dip := net.ParseIP(src.IP), net.ParseIP(dst.IP)
	return (sip != nil && sip.To4() == nil) || (dip != nil && dip.To4() == nil)
}

// ethHeader returns a fake Ethernet header for an IP packet between the
// given addresses
func ethHeader(src, dst packet.Address) []byte {
	eth := []byte{0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x08, 0x00}
	if isIPv6Pair(src, dst) {
		eth[12], eth[13] = 0x86, 0xdd
	}
	return eth
}

// buildIP builds an IPv4 or IPv6 packet with an UDP or TCP (PSH ACK,
// given sequence number) header and the payload
func buildIP(proto uint8, seq uint32, payload []byte, src, dst packet.Address) []byte {
	sip, dip := net.ParseIP(src.IP), net.ParseIP(dst.IP)
	var l4 []byte
	if proto == packet.ProtoTCP {
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint16(l4, src.Port)
		binary.BigEndian.PutUint16(l4[2:], dst.Port)
		binary.BigEndian.PutUint32(l4[4:], seq)
		l4[12] = 5 << 4
		l4[13] = 0x18 // PSH ACK
		binary.BigEndian.PutUint16(l4[14:], 65535)
	} else {
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4, src.Port)
		binary.BigEndian.PutUint16(l4[2:], dst.Port)
		binary.BigEndian.PutUint16(l4[4:], uint16(8+len(payload)))
	}
	var ip []byte
	if isIPv6Pair(src, dst) {
		ip = make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)+len(payload)))
		ip[6] = proto
		ip[7] = 128
		copy(ip[8:24], sip.To16())
		copy(ip[24:40], dip.To16())
	} else {
		ip = make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)+len(payload)))
		ip[8] = 128
		ip[9] = proto
		if sip != nil {
			copy(ip[12:16], sip.To4())
		}
		if dip != nil {
			copy(ip[16:20], dip.To4())
		}
	}
	return append(append(ip, l4...), payload...)
}

func eepReceiveV2(b []byte) *packet.Packet {
	if len(b) < 8 || b[0] != 2 {
		return nil
	}
	family, proto := b[2], b[3]
	var src, dst packet.Address
	pos := 8
	switch family {
	case afInet:
		if len(b) < pos+8 {
			return nil
		}
		src.IP = net.IP(b[pos : pos+4]).String()
		dst.IP = net.IP(b[pos+4 : pos+8]).String()
		pos += 8
	case afInet6:
		if len(b) < pos+32 {
			return nil
		}
		src.IP = net.IP(b[pos : pos+16]).String()
		dst.IP = net.IP(b[pos+16 : pos+32]).String()
		pos += 32
	default:
		return nil
	}
	src.Port = binary.BigEndian.Uint16(b[4:])
	dst.Port = binary.BigEndian.Uint16(b[6:])
	// struct hep_timehdr { u32 sec; u32 usec; u16 captid } (host order, padded to 12)
	if len(b) < pos+12 {
		return nil
	}
	sec := binary.LittleEndian.Uint32(b[pos:])
	usec := binary.LittleEndian.Uint32(b[pos+4:])
	pos += 12
	payload := b[pos:]
	ts := time.Unix(int64(sec), int64(usec)*1000)
	hdr, frame := buildFrame(ts, payload, src, dst)
	ver := uint8(4)
	if family == afInet6 {
		ver = 6
	}
	pkt := packet.New(ver, proto, src, dst, 0)
	pkt.LinkType = dltEN10MB
	pkt.Type = packet.SIPUDP
	setHEPPayload(pkt, hdr, frame, payload)
	return pkt
}

func chunkMinLen(t int) int {
	switch t {
	case chunkFamily, chunkProto, chunkProtoType:
		return hepChunkLen + 1
	case chunkSrcPort, chunkDstPort:
		return hepChunkLen + 2
	case chunkTsSec, chunkTsUsec, chunkCaptID:
		return hepChunkLen + 4
	case chunkSrcIP4, chunkDstIP4:
		return hepChunkLen + 4
	case chunkSrcIP6, chunkDstIP6:
		return hepChunkLen + 16
	}
	return hepChunkLen
}

// eepReceiveV3 parses a HEPv3 packet
func eepReceiveV3(b []byte) *packet.Packet {
	if len(b) < hepCtrlLen || len(b) > MaxCaptureLen {
		return nil
	}
	if string(b[:4]) != "HEP3" {
		return nil
	}
	total := int(binary.BigEndian.Uint16(b[4:]))
	if total >= MaxCaptureLen || total > len(b) {
		return nil
	}
	var (
		family, proto uint8
		src, dst      packet.Address
		sec, usec     uint32
		password      string
		payload       []byte
		hasPayload    bool
	)
	pos := hepCtrlLen
	for pos+hepChunkLen <= total {
		vendor := binary.BigEndian.Uint16(b[pos:])
		typ := int(binary.BigEndian.Uint16(b[pos+2:]))
		clen := int(binary.BigEndian.Uint16(b[pos+4:]))
		if clen < hepChunkLen || pos+clen > total {
			return nil
		}
		if vendor != 0 {
			pos += clen
			continue
		}
		if clen < chunkMinLen(typ) {
			return nil
		}
		data := b[pos+hepChunkLen : pos+clen]
		switch typ {
		case chunkInvalid:
			return nil
		case chunkFamily:
			family = data[0]
		case chunkProto:
			proto = data[0]
		case chunkSrcIP4:
			src.IP = net.IP(data[:4]).String()
		case chunkDstIP4:
			dst.IP = net.IP(data[:4]).String()
		case chunkSrcIP6:
			src.IP = net.IP(data[:16]).String()
		case chunkDstIP6:
			dst.IP = net.IP(data[:16]).String()
		case chunkSrcPort:
			src.Port = binary.BigEndian.Uint16(data)
		case chunkDstPort:
			dst.Port = binary.BigEndian.Uint16(data)
		case chunkTsSec:
			sec = binary.BigEndian.Uint32(data)
		case chunkTsUsec:
			usec = binary.BigEndian.Uint32(data)
		case chunkAuthKey:
			password = string(data)
		case chunkPayload:
			payload = data
			hasPayload = true
		}
		pos += clen
	}
	if eep.srvPassword != "" && subtle.ConstantTimeCompare([]byte(password), []byte(eep.srvPassword)) != 1 {
		return nil
	}
	if !hasPayload {
		payload = nil
	}
	ts := time.Unix(int64(sec), int64(usec)*1000)
	hdr, frame := buildFrame(ts, payload, src, dst)
	ver := uint8(6)
	if family == afInet {
		ver = 4
	}
	pkt := packet.New(ver, proto, src, dst, 0)
	pkt.LinkType = dltEN10MB
	pkt.Type = packet.SIPUDP
	setHEPPayload(pkt, hdr, frame, payload)
	return pkt
}

// setHEPPayload adds the frame built for a HEP packet and sets the payload
// as the end of the packet's copy of it, so it is stored once
func setHEPPayload(pkt *packet.Packet, hdr packet.CaptureInfo, frame, payload []byte) {
	f := pkt.AddFrame(hdr, frame)
	if n := len(f.Data) - len(payload); n >= 0 && bytes.Equal(f.Data[n:], payload) {
		pkt.SetPayload(f.Data[n:])
		return
	}
	pkt.SetPayload(payload)
}

const (
	// eepWriteTimeout bounds the send of a HEP packet over TCP: the
	// capture waits for it
	eepWriteTimeout = 2 * time.Second
)

// eepRedialDelay is the time between attempts to connect again to the HEP
// server after the TCP connection is lost
var eepRedialDelay = 5 * time.Second

func eepSendBytes(b []byte) error {
	eep.sendLock.Lock()
	defer eep.sendLock.Unlock()
	c := eep.conn
	if c == nil {
		return errors.New("not connected")
	}
	if eep.tcp {
		_ = c.SetWriteDeadline(time.Now().Add(eepWriteTimeout))
	}
	_, err := c.Write(b)
	if err != nil && eep.tcp {
		// The stream may hold part of the packet: start a new connection
		c.Close()
		eep.conn = nil
		eepRedial()
	}
	return err
}

// eepRedial connects again to the HEP server in the background. Packets
// are not sent meanwhile. Called with sendLock held.
func eepRedial() {
	if eep.redialing || eep.closed {
		return
	}
	eep.redialing = true
	addr := net.JoinHostPort(eep.host, eep.port)
	go func() {
		for {
			time.Sleep(eepRedialDelay)
			eep.sendLock.Lock()
			closed := eep.closed
			eep.sendLock.Unlock()
			var c net.Conn
			var err error
			if !closed {
				c, err = net.DialTimeout("tcp", addr, eepRedialDelay)
			}
			eep.sendLock.Lock()
			switch {
			case eep.closed:
				if c != nil {
					c.Close()
				}
			case err != nil:
				eep.sendLock.Unlock()
				continue
			default:
				eep.conn = c
			}
			eep.redialing = false
			eep.sendLock.Unlock()
			return
		}
	}()
}

func ipBytes(ip string, v6 bool) []byte {
	p := net.ParseIP(ip)
	if v6 {
		if p == nil {
			return make([]byte, 16)
		}
		return p.To16()
	}
	if p == nil || p.To4() == nil {
		return make([]byte, 4)
	}
	return p.To4()
}

func eepSend(pkt *packet.Packet) {
	if pkt.Type == packet.RTP || !eep.sending.Load() {
		return
	}
	switch eep.version {
	case 2:
		id := eep.captID
		if id > math.MaxUint16 {
			return
		}
		_ = eepSendBytes(EncodeHEPv2(pkt, uint16(id)))
	case 3:
		if b := EncodeHEPv3(pkt, eep.captID, eep.password); b != nil {
			_ = eepSendBytes(b)
		}
	}
}

// parseCaptID reads the HEP capture id. HEPv2 stores it in 16 bits and
// HEPv3 in 32; a value that does not fit is rejected instead of wrapped.
func parseCaptID(s string, version int) (uint32, error) {
	s = strings.TrimSpace(s)
	if version == 2 {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return 0, errors.New("EEP client: HEPv2 capture id must be an integer between 0 and 65535")
		}
		return uint32(n), nil
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, errors.New("EEP client: capture id must be an integer between 0 and 4294967295")
	}
	return uint32(n), nil
}

// EncodeHEPv2 encodes a packet as HEPv2
func EncodeHEPv2(pkt *packet.Packet, captID uint16) []byte {
	v6 := pkt.IPVersion == 6
	iplen := 8
	family := byte(afInet)
	if v6 {
		iplen = 32
		family = afInet6
	}
	b := make([]byte, 0, 8+iplen+12+len(pkt.Payload))
	b = append(b, 2, byte(8+iplen), family, pkt.Proto)
	b = binary.BigEndian.AppendUint16(b, pkt.Src.Port)
	b = binary.BigEndian.AppendUint16(b, pkt.Dst.Port)
	b = append(b, ipBytes(pkt.Src.IP, v6)...)
	b = append(b, ipBytes(pkt.Dst.IP, v6)...)
	t := pkt.Time()
	b = binary.LittleEndian.AppendUint32(b, uint32(t.Unix()))
	b = binary.LittleEndian.AppendUint32(b, uint32(t.Nanosecond()/1000))
	b = binary.LittleEndian.AppendUint16(b, captID)
	b = append(b, 0, 0)
	return append(b, pkt.Payload...)
}

func appendChunk(b []byte, typ uint16, data []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(hepChunkLen+len(data)))
	return append(b, data...)
}

// EncodeHEPv3 encodes a packet as HEPv3 (nil if too large)
func EncodeHEPv3(pkt *packet.Packet, captID uint32, password string) []byte {
	v6 := pkt.IPVersion == 6
	b := make([]byte, 0, 128+len(pkt.Payload))
	b = append(b, 'H', 'E', 'P', '3', 0, 0)
	family := byte(afInet)
	if v6 {
		family = afInet6
	}
	be16b := func(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
	be32b := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	b = appendChunk(b, chunkFamily, []byte{family})
	b = appendChunk(b, chunkProto, []byte{pkt.Proto})
	if v6 {
		b = appendChunk(b, chunkSrcIP6, ipBytes(pkt.Src.IP, true))
		b = appendChunk(b, chunkDstIP6, ipBytes(pkt.Dst.IP, true))
	} else {
		b = appendChunk(b, chunkSrcIP4, ipBytes(pkt.Src.IP, false))
		b = appendChunk(b, chunkDstIP4, ipBytes(pkt.Dst.IP, false))
	}
	b = appendChunk(b, chunkSrcPort, be16b(pkt.Src.Port))
	b = appendChunk(b, chunkDstPort, be16b(pkt.Dst.Port))
	t := pkt.Time()
	b = appendChunk(b, chunkTsSec, be32b(uint32(t.Unix())))
	b = appendChunk(b, chunkTsUsec, be32b(uint32(t.Nanosecond()/1000)))
	b = appendChunk(b, chunkProtoType, []byte{1})
	b = appendChunk(b, chunkCaptID, be32b(captID))
	if password != "" {
		b = appendChunk(b, chunkAuthKey, []byte(password))
	}
	if len(pkt.Payload)+hepChunkLen > 0xffff {
		return nil
	}
	b = appendChunk(b, chunkPayload, pkt.Payload)
	if len(b) > 0xffff {
		return nil
	}
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	return b
}

func parseEEPURL(url string) (proto, addr, port string, ok bool) {
	// [proto]:host:port  (host may be [ipv6])
	i := strings.IndexByte(url, ':')
	if i < 0 {
		return
	}
	proto = url[:i]
	rest := url[i+1:]
	if strings.HasPrefix(rest, "[") {
		j := strings.Index(rest, "]:")
		if j < 0 {
			return
		}
		addr, port = rest[1:j], rest[j+2:]
	} else {
		j := strings.LastIndexByte(rest, ':')
		if j <= 0 {
			return
		}
		addr, port = rest[:j], rest[j+1:]
	}
	if addr == "" || port == "" || len(port) > 5 {
		return
	}
	if proto != "tcp" {
		proto = "udp"
	}
	return proto, addr, port, true
}

// EEPSetServerURL configures HEP listening from a proto:host:port URL
func EEPSetServerURL(url string) error {
	proto, addr, port, ok := parseEEPURL(url)
	if !ok {
		return errors.New("invalid url")
	}
	setting.SetValue(setting.EEPListen, "on")
	setting.SetValue(setting.EEPListenProto, proto)
	setting.SetValue(setting.EEPListenAddr, addr)
	setting.SetValue(setting.EEPListenPort, port)
	return nil
}

// EEPSetClientURL configures HEP sending from a proto:host:port URL
func EEPSetClientURL(url string) error {
	proto, addr, port, ok := parseEEPURL(url)
	if !ok {
		return errors.New("invalid url")
	}
	setting.SetValue(setting.EEPSend, "on")
	setting.SetValue(setting.EEPSendProto, proto)
	setting.SetValue(setting.EEPSendAddr, addr)
	setting.SetValue(setting.EEPSendPort, port)
	return nil
}
