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

// Package capture reads packets from network devices, pcap files and HEP
// sockets, reassembles IP fragments and TCP streams and feeds the SIP and
// RTP parsers.
package capture

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"

	"github.com/sipcapture/sipgrep/internal/media"
	"github.com/sipcapture/sipgrep/internal/metrics"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/setting"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// Capture limits
const (
	// MaxCaptureLen is the biggest frame or reassembled payload handled.
	// It matches the snaplen: with GRO/LRO or on loopback a captured TCP
	// segment can be much bigger than the MTU (sngrep uses 20480 and drops
	// those segments with all the SIP messages they hold).
	MaxCaptureLen   = MaximumSnaplen
	MaximumSnaplen  = 262144
	maxPendingReasm = 1024
	// maxFragments of an IP packet (64 KB in fragments of at least 8 bytes)
	maxFragments = 8192
)

// Storage modes
const (
	StorageNone = iota
	StorageMemory
	StorageDisk
)

type liveHandle interface {
	packetReader
	SetBPFFilter(expr string) error
	Close() error
}

type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

// zeroCopyReader reads packets of a capture file without allocating each
// one: the data is valid until the next read of the source, which is
// enough since the parsing copies the frames it keeps (packet.AddFrame)
type zeroCopyReader struct {
	r interface {
		ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	}
}

func (z zeroCopyReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return z.r.ZeroCopyReadPacketData()
}

// bpfMatcher filters packets of offline sources
type bpfMatcher interface {
	Matches(ci gopacket.CaptureInfo, data []byte) bool
}

// Source is a capture source (device, file or HEP socket)
type Source struct {
	running  atomic.Bool
	isPcap   bool
	link     int
	linkHL   int
	infile   string
	device   string
	reader   packetReader
	ngReader *pcapgo.NgReader
	ngBlocks *ngSecretsReader
	live     liveHandle
	bpf      bpfMatcher
	closer   io.Closer
	run      func(s *Source)
	ipReasm  []*packet.Packet
	tcpReasm []*packet.Packet
	// tcpHeldSegs are segments received after a gap of their flow
	tcpHeldSegs []*tcpHeld
	sctpReasm   []*sctpPending
	rtpTCP      []*rtpTCPFlow
	lastErr     string
	done        chan struct{}
}

type config struct {
	limit      int
	bufferSize int
	rtpCapture bool
	rotate     bool
	paused     atomic.Bool
	storage    int
	keyfile    string
	tlsServer  packet.Address
	filter     string
	dumper     *Dumper
	dumpFile   string
	dumpInfo   os.FileInfo
	// -O rotation by size (sngrep #465)
	dumpMaxSize  int64
	dumpMaxFiles int
	dumpErr      atomic.Value
	sources      []*Source
	dedup        *dedup
	hepDedup     *dedup
}

var (
	cfg         config
	sigusr1     atomic.Bool
	sourcesLock sync.Mutex
	// packetHandler, when set, takes over parsing and output of every
	// reassembled packet. The legacy sipgrep-2 "cli" grep mode uses it to
	// reuse the capture, reassembly and HEP pipeline without the sngrep
	// storage/UI model.
	packetHandler func(*packet.Packet)
)

// SetPacketHandler installs a handler that receives every reassembled packet
// (after IP and TCP reassembly) and takes over its parsing, matching, output
// and dumping. Passing nil restores the default sngrep storage pipeline. The
// handler runs under the packet lock, so only one runs at a time.
func SetPacketHandler(h func(*packet.Packet)) { packetHandler = h }

// EEPSend duplicates a packet to the configured HEP/EEP server (-H). It is a
// no-op when no send URL was configured. Used by the cli grep mode.
func EEPSend(pkt *packet.Packet) { eepSend(pkt) }

// Init initializes the capture configuration
func Init(limit int, rtpCapture, rotate bool, bufferSize int) {
	cfg.limit = limit
	cfg.bufferSize = bufferSize
	cfg.rtpCapture = rtpCapture
	cfg.rotate = rotate
	cfg.paused.Store(false)
	cfg.dedup, cfg.hepDedup = nil, nil
	if setting.Enabled(setting.CaptureDedup) {
		cfg.dedup = newDedup()
		cfg.hepDedup = newHEPDedup()
	}
	switch {
	case setting.HasValue(setting.CaptureStorage, "none"):
		cfg.storage = StorageNone
	case setting.HasValue(setting.CaptureStorage, "memory"):
		cfg.storage = StorageMemory
	case setting.HasValue(setting.CaptureStorage, "disk"):
		cfg.storage = StorageDisk
	}
	cfg.tlsServer = packet.AddressFromString(setting.Value(setting.CaptureTLSServer))
	installSignals()
}

// Deinit stops all capture sources
func Deinit() { Close() }

func addSource(s *Source) {
	sourcesLock.Lock()
	cfg.sources = append(cfg.sources, s)
	sourcesLock.Unlock()
}

func newSource() *Source { return &Source{done: make(chan struct{})} }

// Online adds a live capture source for a network device
func Online(dev string) error {
	s := newSource()
	h, link, err := openLive(dev, cfg.bufferSize)
	if err != nil {
		return err
	}
	s.live = h
	s.reader = h
	s.closer = h
	s.device = dev
	s.isPcap = true
	s.link = link
	if s.linkHL = DatalinkSize(link); s.linkHL == -1 {
		h.Close()
		return fmt.Errorf("Unable to handle linktype %d", link)
	}
	s.run = readLoop
	addSource(s)
	return nil
}

type multiCloser []io.Closer

func (m multiCloser) Close() error {
	for _, c := range m {
		c.Close()
	}
	return nil
}

// Offline adds a pcap/pcapng file (optionally gzip compressed) as source.
// Use "-" to read from standard input.
func Offline(infile string) error {
	s := newSource()
	var f *os.File
	if infile == "-" {
		f = os.Stdin
		infile = "/dev/stdin"
	} else {
		var err error
		if f, err = os.Open(infile); err != nil {
			return fmt.Errorf("Couldn't open pcap file %s: %v", infile, err)
		}
	}
	closers := multiCloser{f}
	br := bufio.NewReaderSize(f, 1<<16)
	var r io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			f.Close()
			return fmt.Errorf("Couldn't open pcap file %s: %v", infile, err)
		}
		closers = append(closers, gz)
		r = bufio.NewReaderSize(gz, 1<<16)
	}
	peek, _ := r.(*bufio.Reader).Peek(4)
	if len(peek) == 4 && binary.LittleEndian.Uint32(peek) == 0x0A0D0D0A {
		// TLS secrets embedded in the file are added to the key log
		blocks := newNgSecretsReader(r)
		// interfaces of different link types are read (e.g. Ethernet and SLL2)
		ng, err := pcapgo.NewNgReader(blocks, pcapgo.NgReaderOptions{WantMixedLinkType: true})
		if err != nil {
			f.Close()
			return fmt.Errorf("Couldn't open pcap file %s: %v", infile, err)
		}
		s.reader = zeroCopyReader{ng}
		s.ngReader = ng
		s.ngBlocks = blocks
		// the reader looks ahead, so the first interface is usually known
		if s.link = blocks.first; s.link < 0 {
			s.link = dltEN10MB
		}
	} else {
		hdr, _ := r.(*bufio.Reader).Peek(24)
		link := pcapLinkType(hdr)
		pr, err := pcapgo.NewReader(r)
		if err != nil {
			f.Close()
			return fmt.Errorf("Couldn't open pcap file %s: %v", infile, err)
		}
		s.reader = zeroCopyReader{pr}
		if s.link = link; s.link < 0 {
			s.link = untruncLinkType(int(pr.LinkType()))
		}
	}
	s.closer = closers
	s.infile = infile
	s.isPcap = true
	if s.linkHL = DatalinkSize(s.link); s.linkHL == -1 {
		f.Close()
		return fmt.Errorf("Unable to handle linktype %d", s.link)
	}
	s.run = readLoop
	addSource(s)
	return nil
}

// frame is a packet read from a source with its link layer type
type frame struct {
	data         []byte
	ci           gopacket.CaptureInfo
	link, linkHL int
}

// readFrame returns the next packet of the source that passes its BPF
// filter. Returns false at the end of the source or when it is closed.
func (s *Source) readFrame() (frame, bool) {
	for {
		data, ci, err := s.reader.ReadPacketData()
		if err != nil {
			if isTimeout(err) {
				select {
				case <-s.done:
					return frame{}, false
				default:
				}
				continue
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				s.lastErr = err.Error()
			}
			return frame{}, false
		}
		select {
		case <-s.done:
			return frame{}, false
		default:
		}
		if s.bpf != nil && !s.bpf.Matches(ci, data) {
			continue
		}
		if s.infile != "" {
			mFilePackets.Inc()
			mFileBytes.Add(uint64(ci.Length))
		} else {
			mDevicePackets.Inc()
			mDeviceBytes.Add(uint64(ci.Length))
		}
		link, linkHL := s.link, s.linkHL
		if s.ngReader != nil {
			if iface, err := s.ngReader.Interface(ci.InterfaceIndex); err == nil {
				link = s.ngBlocks.linkType(int(iface.LinkType))
				if linkHL = DatalinkSize(link); linkHL < 0 {
					continue
				}
			}
		}
		return frame{data: data, ci: ci, link: link, linkHL: linkHL}, true
	}
}

func (s *Source) parseFrame(f frame) {
	hdr := packet.CaptureInfo{Timestamp: f.ci.Timestamp, CapLen: f.ci.CaptureLength, Len: f.ci.Length}
	s.parsePacket(hdr, f.data, f.link, f.linkHL)
}

func readLoop(s *Source) {
	for {
		f, ok := s.readFrame()
		if !ok {
			return
		}
		s.parseFrame(f)
	}
}

// mergeLoop reads several capture files in one goroutine, always parsing
// the oldest pending packet first, so their packets are processed in time
// order (reading them in parallel mixes and loses messages of a dialog
// split between files)
func mergeLoop(srcs []*Source) {
	heads := make([]*frame, len(srcs))
	next := func(i int) {
		if f, ok := srcs[i].readFrame(); ok {
			heads[i] = &f
		} else {
			heads[i] = nil
			srcs[i].running.Store(false)
		}
	}
	for i := range srcs {
		next(i)
	}
	for {
		cur := -1
		for i, h := range heads {
			if h != nil && (cur < 0 || h.ci.Timestamp.Before(heads[cur].ci.Timestamp)) {
				cur = i
			}
		}
		if cur < 0 {
			return
		}
		srcs[cur].parseFrame(*heads[cur])
		next(cur)
	}
}

// LaunchThreads starts reading from all sources. Capture files are read
// together in time order; devices and HEP sockets get a goroutine each.
func LaunchThreads() error {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	var files []*Source
	for _, s := range cfg.sources {
		if s.infile != "" && s.reader != nil {
			files = append(files, s)
		}
	}
	for _, s := range cfg.sources {
		if len(files) > 1 && s.infile != "" && s.reader != nil {
			continue
		}
		s.running.Store(true)
		go func(s *Source) {
			defer s.running.Store(false)
			s.run(s)
		}(s)
	}
	if len(files) > 1 {
		for _, s := range files {
			s.running.Store(true)
		}
		go func() {
			defer func() {
				for _, s := range files {
					s.running.Store(false)
				}
			}()
			mergeLoop(files)
		}()
	}
	return nil
}

// Close stops all capture sources and closes the dump file
func Close() {
	sourcesLock.Lock()
	sources := cfg.sources
	cfg.sources = nil
	sourcesLock.Unlock()
	packet.Lock()
	if cfg.dumper != nil {
		cfg.dumper.Close()
		cfg.dumper = nil
	}
	packet.Unlock()
	// let the upload of the last rotated -O file finish
	uploadWait()
	for _, s := range sources {
		select {
		case <-s.done:
		default:
			close(s.done)
		}
		if s.closer != nil {
			s.closer.Close()
		}
	}
	eepDeinit()
}

// networkOffset returns the offset of the network header, after VLAN tags
func networkOffset(raw []byte, link, linkHL int) int {
	switch link {
	case dltEN10MB:
		for linkHL+4 <= len(raw) {
			if et := be16(raw[linkHL-2:]); et != 0x8100 && et != 0x88a8 && et != 0x9100 {
				break
			}
			linkHL += 4
		}
	case dltLinuxSLL:
		if len(raw) >= 20 && be16(raw[14:]) == 0x8100 {
			linkHL += 4
		}
	case dltLinuxSLL2:
		if len(raw) >= 24 && be16(raw) == 0x8100 {
			linkHL += 4
		}
	}
	return linkHL
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

// parsePacket processes a captured frame
func (s *Source) parsePacket(hdr packet.CaptureInfo, raw []byte, link, linkHL int) {
	if cfg.paused.Load() {
		return
	}
	if cfg.limit > 0 && !cfg.rotate {
		packet.Lock()
		full := sip.Count() >= cfg.limit
		packet.Unlock()
		if full {
			return
		}
	}
	if len(raw) > MaxCaptureLen {
		return
	}
	// The same packet captured on several interfaces (sngrep #505), also
	// with a VLAN tag on the parent interface and without it on the VLAN
	// one (libpcap puts the tag back in "any" frames)
	if cfg.dedup != nil {
		if nl := networkOffset(raw, link, linkHL); nl < len(raw) && cfg.dedup.duplicate(hdr.Timestamp, raw[nl:]) {
			metrics.Duplicates.Inc()
			return
		}
	}
	pkt, l4 := s.reasmIP(hdr, raw, link, linkHL)
	if pkt == nil {
		return
	}
	switch {
	case pkt.Proto == packet.ProtoUDP:
		if len(l4) < 8 {
			return
		}
		pkt.Src.Port = be16(l4)
		pkt.Dst.Port = be16(l4[2:])
		payload := l4[8:]
		if setting.Enabled(setting.CaptureEEP) {
			if hep := eepReceiveV3(payload); hep != nil {
				hep.Frames = nil
				hep.AddFrame(hdr, raw)
				hep.LinkType = link
				if hepDuplicate(hep) {
					return
				}
				pkt = hep
				break
			}
		}
		pkt.Type = packet.SIPUDP
		pkt.SetPayload(payload)
	case pkt.Proto == packet.ProtoTCP:
		if len(l4) < 20 {
			return
		}
		off := int(l4[12]>>4) * 4
		pkt.Src.Port = be16(l4)
		pkt.Dst.Port = be16(l4[2:])
		var payload []byte
		if off <= len(l4) {
			payload = l4[off:]
		}
		flags := l4[13]
		seq := be32(l4[4:])
		pkt.Type = packet.SIPTCP
		pkt.SetPayload(payload)
		if len(payload) > 0 {
			if rtp, ok := s.rtpTCPPackets(pkt); ok {
				for _, p := range rtp {
					s.deliver(p, link)
				}
				return
			}
		}
		if pkt = s.reasmTCP(pkt, seq, flags, len(payload)); pkt == nil {
			return
		}
		if tlsEnabled() {
			tlsProcessSegment(pkt, flags)
		}
		wsCheckPacket(pkt)
		s.deliver(pkt, link)
		// Complete messages left in the reassembly buffer of this flow
		// (several messages in one segment) are parsed now instead of
		// waiting for the next segment
		for next := s.takeReady(pkt.Src, pkt.Dst); next != nil; next = s.takeReady(pkt.Src, pkt.Dst) {
			wsCheckPacket(next)
			s.deliver(next, link)
		}
		return
	case pkt.Proto == packet.ProtoSCTP:
		for _, m := range s.sctpMessages(pkt, l4) {
			s.deliver(m, link)
		}
		return
	case setting.Enabled(setting.CaptureESP) && pkt.Proto == packet.ProtoESP:
		proto, sport, dport, poff, plen, ok := ESPNullParse(l4)
		if !ok {
			return
		}
		pkt.Proto = proto
		pkt.Src.Port = sport
		pkt.Dst.Port = dport
		payload := l4[poff : poff+plen]
		pkt.SetPayload(payload)
		if proto == packet.ProtoUDP {
			pkt.Type = packet.SIPUDP
		} else {
			tcp := l4[ESPHeaderLen:]
			pkt.Type = packet.SIPTCP
			if pkt = s.reasmTCP(pkt, be32(tcp[4:]), tcp[13], plen); pkt == nil {
				return
			}
			wsCheckPacket(pkt)
		}
	default:
		return
	}
	s.deliver(pkt, link)
}

// hepDuplicate returns true when the HEP packet was already received from
// another capture agent (sngrep #428)
func hepDuplicate(pkt *packet.Packet) bool {
	if cfg.hepDedup != nil && cfg.hepDedup.duplicateHEP(pkt) {
		metrics.HEPDuplicates.Inc()
		return true
	}
	return false
}

// deliver parses a complete packet and stores, dumps and forwards it
func (s *Source) deliver(pkt *packet.Packet, link int) {
	if pkt.LinkType == 0 {
		pkt.LinkType = link
	}
	packet.Lock()
	if packetHandler != nil {
		packetHandler(pkt)
		packet.Unlock()
		return
	}
	if parse(pkt) {
		eepSend(pkt)
		dumpPacket(pkt)
		if cfg.storage == StorageNone {
			pkt.FreeFrames()
		}
	}
	packet.Unlock()
}

func ipString(b []byte) string { return net.IP(b).String() }

// reasmIP parses the IP layer (handling IPIP and fragments). Returns the
// packet and its transport layer data.
func (s *Source) reasmIP(hdr packet.CaptureInfo, data []byte, link, linkHL int) (*packet.Packet, []byte) {
	caplen := len(data)
	if link == dltEN10MB {
		for linkHL+4 <= caplen {
			et := be16(data[linkHL-2:])
			if et != 0x8100 && et != 0x88a8 && et != 0x9100 {
				break
			}
			linkHL += 4
		}
	}
	if link == dltLinuxSLL && caplen >= 16 && be16(data[14:]) == 0x8100 {
		linkHL += 4
	}
	if link == dltLinuxSLL2 && caplen >= 20 && be16(data) == 0x8100 {
		linkHL += 4
	}
	if link == dltNFLog {
		for linkHL+8 <= caplen {
			tlvLen := int(binary.LittleEndian.Uint16(data[linkHL:]))
			tlvType := binary.LittleEndian.Uint16(data[linkHL+2:])
			if tlvType == 9 { // NFULA_PAYLOAD
				linkHL += 4
				break
			}
			alen := (tlvLen + 3) &^ 3
			if tlvLen < 4 || linkHL+alen > caplen {
				return nil, nil
			}
			linkHL += alen
		}
	}
	if linkHL >= caplen {
		return nil, nil
	}
	var (
		ipVer             int
		ipProto           uint8
		ipHL, ipLen       int
		ipOff             uint16
		ipFrag            bool
		ipFragOff         int
		ipID              uint32
		src, dst          packet.Address
		ip6More, ip6Frag6 bool
	)
	size := caplen - linkHL
	parsed := false
	for size >= 20 {
		ip := data[linkHL:]
		ipVer = int(ip[0] >> 4)
		ipFrag, ipFragOff, ipID, ip6Frag6 = false, 0, 0, false
		switch ipVer {
		case 4:
			ipHL = int(ip[0]&0x0f) * 4
			ipProto = ip[9]
			ipOff = be16(ip[6:])
			ipLen = int(be16(ip[2:]))
			if ipLen == 0 { // TSO: length not filled by the kernel
				ipLen = len(ip)
			}
			ipFrag = ipOff&0x3fff != 0
			if ipFrag {
				ipFragOff = int(ipOff&0x1fff) * 8
			}
			ipID = uint32(be16(ip[4:]))
			src.IP = ipString(ip[12:16])
			dst.IP = ipString(ip[16:20])
		case 6:
			if len(ip) < 40 {
				return nil, nil
			}
			ipHL = 40
			ipProto = ip[6]
			ipLen = int(be16(ip[4:])) + ipHL
			if ipProto == packet.ProtoFragment {
				if caplen < linkHL+ipHL+8 || ipLen < ipHL+8 {
					return nil, nil
				}
				ipFrag = true
				ip6Frag6 = true
				offlg := be16(ip[ipHL+2:])
				ipFragOff = int(offlg & 0xfff8)
				ip6More = offlg&1 != 0
				ipID = be32(ip[ipHL+4:])
			}
			src.IP = ipString(ip[8:24])
			dst.IP = ipString(ip[24:40])
		default:
			return nil, nil
		}
		if ipHL < 20 || ipLen < ipHL {
			return nil, nil
		}
		caplen = linkHL + ipLen
		if caplen > len(data) {
			caplen = len(data)
		}
		size = caplen - linkHL - ipHL
		if size < 0 {
			return nil, nil
		}
		if (ipProto == packet.ProtoIPIP || ipProto == packet.ProtoIPv6) && !ipFrag {
			linkHL += ipHL
			continue
		}
		if ipProto == packet.ProtoGRE && !ipFrag {
			off, ok := greInner(data[linkHL+ipHL : caplen])
			if !ok {
				return nil, nil
			}
			linkHL += ipHL + off
			size = caplen - linkHL
			continue
		}
		parsed = true
		break
	}
	if !parsed {
		// a tunnel whose inner packet is too short for an IP header
		return nil, nil
	}
	if caplen > MaxCaptureLen {
		return nil, nil
	}
	if ipVer == 4 && len(data) < linkHL+20 {
		return nil, nil
	}
	if ipVer == 6 && len(data) < linkHL+40 {
		return nil, nil
	}
	if ipVer != 4 && ipVer != 6 {
		return nil, nil
	}
	if !ipFrag {
		pkt := packet.New(uint8(ipVer), ipProto, src, dst, ipID)
		f := pkt.AddFrame(hdr, data)
		// Return the layer 4 data of the packet's own copy of the frame,
		// so the payload is not copied again (see SetPayload)
		return pkt, f.Data[linkHL+ipHL : caplen]
	}

	// Fragmented packet: find the reassembly entry
	var pkt *packet.Packet
	for _, p := range s.ipReasm {
		if p.Src.Equals(src) && p.Dst.Equals(dst) && p.IPID == ipID {
			pkt = p
			break
		}
	}
	if pkt != nil {
		pkt.AddFrame(hdr, data)
	} else {
		pkt = packet.New(uint8(ipVer), ipProto, src, dst, ipID)
		pkt.LinkType = link
		pkt.AddFrame(hdr, data)
		if len(s.ipReasm) >= maxPendingReasm {
			s.ipReasm = s.ipReasm[1:]
		}
		s.ipReasm = append(s.ipReasm, pkt)
	}
	pkt.IPCapLen += uint32(ipLen - ipHL)
	if ip6Frag6 {
		pkt.IPCapLen -= 8
	}
	if ipVer == 4 && ipOff&0x2000 == 0 {
		pkt.IPExpLen = uint32(ipFragOff + ipLen - ipHL)
	}
	if ipVer == 6 && ip6Frag6 && !ip6More {
		pkt.IPExpLen = uint32(ipFragOff + ipLen - ipHL - 8)
	}
	if pkt.IPCapLen > 0xffff || len(pkt.Frames) > maxFragments {
		// more data than an IP packet can hold (duplicated or forged
		// fragments): the entry would never complete and keep growing
		for i, p := range s.ipReasm {
			if p == pkt {
				s.ipReasm = append(s.ipReasm[:i], s.ipReasm[i+1:]...)
				break
			}
		}
		return nil, nil
	}
	if pkt.IPCapLen != pkt.IPExpLen {
		return nil, nil
	}
	defer func() {
		for i, p := range s.ipReasm {
			if p == pkt {
				s.ipReasm = append(s.ipReasm[:i], s.ipReasm[i+1:]...)
				break
			}
		}
	}()
	total := 0
	type piece struct {
		off  int
		data []byte
	}
	var pieces []piece
	for _, f := range pkt.Frames {
		fd := f.Data
		if len(fd) < linkHL+ipHL {
			return nil, nil
		}
		fip := fd[linkHL:]
		switch ipVer {
		case 4:
			fhl := int(fip[0]&0x0f) * 4
			flen := int(be16(fip[2:]))
			foff := int(be16(fip[6:])&0x1fff) * 8
			if flen < fhl || len(fd) < linkHL+flen || linkHL+ipHL+foff+flen-fhl > MaxCaptureLen {
				return nil, nil
			}
			pieces = append(pieces, piece{foff, fip[fhl:flen]})
			total += flen - fhl
		case 6:
			if len(fd) < linkHL+ipHL+8 {
				return nil, nil
			}
			flen := int(be16(fip[4:]))
			foff := int(be16(fip[ipHL+2:]) & 0xfff8)
			if flen < 8 || len(fd) < linkHL+ipHL+flen || linkHL+ipHL+foff+flen > MaxCaptureLen {
				return nil, nil
			}
			pieces = append(pieces, piece{foff, fip[ipHL+8 : ipHL+flen]})
			total += flen - 8
			pkt.Proto = fip[ipHL]
		}
	}
	buf := make([]byte, total)
	for _, p := range pieces {
		if p.off+len(p.data) > len(buf) {
			return nil, nil
		}
		copy(buf[p.off:], p.data)
	}
	if linkHL+ipHL+total > MaxCaptureLen {
		return nil, nil
	}
	return pkt, buf
}

// tcpHeld is a TCP segment received ahead of a gap in its flow, waiting
// for the missing data
type tcpHeld struct {
	src, dst packet.Address
	seq      uint32
	data     []byte
}

const (
	// maxHeldPerFlow segments wait for a gap of a flow: then the data is
	// taken as lost and the gap skipped
	maxHeldPerFlow = 4
	// maxHeld segments wait for all the flows
	maxHeld = 64
)

// Results of tcpAppend
const (
	tcpUnchanged = iota // nothing to check: retransmission or held segment
	tcpChanged          // new data in the buffer
	tcpRestarted        // the buffer was given up: return it as it is
)

// tcpAppend adds a segment to the reassembly buffer of its flow, in
// sequence order: retransmitted data is dropped and a segment after a gap
// is held until the gap is filled.
func (s *Source) tcpAppend(r, pkt *packet.Packet, seq uint32, data []byte) int {
	next := r.TCPSeq + uint32(len(r.Payload))
	switch d := int32(seq - next); {
	case d == 0:
	case d > 0:
		return s.tcpHold(r, pkt, seq, data)
	case seq+uint32(len(data)) == r.TCPSeq:
		// the segment before the first one received
		r.Payload = append(append(make([]byte, 0, len(data)+len(r.Payload)), data...), r.Payload...)
		r.TCPSeq = seq
		return tcpChanged
	default:
		// retransmitted data, maybe with new data at its end
		// (as int64: -d overflows an int32 when the segment is 2^31 away)
		back := -int64(d)
		if back >= int64(len(data)) {
			return tcpUnchanged
		}
		data = data[back:]
	}
	r.Payload = append(r.Payload, data...)
	s.tcpDrain(r)
	return tcpChanged
}

// tcpHold keeps a segment received after a gap of the flow. When too many
// segments wait, the missing data is taken as lost: if a held segment
// starts a SIP message, the buffer is given up as it is and the flow
// restarts at that message, else the gap is skipped.
func (s *Source) tcpHold(r, pkt *packet.Packet, seq uint32, data []byte) int {
	n := 0
	for _, h := range s.tcpHeldSegs {
		if h.src.Equals(r.Src) && h.dst.Equals(r.Dst) {
			if h.seq == seq && len(h.data) >= len(data) {
				return tcpUnchanged // retransmission of a held segment
			}
			n++
		}
	}
	if len(s.tcpHeldSegs) >= maxHeld {
		s.tcpHeldSegs[0] = nil
		s.tcpHeldSegs = s.tcpHeldSegs[1:]
	}
	s.tcpHeldSegs = append(s.tcpHeldSegs, &tcpHeld{src: r.Src, dst: r.Dst, seq: seq, data: append([]byte(nil), data...)})
	if n+1 <= maxHeldPerFlow {
		return tcpUnchanged
	}
	start := -1
	for i, h := range s.tcpHeldSegs {
		if h.src.Equals(r.Src) && h.dst.Equals(r.Dst) && sip.StartsMessage(h.data) &&
			(start < 0 || int32(h.seq-s.tcpHeldSegs[start].seq) < 0) {
			start = i
		}
	}
	if start < 0 {
		first := s.tcpHeldFirst(r.Src, r.Dst)
		h := s.tcpHeldSegs[first]
		s.tcpHeldSegs = append(s.tcpHeldSegs[:first], s.tcpHeldSegs[first+1:]...)
		// TCPSeq + len(Payload) stays the sequence number of the next byte
		r.TCPSeq += h.seq - (r.TCPSeq + uint32(len(r.Payload)))
		r.Payload = append(r.Payload, h.data...)
		s.tcpDrain(r)
		return tcpChanged
	}
	h := s.tcpHeldSegs[start]
	// held segments before the restart belong to the message given up
	kept := s.tcpHeldSegs[:0]
	for _, o := range s.tcpHeldSegs {
		if o == h || !(o.src.Equals(r.Src) && o.dst.Equals(r.Dst) && int32(o.seq-h.seq) < 0) {
			kept = append(kept, o)
		}
	}
	clear(s.tcpHeldSegs[len(kept):])
	s.tcpHeldSegs = kept
	restart := pkt.ShareFrames()
	restart.Type = r.Type
	restart.TCPSeq = h.seq
	restart.Payload = nil
	for i, p := range s.tcpReasm {
		if p == r {
			s.tcpReasm[i] = restart
		}
	}
	s.tcpDrain(restart)
	return tcpRestarted
}

// tcpHeldFirst returns the index of the first held segment of the flow
func (s *Source) tcpHeldFirst(src, dst packet.Address) int {
	first := -1
	for i, h := range s.tcpHeldSegs {
		if h.src.Equals(src) && h.dst.Equals(dst) &&
			(first < 0 || int32(h.seq-s.tcpHeldSegs[first].seq) < 0) {
			first = i
		}
	}
	return first
}

// tcpDrain appends to the reassembly buffer the held segments of the flow
// that follow its data, and drops those it already has
func (s *Source) tcpDrain(r *packet.Packet) {
	if len(s.tcpHeldSegs) == 0 {
		return
	}
	for {
		next := r.TCPSeq + uint32(len(r.Payload))
		found := false
		for i := 0; i < len(s.tcpHeldSegs); i++ {
			h := s.tcpHeldSegs[i]
			if !h.src.Equals(r.Src) || !h.dst.Equals(r.Dst) || int32(h.seq-next) > 0 {
				continue
			}
			s.tcpHeldSegs = append(s.tcpHeldSegs[:i], s.tcpHeldSegs[i+1:]...)
			i--
			// as int64: 2^31 does not fit an int32
			if skip := -int64(int32(h.seq - next)); skip < int64(len(h.data)) {
				r.Payload = append(r.Payload, h.data[skip:]...)
				found = true
				break
			}
		}
		if !found {
			return
		}
	}
}

// reasmTCP reassembles SIP messages split in several TCP segments
func (s *Source) reasmTCP(pkt *packet.Packet, seq uint32, flags uint8, sizePayload int) *packet.Packet {
	if sizePayload <= 0 {
		return pkt
	}
	payload := pkt.Payload
	var r *packet.Packet
	for _, p := range s.tcpReasm {
		if p.Src.Equals(pkt.Src) && p.Dst.Equals(pkt.Dst) {
			r = p
			break
		}
	}
	remove := func() {
		for i, p := range s.tcpReasm {
			if p == r {
				s.tcpReasm = append(s.tcpReasm[:i], s.tcpReasm[i+1:]...)
				return
			}
		}
	}
	if r != nil {
		if len(r.Payload)+len(payload) > MaxCaptureLen {
			remove()
			return nil
		}
		for _, f := range pkt.Frames {
			r.AddFrame(f.Header, f.Data)
		}
		switch s.tcpAppend(r, pkt, seq, payload) {
		case tcpUnchanged:
			return nil
		case tcpRestarted:
			return r
		}
	} else {
		r = pkt
		r.TCPSeq = seq
		if len(s.tcpReasm) >= maxPendingReasm {
			s.tcpReasm[0] = nil
			s.tcpReasm = s.tcpReasm[1:]
		}
		s.tcpReasm = append(s.tcpReasm, r)
		s.tcpDrain(r)
	}
	if len(r.Payload) > MaxCaptureLen {
		remove()
		return nil
	}
	switch s.tcpValidate(r) {
	case sip.ValidateCompleteSIP, sip.ValidateMultipleSIP:
		return r
	case sip.ValidateNotSIP:
		if flags&0x08 != 0 { // PSH
			remove()
			return r
		}
	}
	return nil
}

// tcpValidate checks if the reassembly buffer r holds a complete SIP
// message. When it does, r is removed from the buffers and truncated to
// the message, and the data that follows it waits in a new buffer.
func (s *Source) tcpValidate(r *packet.Packet) int {
	full := r.Payload
	res := sip.ValidatePacket(r)
	if res != sip.ValidateCompleteSIP && res != sip.ValidateMultipleSIP {
		return res
	}
	i := 0
	for i < len(s.tcpReasm) && s.tcpReasm[i] != r {
		i++
	}
	if res == sip.ValidateMultipleSIP && len(r.Payload) < len(full) {
		// a new buffer for the rest, in place of r
		cont := r.Clone()
		cont.SetPayload(full[len(r.Payload):])
		cont.TCPSeq = r.TCPSeq + uint32(len(r.Payload))
		if i < len(s.tcpReasm) {
			s.tcpReasm[i] = cont
			return res
		}
		s.tcpReasm = append(s.tcpReasm, cont)
		return res
	}
	if i < len(s.tcpReasm) {
		s.tcpReasm = append(s.tcpReasm[:i], s.tcpReasm[i+1:]...)
	}
	return res
}

// takeReady returns a complete SIP message pending in the TCP reassembly
// buffer of a flow, or nil
func (s *Source) takeReady(src, dst packet.Address) *packet.Packet {
	for _, r := range s.tcpReasm {
		if r.Src.Equals(src) && r.Dst.Equals(dst) {
			switch s.tcpValidate(r) {
			case sip.ValidateCompleteSIP, sip.ValidateMultipleSIP:
				return r
			}
			return nil
		}
	}
	return nil
}

// wsCheckPacket decodes a WebSocket text frame carrying SIP
func wsCheckPacket(pkt *packet.Packet) bool {
	p := pkt.Payload
	if len(p) <= 2 {
		return false
	}
	if p[0]&0x0f != 0x1 { // text frame
		return false
	}
	// RSV bits must be clear: this also rejects plain SIP requests whose
	// first letter would look like a text frame ('A'CK, 'C'ANCEL...)
	if p[0]&0x70 != 0 {
		return false
	}
	masked := p[1]&0x80 != 0
	l := int(p[1] & 0x7f)
	off := 2
	switch l {
	case 126:
		off += 2
	case 127:
		off += 8
	default:
		// sngrep only decodes extended length frames. Short frames are
		// accepted when the declared length matches the payload size.
		want := off + l
		if masked {
			want += 4
		}
		if want != len(p) {
			return false
		}
	}
	if len(p)-off <= 0 {
		return false
	}
	var key []byte
	if masked {
		if len(p)-off-4 <= 0 {
			return false
		}
		key = p[off : off+4]
		off += 4
	}
	data := append([]byte(nil), p[off:]...)
	if len(data) == 0 {
		return false
	}
	if masked {
		for i := range data {
			data[i] ^= key[i%4]
		}
	}
	pkt.Payload = data
	if pkt.Type == packet.SIPTLS {
		pkt.Type = packet.SIPWSS
	} else {
		pkt.Type = packet.SIPWS
	}
	return true
}

// parse processes a complete packet: SIP message, RTP or media inspector.
// Returns true when the packet has been stored. Caller holds the lock.
func parse(pkt *packet.Packet) bool {
	if media.Standalone() {
		if media.Ingest(pkt) {
			pkt.Type = packet.RTP
			dumpPacket(pkt)
		}
		return false
	}
	if media.Enabled() {
		media.Ingest(pkt)
	}
	if len(pkt.Payload) > 0 {
		if sip.CheckPacket(pkt) != nil {
			return true
		}
		if stream := sip.CheckRTPPacket(pkt); stream != nil {
			pkt.Type = packet.RTP
			metrics.RTPPackets.Inc()
			if cfg.rtpCapture {
				stream.Call().AddRTPPacket(pkt)
				return true
			}
		}
	}
	return false
}

// IsOnline returns true if no source is a file
func IsOnline() bool {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	for _, s := range cfg.sources {
		if s.infile != "" {
			return false
		}
	}
	return true
}

// IsRunning returns true if any source is still reading
func IsRunning() bool {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	for _, s := range cfg.sources {
		if s.running.Load() {
			return true
		}
	}
	return false
}

// SetBPFFilter sets a BPF filter in all pcap sources
func SetBPFFilter(filter string) error {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	for _, s := range cfg.sources {
		if !s.isPcap {
			continue
		}
		if s.live != nil {
			err := s.live.SetBPFFilter(withFragments(filter))
			if err != nil {
				err = s.live.SetBPFFilter(filter)
			}
			if err != nil {
				return err
			}
			continue
		}
		m, err := compileBPF(s.link, withFragments(filter))
		if err != nil {
			m, err = compileBPF(s.link, filter)
		}
		if err != nil {
			return err
		}
		s.bpf = m
	}
	cfg.filter = filter
	return nil
}

// withFragments extends a BPF filter so it also accepts the IPv4 and IPv6
// fragments after the first one. They have no transport header, so a
// filter like "port 5060" drops them and the message can't be reassembled.
func withFragments(filter string) string {
	if strings.TrimSpace(filter) == "" {
		return filter
	}
	return "(" + filter + ") or (ip[6:2] & 0x1fff != 0) or (ip6[6] = 44)"
}

// BPFFilter returns the current BPF filter
func BPFFilter() string { return cfg.filter }

// SetPaused pauses or resumes the capture
func SetPaused(p bool) { cfg.paused.Store(p) }

// Paused returns true if capture is paused
func Paused() bool { return cfg.paused.Load() }

// StatusDesc returns the capture status text
func StatusDesc() string {
	online, offline, loading := 0, 0, 0
	sourcesLock.Lock()
	for _, s := range cfg.sources {
		if s.infile != "" {
			offline++
			if s.running.Load() {
				loading++
			}
		} else if s.device != "" {
			online++
		}
	}
	sourcesLock.Unlock()
	if EEPListenPort() != "" {
		online++
	}
	kind := "Mixed"
	if online > 0 && offline == 0 {
		kind = "Online"
	} else if online == 0 && offline > 0 {
		kind = "Offline"
	}
	if Paused() {
		return kind + " (Paused)"
	}
	if loading > 0 {
		return kind + " (Loading)"
	}
	return kind
}

// InputFile returns the input file name (or "Multiple files")
func InputFile() string {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	files := 0
	name := ""
	for _, s := range cfg.sources {
		if s.infile != "" {
			files++
			name = filepath.Base(s.infile)
		}
	}
	if len(cfg.sources) == 1 || files == 1 {
		return name
	}
	if files > 1 {
		return "Multiple files"
	}
	return ""
}

// Device returns the capture device (or "multi")
func Device() string {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	devs := []string{}
	for _, s := range cfg.sources {
		if s.device != "" {
			devs = append(devs, s.device)
		}
	}
	if len(devs) == 1 {
		return devs[0]
	}
	if len(devs) > 1 {
		return "multi"
	}
	return ""
}

// Keyfile returns the TLS private key file
func Keyfile() string { return cfg.keyfile }

// SetKeyfile sets the TLS private key file
func SetKeyfile(f string) { cfg.keyfile = f }

// TLSServer returns the configured TLS server address
func TLSServer() packet.Address { return cfg.tlsServer }

// SourcesCount returns the number of capture sources
func SourcesCount() int {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	return len(cfg.sources)
}

// LastError returns the last error of the capture sources
func LastError() string {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	var errs []string
	for _, s := range cfg.sources {
		if s.lastErr != "" {
			errs = append(errs, s.lastErr)
		}
	}
	if e, _ := cfg.dumpErr.Load().(string); e != "" {
		errs = append(errs, e)
	}
	return strings.Join(errs, "; ")
}

// LinkType returns the datalink of the first source (for dump files)
func LinkType() int {
	sourcesLock.Lock()
	defer sourcesLock.Unlock()
	if len(cfg.sources) > 0 {
		return cfg.sources[0].link
	}
	return dltEN10MB
}

// SetDumper sets the -O output dumper
func SetDumper(d *Dumper, file string) {
	cfg.dumper = d
	cfg.dumpFile = file
	if fi, err := os.Stat(file); err == nil {
		cfg.dumpInfo = fi
	}
}

func dumpPacket(pkt *packet.Packet) {
	if cfg.dumper == nil && cfg.dumpFile == "" {
		return
	}
	if sigusr1.Swap(false) && cfg.dumpFile != "" {
		fi, err := os.Stat(cfg.dumpFile)
		if err != nil || cfg.dumpInfo == nil || !os.SameFile(fi, cfg.dumpInfo) {
			if cfg.dumper != nil {
				cfg.dumper.Close()
			}
			d, err := OpenDumper(cfg.dumpFile, LinkType())
			if err != nil {
				cfg.dumper = nil
				return
			}
			cfg.dumper = d
			cfg.dumpInfo, _ = os.Stat(cfg.dumpFile)
		}
	}
	if cfg.dumper != nil {
		cfg.dumper.WritePacket(pkt)
		if cfg.dumpMaxSize > 0 && cfg.dumpFile != "" && cfg.dumper.Size() >= cfg.dumpMaxSize {
			rotateDumpFile()
		}
	}
}

// PacketTimeSort sorts packets by capture time (stable)
func PacketTimeSort(pkts []*packet.Packet) {
	for i := 1; i < len(pkts); i++ {
		for j := i; j > 0 && pkts[j].Time().Before(pkts[j-1].Time()); j-- {
			pkts[j], pkts[j-1] = pkts[j-1], pkts[j]
		}
	}
}

// Dumper writes packets to a pcap file (gzip compressed if .gz)
type Dumper struct {
	f    *os.File
	gz   *gzip.Writer
	bw   *bufio.Writer
	w    *pcapgo.Writer
	link int
	// tlsSeq is the next TCP sequence of each decrypted TLS flow written
	tlsSeq map[string]uint32
	// written are the last frames written: a frame that holds several
	// messages (SCTP chunks, RTP over TCP) is shared by their packets and
	// written once
	written map[*packet.Frame]struct{}
	order   []*packet.Frame
}

// maxWrittenFrames is how many written frames a Dumper remembers
const maxWrittenFrames = 64

// seen returns true when the frame was written just before, and records it
func (d *Dumper) seen(f *packet.Frame) bool {
	if _, ok := d.written[f]; ok {
		return true
	}
	if len(d.order) >= maxWrittenFrames {
		delete(d.written, d.order[0])
		d.order = d.order[1:]
	}
	d.written[f] = struct{}{}
	d.order = append(d.order, f)
	return false
}

// Size returns the bytes written to the file so far (compressed size for
// gzip files)
func (d *Dumper) Size() int64 {
	if d == nil {
		return 0
	}
	pos, err := d.f.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0
	}
	return pos
}

// OpenDumper creates a pcap file for writing
func OpenDumper(path string, link int) (*Dumper, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return nil, err
	}
	d := &Dumper{f: f, link: link, tlsSeq: map[string]uint32{}, written: map[*packet.Frame]struct{}{}}
	var w io.Writer = f
	if strings.HasSuffix(path, ".gz") {
		d.gz = gzip.NewWriter(f)
		w = d.gz
	}
	d.bw = bufio.NewWriter(w)
	d.w = pcapgo.NewWriter(d.bw)
	if err := writePcapHeader(d.bw, MaximumSnaplen, link); err != nil {
		f.Close()
		return nil, err
	}
	return d, nil
}

// WritePacket writes all frames of a packet
func (d *Dumper) WritePacket(pkt *packet.Packet) {
	if d == nil || pkt == nil {
		return
	}
	if (pkt.Type == packet.SIPTLS || (pkt.Decrypted && pkt.Proto == packet.ProtoUDP)) && d.writeDecrypted(pkt) {
		d.Flush()
		return
	}
	for _, f := range pkt.Frames {
		if f.Data == nil || d.seen(f) {
			continue
		}
		ci := gopacket.CaptureInfo{Timestamp: f.Header.Timestamp, CaptureLength: len(f.Data), Length: f.Header.Len}
		if ci.Length < len(f.Data) {
			ci.Length = len(f.Data)
		}
		_ = d.w.WritePacket(ci, f.Data)
	}
	d.Flush()
}

// writeDecrypted writes a SIP message decrypted from TLS as plain TCP with
// the same addresses, and SRTP/SRTCP decrypted with SDES keys as plain UDP. The TLS records can't be decrypted again from a file
// that only holds the packets of the SIP messages (without the handshake),
// so this keeps saved files readable (sngrep #220). Returns false when the
// file link type has no fake link header available.
func (d *Dumper) writeDecrypted(pkt *packet.Packet) bool {
	var hdr []byte
	switch d.link {
	case dltEN10MB:
		hdr = ethHeader(pkt.Src, pkt.Dst)
	case dltLinuxSLL:
		hdr = make([]byte, 16)
		hdr[1] = 4 // sent by us
		hdr[3] = 1 // ARPHRD_ETHER
		proto := uint16(0x0800)
		if isIPv6Pair(pkt.Src, pkt.Dst) {
			proto = 0x86dd
		}
		binary.BigEndian.PutUint16(hdr[14:], proto)
	case dltLinuxSLL2:
		hdr = make([]byte, 20)
		proto := uint16(0x0800)
		if isIPv6Pair(pkt.Src, pkt.Dst) {
			proto = 0x86dd
		}
		binary.BigEndian.PutUint16(hdr, proto)
		hdr[9] = 1  // ARPHRD_ETHER
		hdr[10] = 4 // sent by us
	case dltRaw, dltRawAlt, ltRaw:
	default:
		return false
	}
	var frame []byte
	if pkt.Proto == packet.ProtoUDP {
		// SRTP/SRTCP decrypted with SDES keys
		frame = append(hdr, buildIP(packet.ProtoUDP, 0, pkt.Payload, pkt.Src, pkt.Dst)...)
	} else {
		key := pkt.Src.String() + ">" + pkt.Dst.String()
		seq, ok := d.tlsSeq[key]
		if !ok {
			seq = 1
		}
		d.tlsSeq[key] = seq + uint32(len(pkt.Payload))
		frame = append(hdr, buildIP(packet.ProtoTCP, seq, pkt.Payload, pkt.Src, pkt.Dst)...)
	}
	ci := gopacket.CaptureInfo{Timestamp: pkt.Time(), CaptureLength: len(frame), Length: len(frame)}
	_ = d.w.WritePacket(ci, frame)
	return true
}

// Flush flushes buffered data to disk
func (d *Dumper) Flush() {
	d.bw.Flush()
	if d.gz != nil {
		d.gz.Flush()
	}
}

// Close closes the dump file
func (d *Dumper) Close() {
	if d == nil {
		return
	}
	d.bw.Flush()
	if d.gz != nil {
		d.gz.Close()
	}
	d.f.Close()
}

// writePcapHeader writes a classic pcap file header with microsecond
// timestamps (as pcapgo.Writer does, which can't write link types above 255)
func writePcapHeader(w io.Writer, snaplen uint32, link int) error {
	var buf [24]byte
	binary.LittleEndian.PutUint32(buf[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(buf[4:], 2)
	binary.LittleEndian.PutUint16(buf[6:], 4)
	binary.LittleEndian.PutUint32(buf[16:], snaplen)
	binary.LittleEndian.PutUint32(buf[20:], uint32(link))
	_, err := w.Write(buf[:])
	return err
}
