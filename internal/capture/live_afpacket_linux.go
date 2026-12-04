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

//go:build linux && !libpcap

// Live capture on Linux without libpcap and cgo: an AF_PACKET socket with
// a TPACKET_V3 memory mapped ring, and capture filters compiled to BPF by
// internal/pcapfilter and attached to the socket. The default on Linux;
// -tags libpcap (with cgo) uses libpcap instead.

package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/sipcapture/sipgrep/internal/pcapfilter"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const (
	ethPAll = 0x0003 // ETH_P_ALL

	arphrdEther    = 1
	arphrdLoopback = 772

	packetOutgoing = 4 // PACKET_OUTGOING

	// offsets in struct tpacket_block_desc
	blkStatus   = 8
	blkNumPkts  = 12
	blkFirstPkt = 16

	// offsets in struct tpacket3_hdr
	hdrNext    = 0
	hdrSec     = 4
	hdrNsec    = 8
	hdrSnaplen = 12
	hdrLen     = 16
	hdrStatus  = 20
	hdrMac     = 24
	hdrNet     = 26
	hdrVlanTCI = 32
	hdrVlanTPI = 36
	// struct sockaddr_ll follows the header at TPACKET_ALIGN(sizeof(tpacket3_hdr))
	hdrSll = 48

	tpStatusVlanTPIDValid = 0x40

	// ringRetireMs is how long the kernel fills a block before it hands
	// it over, so packets show up quickly on quiet links
	ringRetireMs = 100
	// pollMs is how long a read waits before returning a timeout
	pollMs = 1000
)

var errTimeout = errors.New("capture timeout")

func isTimeout(err error) bool { return errors.Is(err, errTimeout) }

// afHandle is an AF_PACKET socket with a TPACKET_V3 receive ring
type afHandle struct {
	mu        sync.Mutex // the ring and fd, against Close
	closed    atomic.Bool
	fd        int
	ring      []byte
	blockSize int
	blocks    int
	cur       int    // block being read
	block     []byte // current block handed over by the kernel, or nil
	left      int    // packets left in block
	off       int    // offset of the next packet in block
	cooked    bool   // SOCK_DGRAM: packets start at the network header
	// match re-checks in user space the packets received up to
	// matchUntil (unix ns), when the filter was set: those may have gone
	// through the previous filter
	match      atomic.Pointer[pcapfilter.Matcher]
	matchUntil atomic.Int64
	// kernel counters accumulated by captureStats (under mu)
	statRecv, statDrop uint64
}

// ringLayout returns the block and frame size of a ring of about buffer
// bytes, with a frame big enough for MaximumSnaplen when possible
func ringLayout(buffer int) (blockSize, blocks, frameSize int) {
	page := os.Getpagesize()
	want := (MaximumSnaplen + 256 + 15) &^ 15
	blockSize = page
	for blockSize < want {
		blockSize <<= 1
	}
	// at least two blocks, so the kernel can fill one while we read one
	for blockSize > page && blockSize*2 > buffer {
		blockSize >>= 1
	}
	blocks = buffer / blockSize
	if blocks < 2 {
		blocks = 2
	}
	frameSize = want
	if frameSize > blockSize {
		frameSize = blockSize
	}
	return blockSize, blocks, frameSize
}

func openLive(dev string, bufferMB int) (*afHandle, int, error) {
	buffer := defaultBufferBytes
	if bufferMB > 0 {
		buffer = bufferBytes(bufferMB)
	}
	h, link, err := openAFPacket(dev, buffer)
	// The kernel may refuse the memory of the capture ring (sngrep #426:
	// "can't mmap rx ring: Cannot allocate memory"), with a big -B or on
	// small or busy hosts. Retry with half the buffer each time.
	if err != nil && isNoMemory(err) {
		for size := buffer / 2; err != nil && isNoMemory(err) && size >= minBufferBytes; size /= 2 {
			if h, link, err = openAFPacket(dev, size); err == nil {
				fmt.Fprintf(os.Stderr, "Warning: capture buffer of %s reduced to %d KB: not enough memory\n", dev, size/1024)
			}
		}
	}
	return h, link, err
}

// interfaceType returns the ARPHRD_* type of an interface
func interfaceType(dev string) int {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/type")
	if err != nil {
		return -1
	}
	t, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return -1
	}
	return t
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func openAFPacket(dev string, buffer int) (*afHandle, int, error) {
	ifindex := 0
	cooked := true
	link := dltLinuxSLL
	if dev != "any" {
		iface, err := net.InterfaceByName(dev)
		if err != nil {
			return nil, 0, fmt.Errorf("Couldn't open device %s: %v", dev, err)
		}
		ifindex = iface.Index
		// Ethernet and loopback devices give Ethernet frames, the
		// others (tun, ppp, wireguard...) a Linux cooked header
		if t := interfaceType(dev); t == arphrdEther || t == arphrdLoopback {
			cooked, link = false, dltEN10MB
		}
	}
	typ := unix.SOCK_RAW
	if cooked {
		typ = unix.SOCK_DGRAM
	}
	// protocol 0 receives nothing until the socket is bound below, once
	// the ring is ready
	fd, err := unix.Socket(unix.AF_PACKET, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return nil, 0, fmt.Errorf("Couldn't open device %s: %v (needs root or the CAP_NET_RAW capability)", dev, err)
		}
		return nil, 0, fmt.Errorf("Couldn't open device %s: %v", dev, err)
	}
	h := &afHandle{fd: fd, cooked: cooked}
	fail := func(what string, err error) (*afHandle, int, error) {
		h.release()
		return nil, 0, fmt.Errorf("Couldn't activate capture on %s: %s: %v", dev, what, err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		return fail("TPACKET_V3 not supported", err)
	}
	blockSize, blocks, frameSize := ringLayout(buffer)
	req := unix.TpacketReq3{
		Block_size:     uint32(blockSize),
		Block_nr:       uint32(blocks),
		Frame_size:     uint32(frameSize),
		Frame_nr:       uint32(blocks * (blockSize / frameSize)),
		Retire_blk_tov: ringRetireMs,
	}
	if err := unix.SetsockoptTpacketReq3(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err != nil {
		return fail("can't create rx ring", err)
	}
	ring, err := unix.Mmap(fd, 0, blockSize*blocks, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fail("can't mmap rx ring", err)
	}
	h.ring, h.blockSize, h.blocks = ring, blockSize, blocks
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifindex}); err != nil {
		return fail("can't bind", err)
	}
	// The "any" device can't be set in promiscuous mode; a device that
	// refuses it is captured without it
	if ifindex != 0 {
		mreq := unix.PacketMreq{Ifindex: int32(ifindex), Type: unix.PACKET_MR_PROMISC}
		_ = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq)
	}
	return h, link, nil
}

// release frees the ring and the socket
func (h *afHandle) release() {
	if h.ring != nil {
		unix.Munmap(h.ring)
		h.ring = nil
	}
	if h.fd >= 0 {
		unix.Close(h.fd)
		h.fd = -1
	}
}

func (h *afHandle) Close() error {
	h.closed.Store(true)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.release()
	return nil
}

// SetBPFFilter compiles the filter for the kernel and attaches it to the
// socket
func (h *afHandle) SetBPFFilter(expr string) error {
	klink := pcapfilter.KernelEther()
	var ulink pcapfilter.Link
	var err error
	if h.cooked {
		klink = pcapfilter.KernelCooked()
		ulink, err = pcapfilter.ForDLT(dltLinuxSLL, 16)
	} else {
		ulink, err = pcapfilter.ForDLT(dltEN10MB, 14)
	}
	if err != nil {
		return err
	}
	prog, err := pcapfilter.Compile(expr, klink)
	if err != nil {
		return err
	}
	m, err := pcapfilter.NewMatcher(expr, ulink)
	if err != nil || usesVLAN(prog) {
		// the kernel reads VLAN tags apart from the packet: no user
		// space equivalent
		m = nil
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return err
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd < 0 {
		return errors.New("capture closed")
	}
	if err := unix.SetsockoptSockFprog(h.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return fmt.Errorf("can't attach filter: %v", err)
	}
	h.match.Store(m)
	h.matchUntil.Store(time.Now().UnixNano())
	return nil
}

// usesVLAN tells if a kernel filter reads the VLAN tag
func usesVLAN(prog []bpf.Instruction) bool {
	for _, in := range prog {
		if le, ok := in.(bpf.LoadExtension); ok && (le.Num == bpf.ExtVLANTag || le.Num == bpf.ExtVLANTagPresent) {
			return true
		}
	}
	return false
}

func (h *afHandle) u32(off int) uint32 { return binary.LittleEndian.Uint32(h.block[off:]) }

func (h *afHandle) u16(off int) uint16 { return binary.LittleEndian.Uint16(h.block[off:]) }

// blockStatus returns the status word of a block, written by the kernel
func (h *afHandle) blockStatus(i int) *uint32 {
	return (*uint32)(unsafe.Pointer(&h.ring[i*h.blockSize+blkStatus]))
}

// ReadPacketData returns the next packet, a copy owned by the caller
func (h *afHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for {
		if h.closed.Load() || h.ring == nil {
			return nil, gopacket.CaptureInfo{}, io.EOF
		}
		if h.block == nil {
			if atomic.LoadUint32(h.blockStatus(h.cur))&unix.TP_STATUS_USER == 0 {
				fd := h.fd
				h.mu.Unlock()
				fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLERR}}
				n, err := unix.Poll(fds, pollMs)
				h.mu.Lock()
				if h.closed.Load() || h.ring == nil {
					return nil, gopacket.CaptureInfo{}, io.EOF
				}
				if err != nil && !errors.Is(err, unix.EINTR) {
					return nil, gopacket.CaptureInfo{}, err
				}
				if n == 0 && atomic.LoadUint32(h.blockStatus(h.cur))&unix.TP_STATUS_USER == 0 {
					return nil, gopacket.CaptureInfo{}, errTimeout
				}
				continue
			}
			h.block = h.ring[h.cur*h.blockSize : (h.cur+1)*h.blockSize]
			h.left = int(h.u32(blkNumPkts))
			h.off = int(h.u32(blkFirstPkt))
		}
		if h.left == 0 {
			// give the block back to the kernel
			atomic.StoreUint32(h.blockStatus(h.cur), unix.TP_STATUS_KERNEL)
			h.block = nil
			h.cur = (h.cur + 1) % h.blocks
			continue
		}
		data, ci, ok := h.packet(h.off)
		h.left--
		if next := int(h.u32(h.off + hdrNext)); next != 0 {
			h.off += next
		} else {
			h.left = 0
		}
		if ok {
			return data, ci, nil
		}
	}
}

// packet copies the packet at off of the current block. Returns false
// for a packet to skip.
func (h *afHandle) packet(off int) ([]byte, gopacket.CaptureInfo, bool) {
	var ci gopacket.CaptureInfo
	snaplen := int(h.u32(off + hdrSnaplen))
	wirelen := int(h.u32(off + hdrLen))
	status := h.u32(off + hdrStatus)
	mac, nw := int(h.u16(off+hdrMac)), int(h.u16(off+hdrNet))
	sll := off + hdrSll
	pkttype := h.block[sll+10]
	hatype := binary.LittleEndian.Uint16(h.block[sll+8:])
	// outgoing packets on loopback come back as incoming ones
	if pkttype == packetOutgoing && hatype == arphrdLoopback {
		return nil, ci, false
	}
	start := off + mac
	if h.cooked {
		start = off + nw
	}
	if start+snaplen > len(h.block) {
		return nil, ci, false
	}
	payload := h.block[start : start+snaplen]
	var data []byte
	if h.cooked {
		// Linux cooked header (DLT_LINUX_SLL), as libpcap builds it
		halen := int(h.block[sll+11])
		if halen > 8 {
			halen = 8
		}
		data = make([]byte, 16+snaplen)
		binary.BigEndian.PutUint16(data[0:], uint16(pkttype))
		binary.BigEndian.PutUint16(data[2:], hatype)
		binary.BigEndian.PutUint16(data[4:], uint16(halen))
		copy(data[6:6+halen], h.block[sll+12:sll+12+halen])
		copy(data[14:16], h.block[sll+2:sll+4]) // protocol, network order
		copy(data[16:], payload)
		wirelen += 16
	} else {
		data = make([]byte, snaplen)
		copy(data, payload)
	}
	ts := time.Unix(int64(h.u32(off+hdrSec)), int64(h.u32(off+hdrNsec)))
	if m := h.match.Load(); m != nil && ts.UnixNano() <= h.matchUntil.Load() && !m.Match(data) {
		return nil, ci, false
	}
	// put back the VLAN tag the kernel took out of Ethernet frames
	if !h.cooked && status&unix.TP_STATUS_VLAN_VALID != 0 && len(data) >= 12 {
		tpid := uint16(0x8100)
		if status&tpStatusVlanTPIDValid != 0 {
			tpid = h.u16(off + hdrVlanTPI)
		}
		tagged := make([]byte, len(data)+4)
		copy(tagged, data[:12])
		binary.BigEndian.PutUint16(tagged[12:], tpid)
		binary.BigEndian.PutUint16(tagged[14:], uint16(h.u32(off+hdrVlanTCI)))
		copy(tagged[16:], data[12:])
		data = tagged
		wirelen += 4
	}
	ci.Timestamp = ts
	ci.CaptureLength = len(data)
	ci.Length = wirelen
	ci.InterfaceIndex = int(int32(binary.LittleEndian.Uint32(h.block[sll+4:])))
	return data, ci, true
}

func compileBPF(link int, expr string) (bpfMatcher, error) { return compileGoBPF(link, expr) }

// Devices returns the list of capture devices
func Devices() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, i := range ifaces {
		names = append(names, i.Name)
	}
	return append(names, "any"), nil
}

// Features returns the optional features compiled in
func Features() string {
	return " * Compiled with AF_PACKET live capture support (without libpcap).\n"
}

// captureStats returns the packets received and dropped by the kernel on
// the socket since it was opened. PACKET_STATISTICS resets the kernel
// counters on every read, so they are accumulated here.
func (h *afHandle) captureStats() (recv, drop uint64, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd >= 0 && !h.closed.Load() {
		if st, err := unix.GetsockoptTpacketStatsV3(h.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err == nil {
			h.statRecv += uint64(st.Packets)
			h.statDrop += uint64(st.Drops)
		}
	}
	return h.statRecv, h.statDrop, true
}
