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

//go:build (darwin || freebsd || openbsd || netbsd || dragonfly) && !libpcap

// Live capture on macOS and the BSDs without libpcap and cgo: a /dev/bpf
// device, with capture filters compiled to BPF by internal/pcapfilter and
// set with BIOCSETF. The default there; -tags libpcap (with cgo) uses
// libpcap instead.

package capture

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/sipcapture/sipgrep/internal/pcapfilter"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// readTimeout is how long a read waits for packets: they show up at most
// this late on quiet links
const readTimeout = 100 * time.Millisecond

var errTimeout = errors.New("capture timeout")

func isTimeout(err error) bool { return errors.Is(err, errTimeout) }

// bpfAlign is BPF_ALIGNMENT: records in a read buffer start at multiples
// of it
func bpfAlign() int {
	if runtime.GOOS == "darwin" {
		return 4 // sizeof(int32_t)
	}
	return int(unsafe.Sizeof(uintptr(0))) // sizeof(long)
}

// ioctlPtr calls an ioctl with a pointer argument. x/sys/unix exports
// pointer ioctls only for some types; the kernel takes the size of the
// argument from the request code, not from the Go type.
func ioctlPtr(fd int, req uint, arg unsafe.Pointer) error {
	return unix.IoctlSetWinsize(fd, req, (*unix.Winsize)(arg))
}

// bpfHandle is a /dev/bpf device bound to a network interface
type bpfHandle struct {
	mu     sync.Mutex // the fd and buffer, against Close
	closed atomic.Bool
	fd     int
	link   int
	buf    []byte
	n, off int // bytes read in buf, offset of the next record
}

func openBPFDevice() (int, error) {
	// FreeBSD, OpenBSD and NetBSD clone /dev/bpf; macOS has /dev/bpfN
	fd, err := unix.Open("/dev/bpf", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err == nil {
		return fd, nil
	}
	first := err
	for i := 0; i < 256; i++ {
		fd, err = unix.Open(fmt.Sprintf("/dev/bpf%d", i), unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return -1, err
		}
		if errors.Is(err, unix.ENOENT) {
			break
		}
	}
	if errors.Is(first, unix.ENOENT) {
		return -1, err
	}
	return -1, first
}

func openLive(dev string, bufferMB int) (liveHandle, int, error) {
	if dev == "any" {
		return openAny(bufferMB)
	}
	h, link, err := openOne(dev, bufferMB)
	if err != nil {
		return nil, 0, err
	}
	return h, link, nil
}

// openAny opens every interface that is up
func openAny(bufferMB int) (liveHandle, int, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, 0, fmt.Errorf("Couldn't open device any: %v", err)
	}
	var names []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 {
			names = append(names, iface.Name)
		}
	}
	return openAnyOf(names, func(dev string) (liveHandle, int, error) {
		h, link, err := openOne(dev, bufferMB)
		if err != nil {
			return nil, 0, err
		}
		return h, link, nil
	})
}

func openOne(dev string, bufferMB int) (*bpfHandle, int, error) {
	if _, err := net.InterfaceByName(dev); err != nil {
		return nil, 0, fmt.Errorf("Couldn't open device %s: %v", dev, err)
	}
	buffer := defaultBufferBytes
	if bufferMB > 0 {
		buffer = bufferBytes(bufferMB)
	}
	fd, err := openBPFDevice()
	if err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, 0, fmt.Errorf("Couldn't open device %s: %v (needs root or read access to /dev/bpf*)", dev, err)
		}
		return nil, 0, fmt.Errorf("Couldn't open device %s: %v", dev, err)
	}
	h := &bpfHandle{fd: fd}
	fail := func(what string, err error) (*bpfHandle, int, error) {
		unix.Close(fd)
		return nil, 0, fmt.Errorf("Couldn't activate capture on %s: %s: %v", dev, what, err)
	}
	// The buffer size is set before the interface. The kernel caps it
	// (sysctl debug.bpf_maxbufsize on macOS, net.bpf.maxbufsize on
	// FreeBSD), and refuses some sizes: retry with half the size, as
	// when memory is short.
	for size := buffer; ; size /= 2 {
		err = unix.IoctlSetPointerInt(fd, unix.BIOCSBLEN, size)
		if err == nil {
			if size != buffer {
				fmt.Fprintf(os.Stderr, "Warning: capture buffer of %s reduced to %d KB\n", dev, size/1024)
			}
			break
		}
		if size/2 < minBufferBytes {
			return fail("can't set buffer size", err)
		}
	}
	var ifr [64]byte
	copy(ifr[:unix.IFNAMSIZ-1], dev)
	if err := ioctlPtr(fd, unix.BIOCSETIF, unsafe.Pointer(&ifr[0])); err != nil {
		return fail("can't attach to the interface", err)
	}
	blen, err := unix.IoctlGetInt(fd, unix.BIOCGBLEN)
	if err != nil {
		return fail("can't get buffer size", err)
	}
	tv := unix.NsecToTimeval(readTimeout.Nanoseconds())
	if err := ioctlPtr(fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv)); err != nil {
		return fail("can't set read timeout", err)
	}
	link, err := unix.IoctlGetInt(fd, unix.BIOCGDLT)
	if err != nil {
		return fail("can't get the link type", err)
	}
	// a device that refuses promiscuous mode is captured without it
	_ = unix.IoctlSetInt(fd, unix.BIOCPROMISC, 0)
	h.link = link
	h.buf = make([]byte, blen)
	return h, link, nil
}

func (h *bpfHandle) Close() error {
	h.closed.Store(true)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd >= 0 {
		unix.Close(h.fd)
		h.fd = -1
	}
	return nil
}

// SetBPFFilter compiles the filter and sets it on the device, which
// flushes the packets that went through the previous one
func (h *bpfHandle) SetBPFFilter(expr string) error {
	link, err := pcapfilter.ForDLT(h.link, DatalinkSize(h.link))
	if err != nil {
		return err
	}
	prog, err := pcapfilter.Compile(expr, link)
	if err != nil {
		return err
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return err
	}
	insns := make([]unix.BpfInsn, len(raw))
	for i, r := range raw {
		insns[i] = unix.BpfInsn{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	p := unix.BpfProgram{Len: uint32(len(insns)), Insns: &insns[0]}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd < 0 {
		return errors.New("capture closed")
	}
	err = ioctlPtr(h.fd, unix.BIOCSETF, unsafe.Pointer(&p))
	runtime.KeepAlive(insns)
	if err != nil {
		return fmt.Errorf("can't set filter: %v", err)
	}
	h.n, h.off = 0, 0
	return nil
}

// ReadPacketData returns the next packet, a copy owned by the caller
func (h *bpfHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	hdrSize := int(unsafe.Sizeof(unix.BpfHdr{}))
	for {
		if h.closed.Load() || h.fd < 0 {
			return nil, gopacket.CaptureInfo{}, io.EOF
		}
		if h.off >= h.n {
			n, err := unix.Read(h.fd, h.buf)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
					return nil, gopacket.CaptureInfo{}, errTimeout
				}
				if h.closed.Load() {
					return nil, gopacket.CaptureInfo{}, io.EOF
				}
				return nil, gopacket.CaptureInfo{}, err
			}
			if n == 0 {
				return nil, gopacket.CaptureInfo{}, errTimeout
			}
			h.n, h.off = n, 0
		}
		if h.off+hdrSize > h.n {
			h.off = h.n
			continue
		}
		hdr := (*unix.BpfHdr)(unsafe.Pointer(&h.buf[h.off]))
		start := h.off + int(hdr.Hdrlen)
		end := start + int(hdr.Caplen)
		align := bpfAlign()
		h.off = (end + align - 1) &^ (align - 1)
		if end > h.n {
			h.off = h.n
			continue
		}
		data := make([]byte, end-start)
		copy(data, h.buf[start:end])
		ci := gopacket.CaptureInfo{
			Timestamp:     time.Unix(int64(hdr.Tstamp.Sec), int64(hdr.Tstamp.Usec)*1000),
			CaptureLength: len(data),
			Length:        int(hdr.Datalen),
		}
		return data, ci, nil
	}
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
	return " * Compiled with BPF device live capture support (without libpcap).\n"
}

// captureStats returns the packets received and dropped by the BPF device
// (BIOCGSTATS; the counters are cumulative)
func (h *bpfHandle) captureStats() (recv, drop uint64, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd < 0 || h.closed.Load() {
		return 0, 0, false
	}
	var st unix.BpfStat
	if err := ioctlPtr(h.fd, unix.BIOCGSTATS, unsafe.Pointer(&st)); err != nil {
		return 0, 0, false
	}
	return uint64(st.Recv), uint64(st.Drop), true
}
