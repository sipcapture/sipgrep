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

//go:build (libpcap || !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)) && ((cgo && !windows) || (windows && (amd64 || 386)))

// Live capture with libpcap: with -tags libpcap, and by default on the
// systems without a capture of our own (Windows with Npcap, Solaris,
// illumos). Linux uses AF_PACKET (live_afpacket_linux.go), macOS and the
// BSDs /dev/bpf (live_bpf_bsd.go).
//
// On Windows gopacket needs no cgo: it loads Npcap's wpcap.dll at run time
// (live_pcap_windows.go), so the binary is built with CGO_ENABLED=0 and
// needs only Npcap installed to capture. Elsewhere it links libpcap with
// cgo (live_pcap_cgo.go).

package capture

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// errTimeout is what a read returns when no packet came within the
// timeout (also returned by the merged "any" device on Windows)
var errTimeout error = pcap.NextErrorTimeoutExpired

func openLive(dev string, bufferMB int) (liveHandle, int, error) {
	if err := loadPcap(); err != nil {
		return nil, 0, fmt.Errorf("Couldn't open device %s: %v", dev, err)
	}
	if h, link, ok, err := openSpecial(dev, bufferMB); ok {
		return h, link, err
	}
	h, link, err := openPcap(dev, bufferMB)
	if err != nil {
		return nil, 0, err
	}
	return h, link, nil
}

// openPcap opens a capture device with libpcap
func openPcap(dev string, bufferMB int) (*pcapHandle, int, error) {
	// The "any" device can't be set in promiscuous mode: libpcap only
	// returns a warning for it (PCAP_WARNING_PROMISC_NOTSUP), but gopacket
	// handles every activation warning as an error. Don't ask for it there,
	// and retry without promiscuous mode on other devices that refuse it.
	promisc := dev != "any"
	buffer := 0
	if bufferMB > 0 {
		buffer = bufferBytes(bufferMB)
	}
	h, err := activateLive(dev, buffer, promisc)
	if err != nil && promisc {
		if h2, err2 := activateLive(dev, buffer, false); err2 == nil {
			h, err = h2, nil
		} else if isNoMemory(err2) {
			promisc, err = false, err2
		}
	}
	// The kernel may refuse the memory of the capture ring (sngrep #426:
	// "can't mmap rx ring: Cannot allocate memory"), with a big -B or on
	// small or busy hosts. Retry with half the buffer each time.
	if err != nil && isNoMemory(err) {
		size := buffer
		if size == 0 {
			size = defaultBufferBytes
		}
		for size /= 2; err != nil && isNoMemory(err) && size >= minBufferBytes; size /= 2 {
			if h, err = activateLive(dev, size, promisc); err == nil {
				fmt.Fprintf(os.Stderr, "Warning: capture buffer of %s reduced to %d KB: not enough memory\n", dev, size/1024)
			}
		}
	}
	if err != nil {
		return nil, 0, err
	}
	return &pcapHandle{h}, untruncLinkType(int(h.LinkType())), nil
}

// activateLive opens dev with a buffer of the given bytes (0 = libpcap
// default)
func activateLive(dev string, buffer int, promisc bool) (*pcap.Handle, error) {
	in, err := pcap.NewInactiveHandle(dev)
	if err != nil {
		return nil, fmt.Errorf("Couldn't open device %s: %v", dev, err)
	}
	defer in.CleanUp()
	if err := in.SetSnapLen(MaximumSnaplen); err != nil {
		return nil, fmt.Errorf("Error setting snaplen on %s: %v", dev, err)
	}
	if err := in.SetPromisc(promisc); err != nil {
		return nil, fmt.Errorf("Error setting promiscuous mode on %s: %v", dev, err)
	}
	if err := in.SetTimeout(time.Second); err != nil {
		return nil, fmt.Errorf("Error setting capture timeout on %s: %v", dev, err)
	}
	if buffer > 0 {
		if err := in.SetBufferSize(buffer); err != nil {
			return nil, fmt.Errorf("Error setting capture buffer size on %s: %v", dev, err)
		}
	}
	h, err := in.Activate()
	if err != nil {
		return nil, fmt.Errorf("Couldn't activate capture: %v", err)
	}
	return h, nil
}

// pcapHandle wraps a libpcap handle
type pcapHandle struct{ h *pcap.Handle }

func (p *pcapHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return p.h.ReadPacketData()
}

func (p *pcapHandle) SetBPFFilter(expr string) error { return p.h.SetBPFFilter(expr) }

func (p *pcapHandle) Close() error { p.h.Close(); return nil }

func isTimeout(err error) bool {
	return errors.Is(err, pcap.NextErrorTimeoutExpired)
}

// compileBPF compiles the filter of capture files with libpcap, or without
// it when it can't be loaded (Windows without Npcap)
func compileBPF(link int, expr string) (bpfMatcher, error) {
	if loadPcap() != nil {
		return compileGoBPF(link, expr)
	}
	if link > 0xff {
		// layers.LinkType is a uint8: libpcap would get a wrong link type
		return compileGoBPF(link, expr)
	}
	dlt := link
	if dlt == ltRaw {
		dlt = dltRaw // libpcap takes the DLT, not the file's LINKTYPE_RAW
	}
	m, err := pcap.NewBPF(layers.LinkType(dlt), MaximumSnaplen, expr)
	if err != nil {
		// e.g. "vlan" on Linux cooked captures, which libpcap refuses and
		// the Go filter compiler handles
		if gm, gerr := compileGoBPF(link, expr); gerr == nil {
			return gm, nil
		}
		return nil, err
	}
	return m, nil
}

// captureStats returns the packets received and dropped as libpcap reports
// them
func (p *pcapHandle) captureStats() (recv, drop uint64, ok bool) {
	st, err := p.h.Stats()
	if err != nil {
		return 0, 0, false
	}
	return uint64(st.PacketsReceived), uint64(st.PacketsDropped + st.PacketsIfDropped), true
}
