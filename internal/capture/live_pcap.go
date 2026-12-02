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

//go:build cgo

package capture

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func openLive(dev string, bufferMB int) (*pcapHandle, int, error) {
	// The "any" device can't be set in promiscuous mode: libpcap only
	// returns a warning for it (PCAP_WARNING_PROMISC_NOTSUP), but gopacket
	// handles every activation warning as an error. Don't ask for it there,
	// and retry without promiscuous mode on other devices that refuse it.
	promisc := dev != "any"
	h, err := activateLive(dev, bufferMB, promisc)
	if err != nil && promisc {
		if h2, err2 := activateLive(dev, bufferMB, false); err2 == nil {
			h, err = h2, nil
		}
	}
	if err != nil {
		return nil, 0, err
	}
	return &pcapHandle{h}, int(h.LinkType()), nil
}

// bufferBytes converts a buffer size in MB to the byte count passed to
// libpcap, which takes a C int: bigger values are capped instead of
// overflowing into a negative size that libpcap silently ignores.
func bufferBytes(bufferMB int) int {
	b := int64(bufferMB) * 1024 * 1024
	if b > math.MaxInt32 {
		b = math.MaxInt32
	}
	return int(b)
}

func activateLive(dev string, bufferMB int, promisc bool) (*pcap.Handle, error) {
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
	if bufferMB > 0 {
		if err := in.SetBufferSize(bufferBytes(bufferMB)); err != nil {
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

func compileBPF(link int, expr string) (bpfMatcher, error) {
	return pcap.NewBPF(layers.LinkType(link), MaximumSnaplen, expr)
}

// Devices returns the list of capture devices
func Devices() ([]string, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range devs {
		names = append(names, d.Name)
	}
	return names, nil
}

// Features returns the optional features compiled in
func Features() string { return " * Compiled with libpcap live capture support.\n" }
