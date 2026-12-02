//go:build cgo

package capture

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func openLive(dev string, bufferMB int) (*pcapHandle, int, error) {
	in, err := pcap.NewInactiveHandle(dev)
	if err != nil {
		return nil, 0, fmt.Errorf("Couldn't open device %s: %v", dev, err)
	}
	defer in.CleanUp()
	if err := in.SetSnapLen(MaximumSnaplen); err != nil {
		return nil, 0, fmt.Errorf("Error setting snaplen on %s: %v", dev, err)
	}
	if err := in.SetPromisc(true); err != nil {
		return nil, 0, fmt.Errorf("Error setting promiscuous mode on %s: %v", dev, err)
	}
	if err := in.SetTimeout(time.Second); err != nil {
		return nil, 0, fmt.Errorf("Error setting capture timeout on %s: %v", dev, err)
	}
	if bufferMB > 0 {
		if err := in.SetBufferSize(bufferMB * 1024 * 1024); err != nil {
			return nil, 0, fmt.Errorf("Error setting capture buffer size on %s: %v", dev, err)
		}
	}
	h, err := in.Activate()
	if err != nil {
		return nil, 0, fmt.Errorf("Couldn't activate capture: %v", err)
	}
	return &pcapHandle{h}, int(h.LinkType()), nil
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
