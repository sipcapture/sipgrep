//go:build !cgo

package capture

import (
	"errors"

	"github.com/google/gopacket"
)

var errNoPcap = errors.New("live capture and BPF filters require libpcap (build with CGO_ENABLED=1)")

type pcapHandle struct{}

func (p *pcapHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return nil, gopacket.CaptureInfo{}, errNoPcap
}
func (p *pcapHandle) SetBPFFilter(string) error { return errNoPcap }
func (p *pcapHandle) Close() error              { return nil }

func openLive(dev string, bufferMB int) (*pcapHandle, int, error) { return nil, 0, errNoPcap }

func isTimeout(err error) bool { return false }

func compileBPF(link int, expr string) (bpfMatcher, error) { return nil, errNoPcap }

// Devices returns the list of capture devices
func Devices() ([]string, error) { return nil, errNoPcap }

// Features returns the optional features compiled in
func Features() string { return " * Compiled WITHOUT libpcap: only file and HEP input available.\n" }
