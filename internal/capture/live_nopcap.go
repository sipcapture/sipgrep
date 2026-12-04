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

//go:build (libpcap || !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)) && !((cgo && !windows) || (windows && (amd64 || 386)))

package capture

import (
	"errors"

	"github.com/google/gopacket"
)

var errNoPcap = errors.New("live capture on this system requires libpcap (build with CGO_ENABLED=1)")

// Without cgo on systems that have no capture of our own, or with -tags
// libpcap and no cgo: files and HEP only. Windows on amd64 and 386 captures
// with Npcap without cgo (live_pcap_windows.go); gopacket has no Npcap
// bindings for Windows on arm64.

type pcapHandle struct{}

func (p *pcapHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return nil, gopacket.CaptureInfo{}, errNoPcap
}
func (p *pcapHandle) SetBPFFilter(string) error { return errNoPcap }
func (p *pcapHandle) Close() error              { return nil }

func openLive(dev string, bufferMB int) (*pcapHandle, int, error) { return nil, 0, errNoPcap }

func isTimeout(err error) bool { return false }

func compileBPF(link int, expr string) (bpfMatcher, error) { return compileGoBPF(link, expr) }

// Devices returns the list of capture devices
func Devices() ([]string, error) { return nil, errNoPcap }

// Features returns the optional features compiled in
func Features() string { return " * Compiled WITHOUT libpcap: only file and HEP input available.\n" }
