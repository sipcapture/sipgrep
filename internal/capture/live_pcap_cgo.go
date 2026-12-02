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

//go:build (libpcap || !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)) && cgo && !windows

package capture

import "github.com/google/gopacket/pcap"

// libpcap linked with cgo: always there, and its "any" device and device
// names are used as they are

func loadPcap() error { return nil }

func openSpecial(dev string, bufferMB int) (liveHandle, int, bool, error) { return nil, 0, false, nil }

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
