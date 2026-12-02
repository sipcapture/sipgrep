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

//go:build windows && (amd64 || 386)

// Live capture on Windows with Npcap (https://npcap.com). gopacket loads
// wpcap.dll from System32\Npcap at run time, so the binary is built
// without cgo and without the Npcap SDK; without Npcap installed it still
// reads capture files and HEP. Npcap has no "any" device: it is made here
// by merging every connected adapter (live_any.go). Devices can be named
// as Npcap does (\Device\NPF_{GUID}), by their Windows name ("Ethernet",
// "Wi-Fi"), their description, one of their IP addresses, their number in
// the list, or "lo"/"loopback" for the Npcap loopback adapter.

package capture

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unsafe"

	"github.com/google/gopacket/pcap"
	"golang.org/x/sys/windows"
)

const (
	pcapIfLoopback        = 0x00000001
	pcapIfConnStatusMask  = 0x00000030
	pcapIfConnDisconnects = 0x00000020

	// GAA_FLAG_INCLUDE_ALL_INTERFACES
	gaaFlagIncludeAllInterfaces = 0x100
)

var errNoNpcap = fmt.Errorf("Npcap is not installed: install it from https://npcap.com to capture live traffic (files with -I and HEP with -L work without it)")

func loadPcap() error {
	if pcap.LoadWinPCAP() != nil {
		return errNoNpcap
	}
	return nil
}

// npcapDevice is a capture device with the names it can be given by
type npcapDevice struct {
	pcap.Interface
	friendly string // Windows adapter name, like "Ethernet"
}

func npcapDevices() ([]npcapDevice, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	friendly := adapterNames()
	out := make([]npcapDevice, 0, len(devs))
	for _, d := range devs {
		nd := npcapDevice{Interface: d}
		if i := strings.Index(d.Name, "NPF_"); i >= 0 {
			nd.friendly = friendly[strings.ToLower(d.Name[i+4:])]
		}
		if nd.friendly == "" && d.Flags&pcapIfLoopback != 0 {
			nd.friendly = "loopback"
		}
		out = append(out, nd)
	}
	return out, nil
}

// adapterNames maps the lower case adapter GUID ({...}) to the Windows
// name of the adapter
func adapterNames() map[string]string {
	names := map[string]string{}
	size := uint32(15000)
	for try := 0; try < 3; try++ {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, gaaFlagIncludeAllInterfaces, 0, aa, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return names
		}
		for ; aa != nil; aa = aa.Next {
			guid := strings.ToLower(windows.BytePtrToString(aa.AdapterName))
			names[guid] = windows.UTF16PtrToString(aa.FriendlyName)
		}
		return names
	}
	return names
}

// findDevice finds the device a user named, or nil
func findDevice(devs []npcapDevice, dev string) *npcapDevice {
	if n, err := strconv.Atoi(dev); err == nil && n >= 1 && n <= len(devs) {
		return &devs[n-1]
	}
	ip := net.ParseIP(dev)
	low := strings.ToLower(dev)
	for i := range devs {
		d := &devs[i]
		if strings.EqualFold(d.Name, dev) || strings.EqualFold(d.friendly, dev) || strings.EqualFold(d.Description, dev) {
			return d
		}
		if (low == "lo" || low == "loopback") && d.Flags&pcapIfLoopback != 0 {
			return d
		}
		if ip != nil {
			for _, a := range d.Addresses {
				if a.IP.Equal(ip) {
					return d
				}
			}
		}
		// the GUID alone, with or without braces
		if g := strings.Trim(low, "{}"); len(g) == 36 && strings.Contains(strings.ToLower(d.Name), "{"+g+"}") {
			return d
		}
	}
	return nil
}

func listDevices(devs []npcapDevice) string {
	var b strings.Builder
	for i, d := range devs {
		name := d.friendly
		if name == "" {
			name = d.Description
		}
		var ips []string
		for _, a := range d.Addresses {
			ips = append(ips, a.IP.String())
		}
		fmt.Fprintf(&b, "\n  %d. %s  %s", i+1, d.Name, name)
		if d.friendly != "" && d.Description != "" && d.Description != d.friendly {
			fmt.Fprintf(&b, " (%s)", d.Description)
		}
		if len(ips) > 0 {
			fmt.Fprintf(&b, " [%s]", strings.Join(ips, " "))
		}
	}
	return b.String()
}

// openSpecial opens "any" and resolves the device names
func openSpecial(dev string, bufferMB int) (liveHandle, int, bool, error) {
	devs, err := npcapDevices()
	if err != nil {
		return nil, 0, true, fmt.Errorf("Couldn't open device %s: %v", dev, err)
	}
	open := func(name string) (liveHandle, int, error) {
		h, link, err := openPcap(name, bufferMB)
		if err != nil {
			return nil, 0, err
		}
		return h, link, nil
	}
	if strings.EqualFold(dev, "any") {
		var names []string
		for _, d := range devs {
			if d.Flags&pcapIfConnStatusMask == pcapIfConnDisconnects {
				continue
			}
			// adapters with no address (WAN miniports...) see nothing
			if len(d.Addresses) == 0 && d.Flags&pcapIfLoopback == 0 {
				continue
			}
			names = append(names, d.Name)
		}
		h, link, err := openAnyOf(names, open)
		return h, link, true, err
	}
	d := findDevice(devs, dev)
	if d == nil {
		return nil, 0, true, fmt.Errorf("Couldn't open device %s: no such device; the devices are:%s\n  any (all of them)", dev, listDevices(devs))
	}
	h, link, err := open(d.Name)
	return h, link, true, err
}

// Devices returns the list of capture devices
func Devices() ([]string, error) {
	if err := loadPcap(); err != nil {
		return nil, err
	}
	devs, err := npcapDevices()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range devs {
		names = append(names, d.Name)
	}
	return append(names, "any"), nil
}

// Features returns the optional features compiled in
func Features() string {
	if loadPcap() != nil {
		return " * Compiled with Npcap live capture support (Npcap not installed: only file and HEP input available).\n"
	}
	return " * Compiled with Npcap live capture support (" + pcap.Version() + ").\n"
}
