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

package ui

import (
	"net"
	"sync"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

var (
	localMu      sync.Mutex
	localAddrs   map[string]bool
	localUpdated time.Time
)

// isLocalAddress returns true if the address belongs to one of the host
// network interfaces (sngrep address_is_local)
func isLocalAddress(addr packet.Address) bool {
	localMu.Lock()
	defer localMu.Unlock()
	if localAddrs == nil || time.Since(localUpdated) > 30*time.Second {
		localAddrs = make(map[string]bool)
		localUpdated = time.Now()
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					localAddrs[ipn.IP.String()] = true
				}
			}
		}
	}
	if ip := net.ParseIP(addr.IP); ip != nil {
		return localAddrs[ip.String()]
	}
	return localAddrs[addr.IP]
}
