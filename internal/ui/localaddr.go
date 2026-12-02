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
