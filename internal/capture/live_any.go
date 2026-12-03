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

//go:build ((darwin || freebsd || openbsd || netbsd || dragonfly) && !libpcap) || (windows && (amd64 || 386))

package capture

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/google/gopacket"
)

// anyHandle captures on every interface that is up, as the Linux "any"
// device: one capture handle per interface (/dev/bpf on macOS and the
// BSDs, Npcap on Windows), with the packets turned into Linux cooked
// (DLT_LINUX_SLL) frames so they share one link type. VLAN tags are left
// out, as on Linux, so the copies of a packet seen on a VLAN interface and
// its parent are dropped as duplicates.
type anyHandle struct {
	subs  []liveHandle
	links []int
	ch    chan anyPacket
	done  chan struct{}
	once  sync.Once
}

type anyPacket struct {
	data []byte
	ci   gopacket.CaptureInfo
}

// openAnyOf opens every device of names with open and merges them. The
// devices that fail to open or have a link type we can't handle are left
// out; it fails only when none is left.
func openAnyOf(names []string, open func(dev string) (liveHandle, int, error)) (liveHandle, int, error) {
	h := &anyHandle{ch: make(chan anyPacket, 1024), done: make(chan struct{})}
	var firstErr error
	for _, name := range names {
		sub, link, err := open(name)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if DatalinkSize(link) < 0 {
			sub.Close()
			continue
		}
		h.subs = append(h.subs, sub)
		h.links = append(h.links, link)
	}
	if len(h.subs) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no interface is up")
		}
		return nil, 0, fmt.Errorf("Couldn't open device any: %v", firstErr)
	}
	var wg sync.WaitGroup
	for i := range h.subs {
		wg.Add(1)
		go func(sub liveHandle, link int) {
			defer wg.Done()
			h.read(sub, link)
		}(h.subs[i], h.links[i])
	}
	go func() {
		wg.Wait()
		close(h.ch)
	}()
	return h, dltLinuxSLL, nil
}

// read passes the packets of one interface on, until it is closed or
// fails (an interface that goes away)
func (h *anyHandle) read(sub liveHandle, link int) {
	for {
		data, ci, err := sub.ReadPacketData()
		if isTimeout(err) {
			select {
			case <-h.done:
				return
			default:
				continue
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				select {
				case <-h.done:
				default:
					fmt.Fprintf(os.Stderr, "Warning: capture on an interface stopped: %v\n", err)
				}
			}
			return
		}
		sll, wire := cookedFrame(link, data, ci.Length)
		if sll == nil {
			continue
		}
		ci.CaptureLength, ci.Length = len(sll), wire
		select {
		case h.ch <- anyPacket{sll, ci}:
		case <-h.done:
			return
		}
	}
}

func (h *anyHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	t := time.NewTimer(time.Second)
	defer t.Stop()
	select {
	case p, ok := <-h.ch:
		if !ok {
			return nil, gopacket.CaptureInfo{}, io.EOF
		}
		return p.data, p.ci, nil
	case <-h.done:
		return nil, gopacket.CaptureInfo{}, io.EOF
	case <-t.C:
		return nil, gopacket.CaptureInfo{}, errTimeout
	}
}

// SetBPFFilter sets the filter on every interface, for its own link type
func (h *anyHandle) SetBPFFilter(expr string) error {
	for _, sub := range h.subs {
		if err := sub.SetBPFFilter(expr); err != nil {
			return err
		}
	}
	// drop the packets that went through the previous filter
	for {
		select {
		case <-h.ch:
		default:
			return nil
		}
	}
}

func (h *anyHandle) Close() error {
	h.once.Do(func() { close(h.done) })
	for _, sub := range h.subs {
		sub.Close()
	}
	return nil
}

// captureStats sums the counters of the interfaces that report them
func (h *anyHandle) captureStats() (recv, drop uint64, ok bool) {
	for _, sub := range h.subs {
		if s, isStats := sub.(captureStatser); isStats {
			if r, d, k := s.captureStats(); k {
				recv, drop, ok = recv+r, drop+d, true
			}
		}
	}
	return recv, drop, ok
}
