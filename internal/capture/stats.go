/*
 * sipgrep - SIP messages flow viewer
 *
 * Copyright (C) 2014-2026 Homer Project (http://www.sipcapture.org)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package capture

import "github.com/sipcapture/sipgrep/internal/metrics"

// Packet and byte counters of each source type, looked up once
var (
	mDevicePackets = metrics.Packets.With(metrics.SourceDevice)
	mDeviceBytes   = metrics.Bytes.With(metrics.SourceDevice)
	mFilePackets   = metrics.Packets.With(metrics.SourceFile)
	mFileBytes     = metrics.Bytes.With(metrics.SourceFile)
	mHEPPackets    = metrics.Packets.With(metrics.SourceHEP)
	mHEPBytes      = metrics.Bytes.With(metrics.SourceHEP)
)

// captureStatser is a live capture handle that reports the packets the
// kernel (or libpcap) received and dropped
type captureStatser interface {
	captureStats() (recv, drop uint64, ok bool)
}

// DeviceStats are the kernel counters of a live capture device
type DeviceStats struct {
	Device         string
	Received, Drop uint64
}

// KernelStats returns the kernel counters of the live capture devices
// that report them
func KernelStats() []DeviceStats {
	sourcesLock.Lock()
	srcs := append([]*Source(nil), cfg.sources...)
	sourcesLock.Unlock()
	var out []DeviceStats
	for _, s := range srcs {
		st, isStats := s.live.(captureStatser)
		if !isStats {
			continue
		}
		if recv, drop, ok := st.captureStats(); ok {
			out = append(out, DeviceStats{Device: s.device, Received: recv, Drop: drop})
		}
	}
	return out
}

func init() {
	sample := func(drop bool) func() []metrics.Sample {
		return func() []metrics.Sample {
			var out []metrics.Sample
			for _, d := range KernelStats() {
				v := d.Received
				if drop {
					v = d.Drop
				}
				out = append(out, metrics.Sample{Labels: []string{d.Device}, Value: float64(v)})
			}
			return out
		}
	}
	metrics.Default.CounterFunc("sipgrep_capture_kernel_received_total",
		"Packets received by the kernel capture socket of a live device (AF_PACKET, /dev/bpf or libpcap statistics).",
		sample(false), "device")
	metrics.Default.CounterFunc("sipgrep_capture_kernel_dropped_total",
		"Packets dropped by the kernel because the capture buffer (-B) was full.",
		sample(true), "device")
}
