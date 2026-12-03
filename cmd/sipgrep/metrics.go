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

package main

import (
	"sync"

	"github.com/sipcapture/sipgrep/internal/metrics"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// callStates are the call state label values, in sip.CallState order
var callStates = []struct {
	state int
	label string
}{
	{sip.CallStateCallSetup, "call_setup"},
	{sip.CallStateInCall, "in_call"},
	{sip.CallStateCancelled, "cancelled"},
	{sip.CallStateRejected, "rejected"},
	{sip.CallStateDiverted, "diverted"},
	{sip.CallStateBusy, "busy"},
	{sip.CallStateCompleted, "completed"},
}

// storageSnapshot counts the stored dialogs, INVITE calls by state and
// RTP streams, under the packet lock
type storageSnapshot struct {
	dialogs, streams, activeStreams int
	memory                          int64
	states                          map[int]int
}

func snapshotStorage() storageSnapshot {
	s := storageSnapshot{states: map[int]int{}}
	packet.Lock()
	defer packet.Unlock()
	calls := sip.Calls()
	s.dialogs = len(calls)
	s.memory = sip.MemUsage()
	for _, c := range calls {
		if c.State != 0 {
			s.states[c.State]++
		}
		s.streams += len(c.Streams)
		for _, st := range c.Streams {
			if st.IsActive() {
				s.activeStreams++
			}
		}
	}
	return s
}

var registerStorageMetrics sync.Once

// startMetrics registers the gauges of the dialog storage and starts the
// --metrics HTTP server
func startMetrics(arg string) (*metrics.Server, error) {
	addr, err := metrics.ListenAddr(arg)
	if err != nil {
		return nil, err
	}
	registerStorageMetrics.Do(func() {
		// one snapshot serves all the gauges of a scrape: they are
		// collected in order, the first one takes it
		var (
			mu   sync.Mutex
			last storageSnapshot
		)
		take := func() storageSnapshot {
			mu.Lock()
			defer mu.Unlock()
			last = snapshotStorage()
			return last
		}
		cached := func() storageSnapshot {
			mu.Lock()
			defer mu.Unlock()
			return last
		}
		r := metrics.Default
		r.GaugeFunc("sipgrep_dialogs",
			"Dialogs (Call-IDs) stored now (bounded by the capture limit -l).",
			func() []metrics.Sample { return []metrics.Sample{{Value: float64(take().dialogs)}} })
		r.GaugeFunc("sipgrep_calls",
			"Stored INVITE dialogs by call state; call_setup and in_call are the active calls.",
			func() []metrics.Sample {
				s := cached()
				out := make([]metrics.Sample, 0, len(callStates))
				for _, cs := range callStates {
					out = append(out, metrics.Sample{Labels: []string{cs.label}, Value: float64(s.states[cs.state])})
				}
				return out
			}, "state")
		r.GaugeFunc("sipgrep_stored_bytes",
			"Estimated memory held by the stored calls (what --memory-limit bounds).",
			func() []metrics.Sample { return []metrics.Sample{{Value: float64(cached().memory)}} })
		r.GaugeFunc("sipgrep_rtp_streams",
			"RTP/RTCP streams of the stored dialogs.",
			func() []metrics.Sample { return []metrics.Sample{{Value: float64(cached().streams)}} })
		r.GaugeFunc("sipgrep_rtp_streams_active",
			"RTP/RTCP streams that received packets in the last seconds.",
			func() []metrics.Sample { return []metrics.Sample{{Value: float64(cached().activeStreams)}} })
	})
	return metrics.Default.Serve(addr)
}
