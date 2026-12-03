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

package metrics

import (
	"time"

	"github.com/sipcapture/sipgrep/internal/version"
)

// Default is the registry of the sipgrep capture and SIP pipeline, served
// by --metrics. The counters below are updated by the capture and sip
// packages; the gauges that need the call list are added by the main
// program when the server is started.
var Default = NewRegistry()

// Source labels of the capture counters
const (
	SourceDevice = "device"
	SourceFile   = "file"
	SourceHEP    = "hep"
)

var (
	// Packets read from a capture source, after the capture filter
	Packets = Default.CounterVec("sipgrep_capture_packets_total",
		"Packets read from capture sources (after the BPF filter), by source type: device, file or hep.", "source")
	// Bytes of the packets above (frame length on the wire)
	Bytes = Default.CounterVec("sipgrep_capture_bytes_total",
		"Bytes of the packets read from capture sources (original frame length), by source type.", "source")
	// Duplicate frames dropped by capture.dedup (e.g. -d any)
	Duplicates = Default.Counter("sipgrep_capture_duplicates_total",
		"Duplicate frames dropped by capture.dedup (the same packet seen on several interfaces of -d any).")
	// HEP packets that could not be decoded
	HEPInvalid = Default.Counter("sipgrep_hep_invalid_total",
		"HEP/EEP packets received on -L that could not be decoded.")
	// HEP packets already received from another capture agent
	HEPDuplicates = Default.Counter("sipgrep_hep_duplicates_total",
		"HEP packets dropped as duplicates of a packet already received from another capture agent.")

	// SIP requests by method
	SIPRequests = Default.CounterVec("sipgrep_sip_requests_total",
		"SIP requests seen, by method (unknown methods are counted as OTHER). Counted before the match expression and -c filters.", "method")
	// SIP responses by status code
	SIPResponses = Default.CounterVec("sipgrep_sip_responses_total",
		"SIP responses seen, by status code. Counted before the match expression and -c filters.", "code")
	// SIP retransmissions
	SIPRetransmissions = Default.Counter("sipgrep_sip_retransmissions_total",
		"SIP messages of stored dialogs detected as retransmissions.")
	// Dialogs created and rotated out
	DialogsCreated = Default.Counter("sipgrep_dialogs_created_total",
		"Dialogs (Call-IDs) stored, after the match expression and -c filters.")
	DialogsRotated = Default.Counter("sipgrep_dialogs_rotated_total",
		"Dialogs removed to make room for new ones when the capture limit (-l) was reached.")
	DialogsEvicted = Default.Counter("sipgrep_dialogs_evicted_total",
		"Dialogs removed to keep the stored calls under the memory budget (--memory-limit).")

	// RTP/RTCP packets matched to a stream of a call
	RTPPackets = Default.Counter("sipgrep_rtp_packets_total",
		"RTP/RTCP packets matched to a media stream announced in SDP.")
)

var startTime = time.Now()

func init() {
	Default.GaugeFunc("sipgrep_build_info", "Version of the running sipgrep, always 1.",
		func() []Sample { return []Sample{{Labels: []string{version.Version, version.Commit}, Value: 1}} },
		"version", "commit")
	Default.GaugeFunc("sipgrep_start_time_seconds", "Start time of sipgrep, in seconds since the Unix epoch.",
		func() []Sample { return []Sample{{Value: float64(startTime.Unix())}} })
}
