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

package cli

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sipcapture/sipgrep/internal/capture"
	"github.com/sipcapture/sipgrep/internal/metrics"
	"github.com/sipcapture/sipgrep/internal/packet"
	"github.com/sipcapture/sipgrep/internal/sip"
)

// dialog termination reasons (mirrors sipgrep 2.x)
const (
	termNone = iota
	termCancel
	termBye
	term4xx
	term5xx
	term6xx
	termAuth
	termMoved
	termReg200
	termReg6xx
)

type dialog struct {
	callID     string
	kind       string // transaction kind: Call / Registration / ...
	initCSeq   uint32
	term       int
	termCode   int
	registered bool
	cdrInit    time.Time
	cdrRing    time.Time
	cdrConn    time.Time
	cdrDisc    time.Time
	lastSeen   time.Time // timestamp of the last message of the dialog
	seq        int       // creation order, tie-breaker for the report sort
	from, to   string
	ua         string
	removeAt   int64 // unix time to purge, 0 when live
}

type statRow struct {
	key   string
	orig  string
	cseq  string
	count int
	req   bool
}

type state struct {
	o       *options
	m       *matcher
	dumper  *capture.Dumper
	tsDelta bool
	live    bool

	dialogs   map[string]*dialog
	statTable map[string]*statRow

	start         time.Time
	writeDeadline time.Time
	lastStatsDump time.Time
	fileCounter   int

	matchCount     int
	afterRemaining int
	dialogSeq      int

	json *jsonWriter // structured output (--output ndjson|json), nil for text

	prevTS      time.Time
	prevDelayTS time.Time
	haveDelay   bool

	stopped atomic.Bool
}

// handle receives every reassembled packet from the capture pipeline.
func (st *state) handle(pkt *packet.Packet) {
	if st.stopped.Load() {
		return
	}
	payload := pkt.Payload
	if len(payload) == 0 || !isAlpha(payload[0]) {
		return
	}
	now := timeNow()

	// Auto-stop conditions (-q).
	if st.autoStop(now) {
		st.stopped.Store(true)
		return
	}

	// HEP duplication (-H) happens for every SIP-ish packet, before matching.
	if st.o.homerURL != "" {
		capture.EEPSend(pkt)
	}

	// Statistics exit timer (-z).
	if st.o.stats && st.statsExit(now) {
		st.stopped.Store(true)
		return
	}

	// -D offline replay at recorded intervals.
	if !st.live && st.o.delay {
		st.replayDelay(pkt.Time())
	}

	cap := len(payload)
	if st.o.limitLen > 0 && cap > st.o.limitLen {
		cap = st.o.limitLen
	}

	matchedAny := false
	off := 0
	for off < cap {
		seg := payload[off:cap]
		msgLen := messageLen(seg)
		if msgLen <= 0 || msgLen > len(seg) {
			msgLen = len(seg)
		}
		msg := seg[:msgLen]
		off += msgLen

		// Reactive friendly-scanner defence (-J/-j): if this message comes
		// from a scanner with the watched User-Agent, reply to its own source
		// with the SipVicious stop packet.
		if st.o.killUA != "" {
			if p := parseSIP(msg); p.ua != "" && strings.Contains(p.ua, st.o.killUA) {
				if st.o.quiet < 3 {
					fmt.Fprintf(st.o.info(), "Killing friendly scanner [%s]...\n", st.o.killUA)
				}
				st.sendStop(pkt.Src)
			}
		}

		print, abort := st.process(pkt, msg, now)
		if abort {
			return
		}
		if print {
			matchedAny = true
			if st.o.quiet < 3 {
				st.emitMessage(pkt, msg, false)
			}
			st.matchCount++
			if st.o.maxMatches > 0 && st.matchCount >= st.o.maxMatches {
				st.dump(pkt)
				st.stopped.Store(true)
				return
			}
		}
	}

	// -A trailing context: print following packets for a while.
	if matchedAny {
		st.afterRemaining = st.o.matchAfter
	} else if st.afterRemaining > 0 {
		st.afterRemaining--
		if st.o.quiet < 3 {
			st.emitMessage(pkt, payload[:cap], true)
		}
		matchedAny = true
	}

	if matchedAny {
		st.dump(pkt)
	}
}

// process does the dialog/stat bookkeeping for one SIP message and reports
// whether it should be printed and whether the rest of the packet must be
// skipped (abort).
func (st *state) process(pkt *packet.Packet, msg []byte, now time.Time) (print, abort bool) {
	ts := pkt.Time()

	if !st.o.dialogMatch {
		if st.o.stats || st.o.metricsAddr != "" {
			p := parseSIP(msg)
			countMetrics(p)
			if st.o.stats {
				st.updateStats(p)
			}
		}
		return st.m.match(msg), false
	}

	p := parseSIP(msg)
	countMetrics(p)
	if st.o.stats {
		st.updateStats(p)
	}
	if p.callID == "" {
		// No Call-ID: fall back to a plain grep match.
		return st.m.match(msg), false
	}

	d := st.dialogs[p.callID]
	if d != nil {
		st.updateDialog(d, p, ts)
		if st.o.cleanup {
			st.purgeDialogs(now.Unix())
		}
		return true, false
	}

	// Unknown Call-ID: only start a dialog when the message matches.
	if !st.m.match(msg) {
		return false, true
	}
	if p.isRequest {
		st.startDialog(p, ts)
	}
	return true, false
}

func (st *state) startDialog(p sipInfo, ts time.Time) {
	kind := ""
	switch p.method {
	case "INVITE":
		kind = "Call"
	case "REGISTER":
		kind = "Registration"
	case "NOTIFY":
		kind = "Notify"
	case "OPTIONS":
		kind = "Options"
	case "SUBSCRIBE":
		kind = "Subscribe"
	case "PUBLISH":
		kind = "Publish"
	default:
		return // ACK / BYE / CANCEL without a prior dialog: nothing to start
	}
	st.dialogSeq++
	st.dialogs[p.callID] = &dialog{
		seq:      st.dialogSeq,
		lastSeen: ts,
		callID:   p.callID,
		kind:     kind,
		initCSeq: p.cseqNum,
		from:     p.from,
		to:       p.to,
		ua:       p.ua,
		cdrInit:  ts,
	}
}

func (st *state) updateDialog(d *dialog, p sipInfo, ts time.Time) {
	if ts.After(d.lastSeen) {
		d.lastSeen = ts
	}
	if !p.isRequest { // response
		switch p.cseqMethod {
		case "INVITE":
			switch p.reply / 100 {
			case 1:
				if p.reply >= 180 {
					d.cdrRing = ts
				}
			case 2:
				d.cdrConn = ts
			case 3:
				if p.reply == 386 {
					d.term, d.termCode, d.cdrDisc = termMoved, p.reply, ts
				}
			case 4:
				d.termCode = p.reply
				switch p.reply {
				case 401, 407:
					d.term = termAuth
				case 487:
					d.term = termCancel
				default:
					d.term = term4xx
				}
				d.cdrDisc = ts
			case 5:
				d.term, d.termCode, d.cdrDisc = term5xx, p.reply, ts
			case 6:
				d.term, d.termCode, d.cdrDisc = term6xx, p.reply, ts
			}
		case "REGISTER":
			switch p.reply / 100 {
			case 2:
				d.cdrConn, d.term, d.termCode, d.registered = ts, termReg200, p.reply, true
			case 3, 4:
				d.termCode = p.reply
				if p.reply == 401 || p.reply == 407 {
					d.term = termAuth
				} else {
					d.term = term4xx
				}
				d.cdrDisc = ts
			case 5:
				d.term, d.termCode, d.cdrDisc = term5xx, p.reply, ts
			case 6:
				d.term, d.termCode, d.cdrDisc = termReg6xx, p.reply, ts
			}
		}
		st.maybeScheduleRemove(d)
		return
	}

	switch p.method {
	case "INVITE":
		if !p.hasToTag && d.initCSeq < p.cseqNum { // re-INVITE / new transaction
			d.initCSeq = p.cseqNum
			d.cdrInit, d.cdrRing, d.cdrConn, d.cdrDisc = ts, time.Time{}, time.Time{}, time.Time{}
			d.term, d.termCode = termNone, 0
		}
	case "REGISTER":
		if d.initCSeq < p.cseqNum {
			d.initCSeq = p.cseqNum
			d.cdrInit, d.cdrRing, d.cdrConn, d.cdrDisc = ts, time.Time{}, time.Time{}, time.Time{}
			d.term, d.termCode, d.registered = termNone, 0, false
		}
	case "BYE":
		d.cdrDisc, d.term, d.termCode = ts, termBye, 900
	case "CANCEL":
		d.cdrDisc, d.term = ts, termCancel
	}
	st.maybeScheduleRemove(d)
}

func (st *state) maybeScheduleRemove(d *dialog) {
	if d.term != termNone && d.removeAt == 0 {
		d.removeAt = timeNow().Unix() + 5
	} else if d.term == termNone {
		d.removeAt = 0
	}
}

func (st *state) purgeDialogs(now int64) {
	for id, d := range st.dialogs {
		if d.removeAt != 0 && d.removeAt < now {
			if st.o.report {
				st.printReport(d)
			}
			delete(st.dialogs, id)
		}
	}
}

// finish flushes any pending statistics and the dialog report.
func (st *state) finish() {
	if st.dumper != nil {
		st.dumper.Flush()
		st.dumper.Close()
	}
	if st.o.stats {
		st.dumpStats(st.lastStatsUnix(), timeNow().Unix())
	} else if st.o.report {
		for _, d := range st.sortedDialogs() {
			st.printReport(d)
		}
	}
	if st.json != nil {
		st.json.close()
	}
}

func (st *state) sortedDialogs() []*dialog {
	ds := make([]*dialog, 0, len(st.dialogs))
	for _, d := range st.dialogs {
		ds = append(ds, d)
	}
	sort.Slice(ds, func(i, j int) bool {
		// Whole seconds keep the sipgrep 2.x order; the creation order makes
		// ties deterministic.
		a, b := ds[i].cdrInit.Unix(), ds[j].cdrInit.Unix()
		if a != b {
			return a < b
		}
		return ds[i].seq < ds[j].seq
	})
	return ds
}

func (st *state) lastStatsUnix() int64 {
	if st.lastStatsDump.IsZero() {
		return st.start.Unix()
	}
	return st.lastStatsDump.Unix()
}

func (st *state) dump(pkt *packet.Packet) {
	if st.dumper != nil {
		st.rotateDump()
		st.dumper.WritePacket(pkt)
		st.dumper.Flush()
	}
}

// rotateDump implements the -Q split condition (duration/filesize).
func (st *state) rotateDump() {
	if st.o.splitType == condNone || st.dumper == nil {
		return
	}
	now := timeNow()
	split := false
	switch st.o.splitType {
	case condDuration:
		if !now.Before(st.writeDeadline) {
			st.writeDeadline = st.writeDeadline.Add(time.Duration(st.o.splitValue) * time.Second)
			split = true
		}
	case condFilesize:
		if st.dumper.Size() >= int64(st.o.splitValue)*1024 {
			split = true
		}
	}
	if !split {
		return
	}
	st.dumper.Flush()
	st.dumper.Close()
	st.fileCounter++
	renamed := rotatedName(st.o.dumpFile, st.fileCounter, now)
	if err := os.Rename(st.o.dumpFile, renamed); err != nil {
		fmt.Fprintf(os.Stderr, "unable to rename the file '%s' to '%s': %v\n", st.o.dumpFile, renamed, err)
	}
	d, err := capture.OpenDumper(st.o.dumpFile, capture.LinkType())
	if err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		st.dumper = nil
		return
	}
	st.dumper = d
}

func (st *state) autoStop(now time.Time) bool {
	switch st.o.stopType {
	case condDuration:
		return now.Sub(st.start) >= time.Duration(st.o.stopValue)*time.Second
	case condFilesize:
		if st.dumper != nil && st.dumper.Size() >= int64(st.o.stopValue)*1024 {
			return true
		}
	}
	return false
}

func (st *state) replayDelay(ts time.Time) {
	if !st.haveDelay {
		st.haveDelay = true
		st.prevDelayTS = ts
		return
	}
	if d := ts.Sub(st.prevDelayTS); d > 0 {
		time.Sleep(d)
	}
	st.prevDelayTS = ts
}

func isAlpha(b byte) bool { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }

func rotatedName(base string, counter int, t time.Time) string {
	ext := ".pcap"
	name := base
	for i := len(base) - 1; i >= 0; i-- {
		if base[i] == '.' && i != 0 {
			ext = base[i:]
			name = base[:i]
			break
		}
		if base[i] == '/' {
			break
		}
	}
	return fmt.Sprintf("%s_%06d_%04d%02d%02d%02d%02d%02d%s",
		name, counter, t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second(), ext)
}

// countMetrics counts a SIP message in the --metrics counters, with the
// same bounded labels as the sngrep mode: known methods or OTHER, status
// codes 100-699 or other
func countMetrics(p sipInfo) {
	if p.callID == "" {
		return // not SIP
	}
	if p.isRequest {
		m := p.method
		if id := sip.MethodFromString(m); id <= 0 || id >= sip.MethodUnknown {
			m = "OTHER"
		}
		metrics.SIPRequests.With(m).Inc()
		return
	}
	if p.reply == 0 {
		return
	}
	code := "other"
	if p.reply >= 100 && p.reply <= 699 {
		code = strconv.Itoa(p.reply)
	}
	metrics.SIPResponses.With(code).Inc()
}
