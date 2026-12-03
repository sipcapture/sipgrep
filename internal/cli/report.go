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
	"time"
)

// updateStats accumulates the per-method/response counters of -z mode.
func (st *state) updateStats(p sipInfo) {
	var key, orig string
	req := false
	if !p.isRequest {
		key = fmt.Sprintf("%d:%s", p.reply, p.cseqMethod)
		orig = fmt.Sprintf("%d", p.reply)
	} else {
		key = fmt.Sprintf("%s:%s", p.method, p.cseqMethod)
		orig = p.method
		req = true
	}
	if row := st.statTable[key]; row != nil {
		row.count++
		return
	}
	st.statTable[key] = &statRow{key: key, orig: orig, cseq: p.cseqMethod, count: 1, req: req}
}

// statsExit dumps the interval statistics and reports whether the -z duration
// has elapsed.
func (st *state) statsExit(now time.Time) bool {
	if now.Sub(st.start) >= time.Duration(st.o.statsDuration)*time.Second {
		st.dumpStats(st.lastStatsUnix(), now.Unix())
		fmt.Fprintln(st.o.info(), "Timeout arrived. go to exit...")
		return true
	}
	// Interval dump every 300 s, matching sipgrep 2.x stats_interval.
	if now.Sub(st.lastStatsDump) > 300*time.Second {
		st.dumpStats(st.lastStatsUnix(), now.Unix())
		st.lastStatsDump = now
	}
	return false
}

func (st *state) dumpStats(last, now int64) {
	for key, row := range st.statTable {
		reqN := 0
		if row.req {
			reqN = 1
		}
		if st.json != nil {
			st.json.write(statsJSON(last, now, row))
		} else {
			fmt.Printf("%d;%d;%s;%s;%s;%d;%d\n", last, now, row.key, row.orig, row.cseq, reqN, row.count)
		}
		delete(st.statTable, key)
	}
}

// printReport writes the dialog CDR report of -G mode.
func (st *state) printReport(d *dialog) {
	if st.json != nil {
		st.json.write(dialogJSON(d))
		return
	}
	now := time.Now().Unix()
	fmt.Printf("%s-----------------------------------------------\nDialog finished: [%s]\n%s", cBMagen, d.callID, cReset)
	switch d.kind {
	case "Call":
		fmt.Printf("%sType: %sCall\n", cBGreen, cReset)
		fmt.Printf("From: %s\n", d.from)
		fmt.Printf("To: %s\n", d.to)
		fmt.Printf("UAC: %s\n", d.ua)
		fmt.Printf("CDR init ts: %d\n", d.cdrInit.Unix())
		if !d.cdrRing.IsZero() {
			fmt.Printf("CDR ringing ts: %d\n", d.cdrRing.Unix())
			fmt.Printf("SRD(PDD): %d sec\n", d.cdrRing.Unix()-d.cdrInit.Unix())
		}
		if !d.cdrConn.IsZero() {
			fmt.Printf("CDR answer ts: %d\n", d.cdrConn.Unix())
			disc := d.cdrDisc.Unix()
			if d.cdrDisc.IsZero() {
				disc = now
			}
			fmt.Printf("WTA: %d sec\n", d.cdrConn.Unix()-d.cdrInit.Unix())
			fmt.Printf("CDT (duration): %d sec\n", disc-d.cdrConn.Unix())
		} else {
			disc := d.cdrDisc.Unix()
			if d.cdrDisc.IsZero() {
				disc = now
			}
			fmt.Printf("SDT: %d sec\n", disc-d.cdrInit.Unix())
		}
		disc := d.cdrDisc.Unix()
		if d.cdrDisc.IsZero() {
			disc = now
		}
		fmt.Printf("CDR termination ts: %d\n", disc)
		fmt.Printf("Was connected: %s\n", yesNo(!d.cdrConn.IsZero()))
		fmt.Printf("REASON: %s\n", reasonText(d))
	case "Registration":
		fmt.Printf("%sRegistration\n%s", cBBlue, cReset)
		fmt.Printf("From: %s\n", d.from)
		fmt.Printf("To: %s\n", d.to)
		fmt.Printf("UAC: %s\n", d.ua)
		fmt.Printf("CDR init ts: %d\n", d.cdrInit.Unix())
		if d.registered {
			fmt.Printf("CDR termination ts: %d\n", d.cdrConn.Unix())
			fmt.Printf("SDT: %d sec\n", d.cdrConn.Unix()-d.cdrInit.Unix())
		} else {
			disc := d.cdrDisc.Unix()
			if d.cdrDisc.IsZero() {
				disc = now
			}
			fmt.Printf("CDR termination: %d\n", disc)
			fmt.Printf("SDT: %d sec\n", disc-d.cdrInit.Unix())
		}
		fmt.Printf("Was registered: %s\n", yesNo(d.registered))
		fmt.Printf("REASON: %s\n", reasonText(d))
	default:
		fmt.Printf("Type: %s\n", d.kind)
	}
	fmt.Printf("%s-----------------------------------------------\n\n%s", cBMagen, cReset)
}

func yesNo(b bool) string {
	if b {
		return "YES"
	}
	return "NO"
}

func reasonText(d *dialog) string {
	switch {
	case d.term == termNone:
		return "NOT TERMINATED"
	case d.termCode == 900 || d.term == termBye:
		return "BYE"
	default:
		return fmt.Sprintf("%d", d.termCode)
	}
}
