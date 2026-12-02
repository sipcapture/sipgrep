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
	"fmt"
	"sort"
	"time"

	"github.com/sipcapture/sipgrep/internal/keys"
	"github.com/sipcapture/sipgrep/internal/media"
	"github.com/sipcapture/sipgrep/internal/theme"
)

// mediaDashboardUI is the live RTP media inspector (ui_media_dashboard.c)
type mediaDashboardUI struct {
	uiBase
	selected      int
	offset        int
	orderByLoss   bool
	showRTPengine bool
	total         int
	lastRender    int64
}

func (u *mediaDashboardUI) create() {
	u.panelCreate(Lines(), Cols())
	u.selected, u.offset, u.total = 0, 0, 0
	u.orderByLoss, u.showRTPengine = false, false
	u.lastRender = 0
}

func (u *mediaDashboardUI) destroy() {}

func (u *mediaDashboardUI) resize() { u.resizeFull() }

func (u *mediaDashboardUI) help() {}

func (u *mediaDashboardUI) handleMouse(key int) int { return keyNotHandled }

// redraw once per second
func (u *mediaDashboardUI) redraw() bool {
	now := time.Now().Unix()
	if now != u.lastRender {
		u.lastRender = now
		return true
	}
	return false
}

func flowState(f *media.Flow, now int64) string {
	lost := f.EstimatedLoss()
	expected := uint64(f.MaxSeq) - uint64(f.FirstSeq) + 1
	if f.LastUs > 0 && uint64(now) > f.LastUs/1000000+3 {
		return "STALE"
	}
	if expected >= 50 && lost*100 > expected*3 {
		return "LOSS"
	}
	if f.JitterAvailable && f.JitterMs > 30.0 {
		return "JITTER"
	}
	return "OBSERVED"
}

func (u *mediaDashboardUI) clampScroll(n, rows int) int {
	u.total = n
	if u.selected >= n {
		u.selected = n - 1
		if u.selected < 0 {
			u.selected = 0
		}
	}
	if u.selected < u.offset {
		u.offset = u.selected
	}
	if u.selected >= u.offset+rows {
		u.offset = u.selected - rows + 1
	}
	if n > u.offset+rows {
		return u.offset + rows
	}
	return n
}

func (u *mediaDashboardUI) label(y, x int, text string, a Attr) {
	u.win.AttrSet(a)
	u.win.MvPrint(y, x, text)
	u.win.AttrSet(ANormal)
}

func (u *mediaDashboardUI) highlightRow(y int) {
	a := ColorPair(theme.WhiteOnBlue)
	if !hasColors {
		a |= AReverse
	}
	u.win.AttrSet(a)
	u.clearLine(y)
}

func (u *mediaDashboardUI) tableHeader(text string) {
	a := ABold | ColorPair(theme.DefOnCyan)
	if !hasColors {
		a |= AReverse
	}
	u.win.AttrSet(a)
	u.clearLine(11)
	u.win.MvPrint(11, 3, text)
	u.win.AttrSet(ANormal)
}

var dashboardBindings = []string{
	"F6", "Switch", "E", "RTPengine", "Up/Down", "Select", "S", "Sort", "P", "Pause", "Esc", "Back",
}

func (u *mediaDashboardUI) draw() error {
	if Lines() != u.height || Cols() != u.width {
		u.resize()
	}
	w := u.win
	width, height := u.width, u.height
	compact := width < 110
	now := time.Now().Unix()
	w.Erase()
	if width < 76 || height < 20 {
		w.MvPrint(1, 2, "Media Inspector requires at least 76 columns x 20 rows.")
		w.MvPrint(3, 2, "F6 switch view  |  ESC return")
		return nil
	}
	view := media.Snapshot()
	sessions := media.RTPengineSnapshot()
	sort.SliceStable(view, func(i, j int) bool {
		a, b := &view[i], &view[j]
		if u.orderByLoss {
			la, lb := a.EstimatedLoss(), b.EstimatedLoss()
			if la != lb {
				return la > lb
			}
		}
		if a.FirstUs != b.FirstUs {
			return a.FirstUs < b.FirstUs
		}
		return a.SSRC < b.SSRC
	})
	var packets, losses, duplicates, ordered uint64
	stale := 0
	for i := range view {
		packets += view[i].Packets
		losses += view[i].EstimatedLoss()
		duplicates += view[i].Duplicates
		ordered += view[i].OutOfOrder
		if flowState(&view[i], now) == "STALE" {
			stale++
		}
	}
	u.setTitle("sipgrep - Media Inspector")
	w.MvPrint(2, 3, "Live RTP  /  passive observation  /  no SIP required")
	w.HLine(3, 2, ACSHLine, width-4)
	w.AttrSet(ABold | ColorPair(theme.WhiteOnDef))
	w.MvPrintf(5, 3, "FLOWS %-7d", len(view))
	w.MvPrintf(5, 24, "RTP PACKETS %-12d", packets)
	w.MvPrintf(5, 55, "STALE %-5d", stale)
	w.AttrSet(ANormal)
	w.MvPrintf(6, 3, "Estimated capture gaps: %-12d  Reordered: %-10d  Duplicates: %d", losses, ordered, duplicates)
	if media.RTPengineGetStatus() != media.RTPengineIdle {
		u.drawRTPengineStatus(4, sessions)
	}
	w.HLine(7, 2, ACSHLine, width-4)

	if u.showRTPengine {
		u.drawSessions(sessions)
		u.drawBindings(dashboardBindings)
		return nil
	}

	u.label(9, 3, "LIVE RTP STREAMS", ABold|ColorPair(theme.CyanOnDef))
	if compact {
		u.tableHeader(fmt.Sprintf("%-3s %-19s %-19s %-8s %8s %6s", "#", "SOURCE", "DESTINATION", "STATE", "PACKETS", "LOSS"))
	} else {
		u.tableHeader(fmt.Sprintf("%-3s %-23s %-23s %-8s %8s %6s %9s", "#", "SOURCE", "DESTINATION", "STATE", "PACKETS", "LOSS", "JITTER"))
	}
	rows := height - 19
	if rows < 1 {
		rows = 1
	}
	visible := u.clampScroll(len(view), rows)
	for i := u.offset; i < visible; i++ {
		f := &view[i]
		lost := f.EstimatedLoss()
		state := flowState(f, now)
		selected := i == u.selected
		color := theme.GreenOnDef
		if state == "STALE" || state == "LOSS" {
			color = theme.YellowOnDef
		}
		y := 12 + i - u.offset
		source := fmt.Sprintf("%s:%d", f.Src.IP, f.Src.Port)
		dest := fmt.Sprintf("%s:%d", f.Dst.IP, f.Dst.Port)
		jitter := "N/A"
		if f.JitterAvailable {
			jitter = fmt.Sprintf("%.1fms", f.JitterMs)
		}
		rowAttr := ANormal
		if selected {
			u.highlightRow(y)
			rowAttr = w.Attrs()
		}
		w.AttrSet(rowAttr)
		if compact {
			w.MvPrintf(y, 3, "%-3d %-19.19s %-19.19s", i+1, source, dest)
		} else {
			w.MvPrintf(y, 3, "%-3d %-23.23s %-23.23s", i+1, source, dest)
		}
		stateAttr := rowAttr
		if !selected {
			stateAttr = ColorPair(color)
		}
		w.AttrSet(stateAttr)
		if compact {
			w.MvPrint(y, 48, state)
		} else {
			w.MvPrint(y, 55, state)
		}
		w.AttrSet(rowAttr)
		if compact {
			w.MvPrintf(y, 57, "%8d %6d", f.Packets, lost)
		} else {
			w.MvPrintf(y, 64, "%8d %6d %9s", f.Packets, lost, jitter)
		}
		w.AttrSet(ANormal)
	}
	if len(view) == 0 {
		w.MvPrint(13, 4, "Waiting for RTP. Select the media interface or open an RTP-only PCAP.")
	}
	y := height - 6
	w.HLine(y, 2, ACSHLine, width-4)
	u.label(y+1, 3, "SELECTED STREAM", ABold|ColorPair(theme.CyanOnDef))
	if len(view) > 0 {
		f := &view[u.selected]
		w.MvPrintf(y+2, 3, "SSRC 0x%08x  PT %d  Bytes %d  Estimated gaps %d",
			f.SSRC, f.PayloadType, f.Bytes, f.EstimatedLoss())
	} else {
		w.MvPrint(y+2, 3, "No observed RTP stream selected.")
	}
	w.MvPrint(y+3, 3, "Press E for RTPengine sessions with per-leg direction.")
	u.drawBindings(dashboardBindings)
	return nil
}

func (u *mediaDashboardUI) drawRTPengineStatus(y int, calls []media.RTPengineCall) {
	w := u.win
	kbps := 0.0
	for _, c := range calls {
		for _, l := range c.Legs {
			kbps += l.Kbps
		}
	}
	text := fmt.Sprintf("RTPENGINE %s ", media.RTPengineAddress())
	w.MvPrint(y, 3, text)
	x := 3 + len(text)
	switch media.RTPengineGetStatus() {
	case media.RTPengineConnected:
		u.label(y, x, "CONNECTED", ABold|ColorPair(theme.GreenOnDef))
		w.MvPrintf(y, x+9, "  %d sessions  %.1f kbps relayed", len(calls), kbps)
	case media.RTPengineUnreachable:
		u.label(y, x, "UNREACHABLE", ABold|ColorPair(theme.YellowOnDef))
		w.MvPrint(y, x+11, "  (--rtpengine HOST:PORT)")
	default:
		u.label(y, x, "CONNECTING", ColorPair(theme.YellowOnDef))
	}
}

func formatLeg(c *media.RTPengineCall, idx int) string {
	if idx >= len(c.Legs) || c.Legs[idx].Address == "" {
		return "-"
	}
	return fmt.Sprintf("%s:%d", c.Legs[idx].Address, c.Legs[idx].Port)
}

func legKbps(c *media.RTPengineCall, idx int) float64 {
	if idx < len(c.Legs) {
		return c.Legs[idx].Kbps
	}
	return 0
}

func (u *mediaDashboardUI) drawSessions(sessions []media.RTPengineCall) {
	w := u.win
	compact := u.width < 110
	rows := u.height - 19
	if rows < 1 {
		rows = 1
	}
	u.label(9, 3, "RTPENGINE SESSIONS", ABold|ColorPair(theme.CyanOnDef))
	w.MvPrint(9, 23, "(A->B = media received from A and relayed to B)")
	if compact {
		u.tableHeader(fmt.Sprintf("%-3s %-14s %-17s %7s %-17s %7s", "#", "CALL-ID", "LEG A", "A->B", "LEG B", "B->A"))
	} else {
		u.tableHeader(fmt.Sprintf("%-3s %-28s %-23s %10s %-23s %10s", "#", "CALL-ID", "LEG A", "A->B kbps", "LEG B", "B->A kbps"))
	}
	n := len(sessions)
	visible := u.clampScroll(n, rows)
	for i := u.offset; i < visible; i++ {
		c := &sessions[i]
		y := 12 + i - u.offset
		a, b := formatLeg(c, 0), formatLeg(c, 1)
		if i == u.selected {
			u.highlightRow(y)
		}
		if compact {
			w.MvPrintf(y, 3, "%-3d %-14.14s %-17.17s %7.1f %-17.17s %7.1f", i+1, c.CallID, a, legKbps(c, 0), b, legKbps(c, 1))
		} else {
			w.MvPrintf(y, 3, "%-3d %-28.28s %-23.23s %10.1f %-23.23s %10.1f", i+1, c.CallID, a, legKbps(c, 0), b, legKbps(c, 1))
		}
		w.AttrSet(ANormal)
	}
	if n == 0 {
		if media.RTPengineGetStatus() == media.RTPengineConnected {
			w.MvPrint(13, 4, "RTPengine has no active sessions.")
		} else {
			w.MvPrint(13, 4, "Waiting for the RTPengine NG control socket.")
		}
	}
	y := u.height - 6
	w.HLine(y, 2, ACSHLine, u.width-4)
	u.label(y+1, 3, "SELECTED SESSION", ABold|ColorPair(theme.CyanOnDef))
	if n > 0 {
		c := &sessions[u.selected]
		w.MvPrint(y+1, 21, truncate(c.CallID, u.width-24))
		for i := range c.Legs {
			leg := &c.Legs[i]
			name := 'A'
			if i > 0 {
				name = 'B'
			}
			kernel := ""
			if leg.Kernelized {
				kernel = "  KERNEL"
			}
			w.MvPrintf(y+2+i, 3, "%c %-22.22s pkts %-9d bytes %-11d err %d%s",
				name, formatLeg(c, i), leg.Packets, leg.Bytes, leg.Errors, kernel)
		}
	} else {
		w.MvPrint(y+2, 3, "No RTPengine session selected.")
	}
}

func (u *mediaDashboardUI) handleKey(key int) int {
	switch key {
	case 'e', 'E':
		u.showRTPengine = !u.showRTPengine
		u.selected, u.offset = 0, 0
		if u.showRTPengine {
			media.RTPengineStart()
		}
		return keyHandled
	case 's', 'S':
		u.orderByLoss = !u.orderByLoss
		u.selected, u.offset = 0, 0
		return keyHandled
	}
	action := keys.Action(-1)
	for {
		action = keys.FindAction(key, action)
		if action == keys.ERR {
			break
		}
		switch action {
		case keys.ActionUp:
			if u.selected > 0 {
				u.selected--
			}
			return keyHandled
		case keys.ActionDown:
			if u.selected+1 < u.total {
				u.selected++
			}
			return keyHandled
		case keys.ActionNPage:
			u.selected += 10
			return keyHandled
		case keys.ActionPPage:
			u.selected -= 10
			if u.selected < 0 {
				u.selected = 0
			}
			return keyHandled
		}
	}
	return keyNotHandled
}
